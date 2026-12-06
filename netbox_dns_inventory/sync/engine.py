"""Orchestrates one synchronization run of one DNS source (research report section 18, ADR-0007).

Lifecycle: lock -> plan -> fetch (guarded, retried, streamed to staging) -> validate (completeness, SOA,
mass-deletion guard) -> reconcile each unit (source, zone, scope) in its own transaction -> post (state, counters,
findings, aging, events). Anything short of a validated complete snapshot changes no inventory data of that unit.
"""

from __future__ import annotations

import hashlib
import logging
import random
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from django.db import DatabaseError, transaction
from django.utils import timezone

from netbox_dns_inventory.choices import DNSFindingSeverityChoices as Severity
from netbox_dns_inventory.choices import DNSSourceStatusChoices, SyncRunModeChoices
from netbox_dns_inventory.choices import SyncRunStatusChoices as RunStatus
from netbox_dns_inventory.events import DNS_REPLICA_DIVERGENCE, DNS_SYNC_FAILED, DNS_VIP_RECORD_CHANGED, EventBuffer
from netbox_dns_inventory.models import (
    DNSFinding,
    DNSRecordChange,
    DNSRRset,
    DNSSource,
    DNSView,
    DNSZone,
    SourceZoneState,
    SyncRun,
    SyncStagedRecord,
)
from netbox_dns_inventory.normalize import NormalizationError, fqdn_ci
from netbox_dns_inventory.providers import (
    BaseProvider,
    Capability,
    ConfigError,
    FileImportProvider,
    ProviderError,
    TargetPolicy,
    TransientError,
    ViewRef,
    ZoneRef,
    get_provider,
    guarded_fetch,
    resolve_secret_fields,
)
from netbox_dns_inventory.providers.base import accepts_keyword

from . import findings, guards, locks, reconcile, staging
from .settings import SyncSettings, get_settings

logger = logging.getLogger(__name__)

DEFAULT_VIEW_NAMES = frozenset({"", "default"})
ProviderFactory = Callable[[DNSSource, SyncSettings], BaseProvider]


class SyncError(Exception):
    """A run or approval could not be started."""


class SyncBusy(SyncError):
    """Another run of the same source holds the lock."""


class ApprovalError(SyncError):
    """The run cannot be approved (wrong status, nothing staged, or superseded)."""


class _Rollback(Exception):
    """Raised inside a dry-run transaction to roll it back."""


@dataclass
class Unit:
    """One reconciliation unit: a zone and scope of this source, as the provider reported it."""

    zone: DNSZone
    scope: str
    view_ref: ViewRef
    zone_ref: ZoneRef
    state: SourceZoneState | None

    @property
    def label(self) -> str:
        return f"{self.zone.name}" + (f" [{self.scope}]" if self.scope else "")


@dataclass
class RunTotals:
    zones: dict[str, dict[str, Any]] = field(default_factory=dict)
    ok: int = 0
    unchanged: int = 0
    failed: int = 0
    held: int = 0
    digests: list[str] = field(default_factory=list)

    def status(self) -> str:
        if self.held:
            return str(RunStatus.STATUS_HELD)
        if self.failed and not (self.ok or self.unchanged):
            return str(RunStatus.STATUS_FAILED)
        if self.failed:
            return str(RunStatus.STATUS_PARTIAL)
        return str(RunStatus.STATUS_OK)


def build_provider(source: DNSSource, settings: SyncSettings, payload: bytes | str | None = None) -> BaseProvider:
    """Instantiate the source's provider with the SSRF allow-list, import roots and resolved secret."""
    try:
        cls = get_provider(source.provider)
    except KeyError:
        raise ConfigError("the provider of this source is not installed") from None
    secrets: dict[str, Any] = {}
    if source.secret_ref:
        secrets = dict(
            resolve_secret_fields(
                source.secret_ref,
                cls.secret_fields,
                env_prefix=settings.secret_env_prefix,
                secret_dirs=settings.secret_dirs,
            )
        )
    kwargs: dict[str, Any] = {
        "target_policy": TargetPolicy(
            settings.allowed_targets,
            allowed_ports=settings.allowed_ports,
            allowed_suffixes=settings.allowed_target_suffixes,
        ),
        "logger": logging.getLogger(f"netbox_dns_inventory.providers.{cls.key}"),
    }
    if issubclass(cls, FileImportProvider):
        kwargs.update(payload=payload, import_roots=settings.import_roots)
    if accepts_keyword(cls, "operator"):  # additive keyword: providers of the first documented signature lack it
        kwargs["operator"] = {"allow_insecure_winrm": settings.allow_insecure_winrm, "ca_dirs": settings.ca_dirs}
    provider = cls(source.config or {}, secrets, **kwargs)
    problems = provider.validate_config()
    if problems:
        raise ConfigError("; ".join(problems))
    return provider


class SyncEngine:
    """Runs synchronizations of one source. Time, sleep and jitter are injectable for tests."""

    def __init__(
        self,
        source: DNSSource,
        *,
        settings: SyncSettings | None = None,
        provider_factory: ProviderFactory | None = None,
        payload: bytes | str | None = None,
        correlation: Any = None,
        job: Any = None,
        user: Any = None,
        log: logging.Logger | None = None,
        now: Callable[[], datetime] = timezone.now,
        sleep: Callable[[float], None] = time.sleep,
        jitter: Callable[[], float] = random.random,
    ) -> None:
        self.source = source
        self.settings = settings or get_settings()
        self.provider_factory = provider_factory
        self.payload = payload
        self.correlation = correlation or _correlation_settings()
        self.job = job
        self.user = user
        self.log = log or logger
        self.now = now
        self.sleep = sleep
        self.jitter = jitter

    # -- public API --------------------------------------------------------------------------------------------
    def run(self, *, dry_run: bool = False, mode: str = SyncRunModeChoices.MODE_FULL) -> SyncRun:
        """Execute one run and return its ``SyncRun`` (status ok, partial, failed, held or skipped)."""
        started = self.now()
        run = SyncRun.objects.create(
            source=self.source,
            job=self.job if getattr(self.job, "pk", None) else None,
            mode=SyncRunModeChoices.MODE_DRY_RUN if dry_run else mode,
            started=started,
            status=RunStatus.STATUS_RUNNING,
        )
        with locks.source_lock(self.source.pk) as acquired:
            if not acquired:
                self.log.warning("source %s: another run holds the lock; run %s skipped", self.source, run.pk)
                return self._finish(run, RunStatus.STATUS_SKIPPED, {"reason": "already running"})
            return self._run_locked(run, dry_run=dry_run, gated=mode == SyncRunModeChoices.MODE_SERIAL_GATED)

    def approve(self, run: SyncRun) -> SyncRun:
        """Apply the staged snapshot of a held run (mass-deletion guard override)."""
        if run.status != RunStatus.STATUS_HELD:
            raise ApprovalError("only held runs can be approved")
        with locks.source_lock(self.source.pk) as acquired:
            if not acquired:
                raise SyncBusy("another run of this source is in progress")
            return self._approve_locked(run)

    # -- run ---------------------------------------------------------------------------------------------------
    def _run_locked(self, run: SyncRun, *, dry_run: bool, gated: bool) -> SyncRun:
        now = run.started
        buffer = EventBuffer(limit=self.settings.max_events_per_run)
        totals = RunTotals()
        counters: dict[str, Any] = {"zones": totals.zones}
        try:
            provider = self._provider()
            units = self._plan(provider, run, counters, dry_run=dry_run)
        except (ProviderError, NormalizationError) as exc:
            code = type(exc).__name__
            self.log.warning("source %s: run %s failed before fetching (%s)", self.source, run.pk, code)
            counters["error"] = {"code": code, "message": str(exc)[:500]}
            return self._post(run, RunStatus.STATUS_FAILED, counters, totals, buffer, dry_run=dry_run, now=now)

        for unit in units:
            self._process_unit(provider, run, unit, totals, buffer, dry_run=dry_run, gated=gated, now=now)
        return self._post(run, totals.status(), counters, totals, buffer, dry_run=dry_run, now=now)

    def _provider(self) -> BaseProvider:
        if self.provider_factory is not None:
            return self.provider_factory(self.source, self.settings)
        return build_provider(self.source, self.settings, self.payload)

    def _map_view(self, name: str, cache: dict[str, DNSView | None]) -> DNSView | None:
        if name in DEFAULT_VIEW_NAMES:
            default: DNSView = self.source.view
            return default
        if name not in cache:
            found: DNSView | None = DNSView.objects.filter(name=name).first()
            cache[name] = found
        return cache[name]

    def _plan(self, provider: BaseProvider, run: SyncRun, counters: dict[str, Any], *, dry_run: bool) -> list[Unit]:
        """Map provider views and zones to configured DNS views and zones. Nothing is created from sync data."""
        units: list[Unit] = []
        unmapped_views: list[str] = []
        unmapped_zones: list[str] = []
        cache: dict[str, DNSView | None] = {}
        seen: set[tuple[int, str]] = set()
        for view_ref in provider.list_views():
            view = self._map_view(view_ref.name, cache)
            if view is None:
                unmapped_views.append(view_ref.name)
                continue
            zone_refs = list(provider.list_zones(view_ref))
            names = {fqdn_ci(z.name): z for z in zone_refs}
            zones = {
                z.name_ci: z for z in DNSZone.objects.filter(view=view, name_ci__in=list(names)).select_related("view")
            }
            states = {
                (s.zone_id, s.scope): s
                for s in SourceZoneState.objects.filter(source=self.source, zone__in=list(zones.values()))
            }
            for zone_ref in zone_refs:
                zone = zones.get(fqdn_ci(zone_ref.name))
                if zone is None:
                    unmapped_zones.append(f"{view.name}/{fqdn_ci(zone_ref.name)}")
                    continue
                scope = (zone_ref.scope or "")[:255]
                if (zone.pk, scope) in seen:
                    self.log.warning("source %s: zone %s reported twice; second copy ignored", self.source, zone)
                    continue
                seen.add((zone.pk, scope))
                units.append(Unit(zone, scope, view_ref, zone_ref, states.get((zone.pk, scope))))
        counters["unmapped_views"] = sorted(unmapped_views)
        counters["unmapped_zones"] = sorted(unmapped_zones)
        if not dry_run:
            self._unmapped_findings(unmapped_views, unmapped_zones, run.started)
        return units

    def _unmapped_findings(self, views: list[str], zones: list[str], now: datetime) -> None:
        sid = self.source.pk
        for kind, names, tag in (
            (findings.KIND_UNMAPPED_VIEW, views, "uv"),
            (findings.KIND_UNMAPPED_ZONE, zones, "uz"),
        ):
            prints = [f"{tag}:{sid}:{findings.short_hash(name)}" for name in names]
            for name, fingerprint in zip(names, prints, strict=True):
                findings.upsert_finding(
                    kind=kind,
                    fingerprint=fingerprint,
                    severity=Severity.SEVERITY_LOW,
                    now=now,
                    obj=self.source,
                    view_id=self.source.view_id,
                    details={"source": self.source.name, "name": name},
                )
            stale = (
                DNSFinding.objects.filter(kind=kind, fingerprint__startswith=f"{tag}:{sid}:")
                .exclude(fingerprint__in=prints)
                .values_list("fingerprint", flat=True)
            )
            findings.resolve_findings(kind=kind, fingerprints=list(stale))

    def _serial_unchanged(self, provider: BaseProvider, unit: Unit) -> int | None:
        """The current serial when the unit may be skipped, else None."""
        state = unit.state
        if (
            state is None
            or state.last_complete_run_id is None
            or state.last_attempt_status != RunStatus.STATUS_OK
            or state.last_serial is None
            or state.skipped_runs + 1 >= self.settings.forced_full_refresh_runs
            or not provider.capabilities & Capability.SERIAL
        ):
            return None
        serial = unit.zone_ref.serial
        if serial is None:
            try:
                serial = provider.zone_serial(unit.view_ref, unit.zone_ref)
            except ProviderError:
                return None
        return serial if serial == state.last_serial else None

    def _fetch(self, provider: BaseProvider, stager: staging.Stager, unit: Unit) -> tuple[staging.StageResult, int]:
        """Stage the unit, retrying transient failures with exponential backoff and jitter."""
        attempt = 0
        while True:
            attempt += 1
            try:
                return stager.stage(guarded_fetch(provider, unit.view_ref, unit.zone_ref)), attempt
            except TransientError:
                if attempt > self.settings.retry_attempts:
                    raise
                base = self.settings.retry_backoff_seconds
                delay = base * (2 ** (attempt - 1)) + base * self.jitter()
                self.log.info(
                    "source %s: %s transient failure, retry %d in %.1fs", self.source, unit.label, attempt, delay
                )
                self.sleep(delay)

    def _process_unit(
        self,
        provider: BaseProvider,
        run: SyncRun,
        unit: Unit,
        totals: RunTotals,
        buffer: EventBuffer,
        *,
        dry_run: bool,
        gated: bool,
        now: datetime,
    ) -> None:
        info: dict[str, Any] = {}
        totals.zones[unit.label] = info
        if gated and not dry_run:
            serial = self._serial_unchanged(provider, unit)
            if serial is not None:
                SourceZoneState.objects.filter(pk=unit.state.pk).update(  # type: ignore[union-attr]
                    skipped_runs=unit.state.skipped_runs + 1,  # type: ignore[union-attr]
                    last_complete_at=now,
                )
                info.update(status="unchanged", serial=serial)
                totals.unchanged += 1
                return

        stager = staging.Stager(
            run,
            unit.zone,
            unit.scope,
            view_name=unit.view_ref.name,
            default_server=str(self.source.config.get("server") or self.source.name)
            if isinstance(self.source.config, Mapping)
            else self.source.name,
            drop_types=self.settings.dnssec_drop_types,
            chunk_size=self.settings.staging_chunk_size,
        )
        try:
            result, attempts = self._fetch(provider, stager, unit)
            info.update(result.counters(), attempts=attempts, serial=result.serial)
            guards.validate_snapshot(
                complete=result.complete,
                has_soa=result.has_soa,
                zone_kind=unit.zone.kind,
                require_soa=self.settings.require_soa,
                scope=unit.scope or "",
            )
        except (ProviderError, guards.ValidationFailed, NormalizationError) as exc:
            stager.clear()
            code = exc.code if isinstance(exc, guards.ValidationFailed) else type(exc).__name__
            self.log.warning("source %s: %s failed (%s); nothing reconciled", self.source, unit.label, code)
            info.update(status="failed", error=code)
            totals.failed += 1
            if not dry_run:
                self._set_attempt(unit, RunStatus.STATUS_FAILED)
            return

        count, digest, servers = staging.staged_summary(run.pk, unit.zone.pk, unit.scope)
        totals.digests.append(f"{unit.zone.pk}:{unit.scope}:{digest}")
        previous = unit.state.record_count if unit.state and unit.state.last_complete_run_id else None
        decision = guards.mass_deletion_guard(previous, count, self.settings.mass_delete_threshold)
        info["guard"] = decision.as_dict()
        if decision.held and not dry_run:
            self._hold(run, unit, decision, now)
            info["status"] = "held"
            totals.held += 1
            return

        diff = self._reconcile(
            run, unit, now=now, servers=servers, serial=result.serial, count=count, buffer=buffer, dry_run=dry_run
        )
        info.update(diff.counters(), status="would_hold" if decision.held else "ok")
        if not dry_run and result.dnssec_seen != unit.zone.dnssec_signed:
            DNSZone.objects.filter(pk=unit.zone.pk).update(dnssec_signed=result.dnssec_seen)
        totals.ok += 1

    def _set_attempt(self, unit: Unit, status: str) -> None:
        SourceZoneState.objects.update_or_create(
            source=self.source, zone=unit.zone, scope=unit.scope, defaults={"last_attempt_status": status}
        )

    def _hold(self, run: SyncRun, unit: Unit, decision: guards.GuardDecision, now: datetime) -> None:
        """Keep the staged snapshot for approval; drop older held snapshots of the same unit."""
        SyncStagedRecord.objects.filter(
            zone=unit.zone, scope=unit.scope, run__source=self.source, run_id__lt=run.pk
        ).delete()
        self._set_attempt(unit, RunStatus.STATUS_HELD)
        findings.upsert_finding(
            kind=findings.KIND_MASS_DELETION,
            fingerprint=findings.mass_deletion_fingerprint(self.source.pk, unit.zone.pk, unit.scope),
            severity=Severity.SEVERITY_HIGH,
            now=now,
            obj=run,
            view_id=unit.zone.view_id,
            details={
                "source": self.source.name,
                "zone": unit.zone.name,
                "scope": unit.scope,
                "run": run.pk,
                **decision.as_dict(),
                "threshold": self.settings.mass_delete_threshold,
            },
        )
        self.log.warning(
            "source %s: %s held by the mass-deletion guard (%d -> %d records)",
            self.source,
            unit.label,
            decision.previous,
            decision.current,
        )

    def _reconcile(
        self,
        run: SyncRun,
        unit: Unit,
        *,
        now: datetime,
        servers: list[str],
        serial: int | None,
        count: int,
        buffer: EventBuffer,
        dry_run: bool,
    ) -> reconcile.UnitDiff:
        diff = reconcile.UnitDiff()
        # Outside the unit transaction, so the ANALYZE lock on the shared staging table is held only briefly.
        reconcile.refresh_statistics({reconcile.S: count})
        try:
            with transaction.atomic():
                diff = reconcile.reconcile_unit(
                    run=run,
                    source=self.source,
                    zone=unit.zone,
                    scope=unit.scope,
                    now=now,
                    server=servers[0] if len(servers) == 1 else "",
                    serial=serial,
                    record_count=count,
                )
                if dry_run:
                    raise _Rollback
                events = self._unit_events(run, unit, diff, now)
                findings.resolve_findings(
                    kind=findings.KIND_MASS_DELETION,
                    fingerprints=[findings.mass_deletion_fingerprint(self.source.pk, unit.zone.pk, unit.scope)],
                )
                transaction.on_commit(lambda: buffer.extend(events))
        except _Rollback:
            staging.clear_staging(run.pk, unit.zone.pk, unit.scope)
            return diff
        self._correlate(unit.zone, now)
        self._vip_events(run, diff.changes, {unit.zone.pk: unit.zone}, buffer)
        return diff

    def _vip_events(
        self,
        run: SyncRun,
        changes: list[reconcile.ChangeRow],
        zones: Mapping[int, DNSZone],
        buffer: EventBuffer,
    ) -> None:
        """Flag changes whose record set resolves to a VIP and queue ``dns_vip_record_changed`` events.

        Runs after the zone was correlated, so new records are already linked to their IP addresses. Uses the
        internal (unrestricted) VIP marks; the events are bounded by the run's event buffer like all others. Never
        fails the sync.
        """
        if not changes:
            return
        from netbox_dns_inventory.correlation.marks import vip_marks_for_rrsets  # noqa: PLC0415

        rrset_zone = dict(DNSRRset.objects.filter(pk__in={c.rrset_id for c in changes}).values_list("pk", "zone_id"))
        try:
            marks = vip_marks_for_rrsets(set(rrset_zone), None)
        except DatabaseError:
            self.log.exception("source %s: VIP marks of run %s failed; no VIP events", self.source, run.pk)
            return
        flagged = [c for c in changes if c.rrset_id in marks]
        if not flagged:
            return
        DNSRecordChange.objects.filter(pk__in=[c.pk for c in flagged if c.pk]).update(is_vip=True)
        context = {"source": {"id": self.source.pk, "name": self.source.name}, "run": run.pk}
        missing = {rrset_zone[c.rrset_id] for c in flagged} - set(zones)
        all_zones = {**zones, **{z.pk: z for z in DNSZone.objects.filter(pk__in=missing)}} if missing else zones
        for change in flagged:
            vips = [
                {
                    "load_balancer": mark.load_balancer,
                    "kind": mark.kind,
                    "origin": mark.origin,
                    "vip": mark.vip_name,
                    "via_nat": mark.via_nat,
                    "through_cname": through_cname,
                }
                for mark, through_cname in marks[change.rrset_id]
            ]
            zone = all_zones[rrset_zone[change.rrset_id]]
            buffer.add(DNS_VIP_RECORD_CHANGED, zone, {**change.payload(), **context, "vips": vips})

    def _correlate(self, zone: DNSZone, now: datetime) -> None:
        """Correlate the zone right after its unit committed (own transaction; a failure never fails the sync)."""
        from netbox_dns_inventory.correlation.run import correlate_one_zone  # noqa: PLC0415  (imports sync.findings)

        if not self.correlation.correlate_after_sync:
            return
        try:
            stats = correlate_one_zone(zone, now=now, prefer_vip_role=self.correlation.prefer_vip_role)
        except DatabaseError:
            self.log.exception("source %s: correlation of zone %s failed; the scheduled job retries", self.source, zone)
            return
        self.log.debug("source %s: zone %s correlated: %s", self.source, zone, stats.as_dict())

    def _unit_events(
        self, run: SyncRun, unit: Unit, diff: reconcile.UnitDiff, now: datetime
    ) -> list[tuple[str, Any, dict[str, Any]]]:
        context = {"source": {"id": self.source.pk, "name": self.source.name}, "run": run.pk}
        events: list[tuple[str, Any, dict[str, Any]]] = [
            (change.event, unit.zone, {**change.payload(), **context}) for change in diff.changes
        ]
        group_id = self.source.zone_group_id
        if group_id is not None or unit.zone.group_id is not None:
            opened = findings.sync_divergence_findings(zone=unit.zone, scope=unit.scope, group_id=group_id, now=now)
            events.extend((DNS_REPLICA_DIVERGENCE, unit.zone, {**d.details, **context}) for d in opened)
        return events

    # -- approval ----------------------------------------------------------------------------------------------
    def _approve_locked(self, run: SyncRun) -> SyncRun:
        now = self.now()
        buffer = EventBuffer(limit=self.settings.max_events_per_run)
        pairs = list(
            SyncStagedRecord.objects.filter(run=run).values_list("zone_id", "scope").distinct().order_by("zone_id")
        )
        if not pairs:
            raise ApprovalError("the run has no staged snapshot (already applied or superseded)")
        zones = {z.pk: z for z in DNSZone.objects.filter(pk__in={p[0] for p in pairs}).select_related("view")}
        states = {
            (s.zone_id, s.scope): s for s in SourceZoneState.objects.filter(source=self.source, zone__in=list(zones))
        }
        applied: dict[str, Any] = {}
        for zone_id, scope in pairs:
            zone = zones[zone_id]
            state = states.get((zone_id, scope))
            label = zone.name + (f" [{scope}]" if scope else "")
            if state is not None and state.last_complete_run_id is not None and state.last_complete_run_id > run.pk:
                staging.clear_staging(run.pk, zone_id, scope)
                applied[label] = {"status": "superseded"}
                continue
            count, _digest, servers = staging.staged_summary(run.pk, zone_id, scope)
            unit = Unit(zone, scope, ViewRef(""), ZoneRef(zone.name, scope=scope or None), state)
            diff = self._reconcile(
                run,
                unit,
                now=now,
                servers=servers,
                serial=state.last_serial if state else None,
                count=count,
                buffer=buffer,
                dry_run=False,
            )
            applied[label] = {"status": "ok", **diff.counters()}
        if not any(item["status"] == "ok" for item in applied.values()):
            raise ApprovalError("every held snapshot of this run was superseded by a newer complete run")
        counters = dict(run.counters or {})
        counters["approval"] = applied
        zones_failed = sum(1 for z in (counters.get("zones") or {}).values() if z.get("status") == "failed")
        status = RunStatus.STATUS_PARTIAL if zones_failed else RunStatus.STATUS_OK
        SyncRun.objects.filter(pk=run.pk).update(
            status=status,
            approved_by=self.user if getattr(self.user, "pk", None) else None,
            approved_at=now,
            counters=counters,
        )
        self._set_source_status(status, now)
        transaction.on_commit(lambda: buffer.flush(source=self.source, run_id=run.pk, user=self.user))
        run.refresh_from_db()
        self.log.info("source %s: held run %s approved and applied", self.source, run.pk)
        return run

    # -- post --------------------------------------------------------------------------------------------------
    def _post(
        self,
        run: SyncRun,
        status: str,
        counters: dict[str, Any],
        totals: RunTotals,
        buffer: EventBuffer,
        *,
        dry_run: bool,
        now: datetime,
    ) -> SyncRun:
        counters.update(
            zones_ok=totals.ok, zones_unchanged=totals.unchanged, zones_failed=totals.failed, zones_held=totals.held
        )
        counters["totals"] = _sum_zone_counters(totals.zones)
        if not dry_run:
            with transaction.atomic():
                stale = reconcile.age_source(run=run, source=self.source, now=now)
                counters["became_stale"] = len(stale)
                zones = {
                    r.pk: r.zone
                    for r in DNSRRset.objects.filter(pk__in={c.rrset_id for c in stale}).select_related("zone")
                }
                events = [(c.event, zones[c.rrset_id], {**c.payload(), "run": run.pk}) for c in stale]
                transaction.on_commit(lambda: buffer.extend(events))
            self._vip_events(run, stale, {z.pk: z for z in zones.values()}, buffer)
            self._set_source_status(status, now)
            self._failure_bookkeeping(run, status, counters, buffer, now)
        digest = ""
        if totals.digests:
            digest = hashlib.sha256("\n".join(sorted(totals.digests)).encode()).hexdigest()
        run = self._finish(run, status, counters, digest=digest)
        if not dry_run:
            transaction.on_commit(lambda: buffer.flush(source=self.source, run_id=run.pk, user=self.user))
        return run

    def _set_source_status(self, status: str, now: datetime) -> None:
        mapping = {
            RunStatus.STATUS_OK: DNSSourceStatusChoices.STATUS_OK,
            RunStatus.STATUS_PARTIAL: DNSSourceStatusChoices.STATUS_PARTIAL,
            RunStatus.STATUS_FAILED: DNSSourceStatusChoices.STATUS_FAILED,
            RunStatus.STATUS_HELD: DNSSourceStatusChoices.STATUS_HELD,
        }
        values: dict[str, Any] = {"status": mapping[status]}
        if status in (RunStatus.STATUS_OK, RunStatus.STATUS_PARTIAL):
            values["last_success"] = now
        # Queryset update: no signals, so no ObjectChange for the configuration object (ADR-0006, A7).
        DNSSource.objects.filter(pk=self.source.pk).update(**values)

    def _failure_bookkeeping(
        self, run: SyncRun, status: str, counters: dict[str, Any], buffer: EventBuffer, now: datetime
    ) -> None:
        fingerprint = findings.unreachable_fingerprint(self.source.pk)
        if status != RunStatus.STATUS_FAILED:
            if status in (RunStatus.STATUS_OK, RunStatus.STATUS_PARTIAL):
                findings.resolve_findings(kind=findings.KIND_SOURCE_UNREACHABLE, fingerprints=[fingerprint])
            return
        details = {"source": self.source.name, "run": run.pk, "error": counters.get("error") or {}}
        buffer.add(DNS_SYNC_FAILED, self.source, details)
        threshold = self.settings.failure_finding_after
        recent = list(
            SyncRun.objects.filter(source=self.source)
            .exclude(pk=run.pk)
            .exclude(status__in=(RunStatus.STATUS_SKIPPED, RunStatus.STATUS_RUNNING))
            .exclude(mode=SyncRunModeChoices.MODE_DRY_RUN)
            .order_by("-started", "-id")
            .values_list("status", flat=True)[: threshold - 1]
        )
        consecutive = 1 + len(recent) if all(s == RunStatus.STATUS_FAILED for s in recent) else 0
        if consecutive >= threshold:
            findings.upsert_finding(
                kind=findings.KIND_SOURCE_UNREACHABLE,
                fingerprint=fingerprint,
                severity=Severity.SEVERITY_HIGH,
                now=now,
                obj=self.source,
                view_id=self.source.view_id,
                details={**details, "consecutive_failures": consecutive},
            )

    def _finish(self, run: SyncRun, status: str, counters: dict[str, Any], *, digest: str = "") -> SyncRun:
        run.status = status
        run.finished = self.now()
        run.counters = counters
        run.snapshot_digest = digest
        run.save(update_fields=("status", "finished", "counters", "snapshot_digest"))
        self.log.info("source %s: run %s finished with status %s", self.source, run.pk, status)
        return run


def _correlation_settings() -> Any:
    from netbox_dns_inventory.correlation.run import get_correlation_settings  # noqa: PLC0415

    return get_correlation_settings()


_SUMMED = ("records", "added", "removed", "value_changed", "ttl_changed", "reappeared", "sightings_removed", "changes")


def _sum_zone_counters(zones: dict[str, dict[str, Any]]) -> dict[str, int]:
    return {key: sum(int(z.get(key) or 0) for z in zones.values()) for key in _SUMMED}
