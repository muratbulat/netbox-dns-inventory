"""Source health and change counters for the dashboard widgets, the health page and the metrics endpoint.

Everything is read through ``restrict(user, "view")``: a user sees the sources, runs, zone states, sightings and
findings the object permissions allow, and the numbers are computed from exactly those rows. The queries are
aggregates; their number does not depend on the number of sources, servers or records.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from django.db.models import Count, Max, Q, Sum, Window
from django.db.models.functions import RowNumber
from django.utils import timezone

from netbox_dns_inventory.choices import DNSFindingStatusChoices as FindingStatus
from netbox_dns_inventory.choices import SyncRunStatusChoices as RunStatus
from netbox_dns_inventory.conf import plugin_setting
from netbox_dns_inventory.models import (
    DNSFinding,
    DNSRecordChange,
    DNSRecordSighting,
    DNSSource,
    SourceZoneState,
    SyncRun,
)

__all__ = (
    "DIVERGENCE_SCAN_LIMIT",
    "FAILED_STATES",
    "Health",
    "ServerHealth",
    "SourceHealth",
    "changes_last_24h",
    "findings_per_kind",
    "recent_runs",
    "source_health",
)

DIVERGENCE_SCAN_LIMIT = 20000
FAILED_STATES = (RunStatus.STATUS_FAILED, RunStatus.STATUS_PARTIAL)
OPEN_STATES = (FindingStatus.STATUS_OPEN, FindingStatus.STATUS_ACKNOWLEDGED)


@dataclass
class SourceHealth:
    source: DNSSource
    last_run_status: str = ""
    last_run_at: datetime | None = None
    last_duration: float | None = None
    records: int = 0
    zones: int = 0
    zones_failing: int = 0
    runs_considered: int = 0
    runs_failed: int = 0


@dataclass
class ServerHealth:
    source: str
    source_id: int
    server: str
    records: int = 0
    last_seen: datetime | None = None
    divergences: int = 0


@dataclass
class Health:
    sources: list[SourceHealth] = field(default_factory=list)
    servers: list[ServerHealth] = field(default_factory=list)
    window: int = 10
    divergence_truncated: bool = False


def recent_runs() -> int:
    """Runs per source that count towards "failures in the last N runs"."""
    try:
        return max(1, min(int(plugin_setting("health_recent_runs")), 100))
    except (TypeError, ValueError):
        return 10


def source_health(user: Any, *, servers: bool = True, run_horizon_days: int | None = None) -> Health:
    """Health of every source the user may view, and (``servers=True``) of every server a visible sighting names.

    ``run_horizon_days`` bounds the runs that are ranked to those started in the last N days (a source without such a
    run then shows no last run); the dashboards read all runs, the metrics endpoint only needs the recent ones.
    """
    window = recent_runs()
    health = Health(window=window)
    sources = list(DNSSource.objects.restrict(user, "view").order_by("name"))
    if not sources:
        return health
    ids = [s.pk for s in sources]
    rows = {s.pk: SourceHealth(source=s) for s in sources}

    # The newest run of every source (status, start, duration) and the failures among the newest N runs.
    runs = SyncRun.objects.restrict(user, "view").filter(source_id__in=ids)
    if run_horizon_days is not None:
        runs = runs.filter(started__gte=timezone.now() - timedelta(days=run_horizon_days))
    ranked = runs.annotate(rank=Window(RowNumber(), partition_by="source_id", order_by=["-started", "-pk"]))
    for source_id, status, started, finished, rank in ranked.filter(rank__lte=window).values_list(
        "source_id", "status", "started", "finished", "rank"
    ):
        row = rows[source_id]
        row.runs_considered += 1
        row.runs_failed += status in FAILED_STATES
        if rank == 1:
            row.last_run_status, row.last_run_at = status, started
            row.last_duration = (finished - started).total_seconds() if finished else None

    for source_id, zones, records, failing in (
        SourceZoneState.objects.restrict(user, "view")
        .filter(source_id__in=ids)
        .order_by()
        .values_list("source_id")
        .annotate(
            zones=Count("pk"),
            records=Sum("record_count"),
            failing=Count("pk", filter=Q(last_attempt_status__in=FAILED_STATES)),
        )
    ):
        row = rows[source_id]
        row.zones, row.records, row.zones_failing = zones, int(records or 0), failing
    health.sources = [rows[pk] for pk in ids]
    if not servers:
        return health

    # Servers: what the sightings name. Replica divergence is counted per server that misses a record.
    by_server = {
        (source_id, server): ServerHealth(
            source=name, source_id=source_id, server=server, records=count, last_seen=seen
        )
        for source_id, name, server, count, seen in (
            DNSRecordSighting.objects.restrict(user, "view")
            .filter(source_id__in=ids)
            .order_by()
            .values("source_id", "source__name", "server")
            .annotate(n=Count("pk"), seen=Max("last_seen"))
            .values_list("source_id", "source__name", "server", "n", "seen")
        )
    }
    missing = _missing_per_server(user)
    health.divergence_truncated = missing.pop(None, 0) > 0
    for (_source_id, server), server_row in by_server.items():
        server_row.divergences = missing.get(server, 0)
    health.servers = sorted(by_server.values(), key=lambda r: (r.source.lower(), r.server.lower()))
    return health


def _missing_per_server(user: Any) -> dict[Any, int]:
    """Open replica-divergence findings per server that lacks the record; ``None`` key: the scan was cut short."""
    counts: dict[Any, int] = {}
    queryset = DNSFinding.objects.restrict(user, "view").filter(kind="replica_divergence", status__in=OPEN_STATES)
    scan = queryset.order_by("pk").values_list("details__missing_on", flat=True)[: DIVERGENCE_SCAN_LIMIT + 1]
    for seen, missing_on in enumerate(scan, start=1):
        if seen > DIVERGENCE_SCAN_LIMIT:
            counts[None] = 1
            break
        if isinstance(missing_on, list):
            for server in missing_on:
                if isinstance(server, str):
                    counts[server] = counts.get(server, 0) + 1
    return counts


def changes_last_24h(user: Any, now: datetime | None = None) -> dict[str, int]:
    """Number of visible record changes per action in the last 24 hours."""
    since = (now or timezone.now()) - timedelta(hours=24)
    return dict(
        DNSRecordChange.objects.restrict(user, "view")
        .filter(at__gte=since)
        .order_by()
        .values_list("action")
        .annotate(n=Count("pk"))
    )


def findings_per_kind(user: Any) -> dict[str, int]:
    """Open findings per kind (``restrict()`` keeps findings visible together with their target)."""
    queryset = DNSFinding.objects.restrict(user, "view").filter(status__in=OPEN_STATES)
    return dict(queryset.order_by().values_list("kind").annotate(n=Count("pk")))
