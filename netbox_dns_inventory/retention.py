"""Retention (ADR-0012): prune old change rows, resolved findings, staging rows and sync runs.

Deletes run in batches (``prune_batch_size``), each batch its own short transaction, so a large backlog never holds
long locks. Nothing here creates ``ObjectChange`` rows: change rows, staging rows and sync runs are not change-logged
(ADR-0006), and the pruned findings are deleted outside any request, where NetBox records no change.

* ``DNSRecordChange`` rows older than ``change_retention_days`` (default 365).
* Findings resolved and not detected again for ``finding_retention_days`` (default 365; measured from
  ``last_seen``, the last detection).
* Staged records of runs that are no longer running or held.
* ``SyncRun`` rows started more than ``syncrun_retention_days`` ago (default 90), except running and held runs, the
  latest complete (ok or partial) run of every source, runs that are the last complete run of a zone, and runs still
  referenced by a sighting.
"""

from __future__ import annotations

import logging
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from typing import Any

from django.db import connection, transaction
from django.db.models import Exists, OuterRef, Subquery
from django.utils import timezone
from netbox.jobs import JobRunner, system_job

from netbox_dns_inventory.choices import DNSFindingStatusChoices as FindingStatus
from netbox_dns_inventory.choices import SyncRunStatusChoices as RunStatus
from netbox_dns_inventory.models import (
    DNSFinding,
    DNSRecordChange,
    DNSRecordSighting,
    SourceZoneState,
    SyncRun,
    SyncStagedRecord,
)
from netbox_dns_inventory.reports.settings import RetentionSettings, get_retention_settings

__all__ = ("PruneJob", "PruneResult", "prune")

logger = logging.getLogger(__name__)

C = DNSRecordChange._meta.db_table
S = SyncStagedRecord._meta.db_table
RUN = SyncRun._meta.db_table
_ACTIVE_RUNS = [RunStatus.STATUS_RUNNING, RunStatus.STATUS_HELD]
_COMPLETE_RUNS = (RunStatus.STATUS_OK, RunStatus.STATUS_PARTIAL)

SQL_CHANGES = f"""
    DELETE FROM {C} WHERE id IN (SELECT id FROM {C} WHERE at < %(cutoff)s ORDER BY id LIMIT %(batch)s)
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters
SQL_COUNT_CHANGES = f"SELECT count(*) FROM {C} WHERE at < %(cutoff)s"  # noqa: S608  # nosec B608

_STAGED_DONE = f"""
    SELECT s.id FROM {S} s JOIN {RUN} r ON r.id = s.run_id WHERE r.status <> ALL(%(active)s)
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters
SQL_STAGED = f"DELETE FROM {S} WHERE id IN ({_STAGED_DONE} ORDER BY s.id LIMIT %(batch)s)"  # noqa: S608  # nosec B608
SQL_COUNT_STAGED = f"SELECT count(*) FROM ({_STAGED_DONE}) AS done"  # noqa: S608  # nosec B608


@dataclass
class PruneResult:
    """Rows deleted (or, in a dry run, that would be deleted) per kind."""

    changes: int = 0
    findings: int = 0
    staged: int = 0
    runs: int = 0
    dry_run: bool = False

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _scalar(sql: str, params: dict[str, Any]) -> int:
    with connection.cursor() as cursor:
        cursor.execute(sql, params)
        return int(cursor.fetchone()[0])


def _batched_sql(sql: str, params: dict[str, Any], batch: int) -> int:
    total = 0
    while True:
        with transaction.atomic(), connection.cursor() as cursor:
            cursor.execute(sql, {**params, "batch": batch})
            deleted = int(cursor.rowcount)
        total += deleted
        if deleted < batch:
            return total


def _batched_orm(queryset: Any, batch: int) -> int:
    """Delete the rows of ``queryset`` through the ORM (related rows are handled by Django), ``batch`` at a time."""
    total = 0
    model = queryset.model
    while True:
        pks = list(queryset.values_list("pk", flat=True).order_by("pk")[:batch])
        if not pks:
            return total
        with transaction.atomic():
            model.objects.filter(pk__in=pks).delete()
        total += len(pks)
        if len(pks) < batch:
            return total


def prunable_findings(cutoff: datetime) -> Any:
    return DNSFinding.objects.filter(status=FindingStatus.STATUS_RESOLVED, last_seen__lt=cutoff)


def prunable_runs(cutoff: datetime) -> Any:
    latest_complete = (
        SyncRun.objects.filter(source_id=OuterRef("source_id"), status__in=_COMPLETE_RUNS)
        .order_by("-started", "-id")
        .values("pk")[:1]
    )
    return (
        SyncRun.objects.filter(started__lt=cutoff)
        .exclude(status__in=_ACTIVE_RUNS)
        .exclude(pk=Subquery(latest_complete))
        .exclude(Exists(SourceZoneState.objects.filter(last_complete_run_id=OuterRef("pk"))))
        .exclude(Exists(DNSRecordSighting.objects.filter(last_run_id=OuterRef("pk"))))
    )


def prune(
    *,
    now: datetime | None = None,
    settings: RetentionSettings | None = None,
    dry_run: bool = False,
    log: logging.Logger | None = None,
) -> PruneResult:
    """Apply the retention periods. With ``dry_run`` only count what would be deleted."""
    log = log or logger
    now = now or timezone.now()
    settings = settings or get_retention_settings()
    batch = settings.batch_size
    change_cutoff = {"cutoff": now - timedelta(days=settings.change_days)}
    finding_cutoff = now - timedelta(days=settings.finding_days)
    run_cutoff = now - timedelta(days=settings.syncrun_days)
    staged = {"active": list(_ACTIVE_RUNS)}
    result = PruneResult(dry_run=dry_run)
    if dry_run:
        result.changes = _scalar(SQL_COUNT_CHANGES, change_cutoff)
        result.findings = prunable_findings(finding_cutoff).count()
        result.staged = _scalar(SQL_COUNT_STAGED, staged)
        result.runs = prunable_runs(run_cutoff).count()
    else:
        result.changes = _batched_sql(SQL_CHANGES, change_cutoff, batch)
        result.findings = _batched_orm(prunable_findings(finding_cutoff), batch)
        result.staged = _batched_sql(SQL_STAGED, staged, batch)
        result.runs = _batched_orm(prunable_runs(run_cutoff), batch)
    log.info("retention%s: %s", " (dry run)" if dry_run else "", result.as_dict())
    return result


class PruneJob(JobRunner):
    """Daily housekeeping: apply the retention periods of ADR-0012."""

    class Meta:
        name = "DNS inventory housekeeping"

    def run(self, *args: Any, **kwargs: Any) -> None:
        result = prune(dry_run=bool(kwargs.get("dry_run")), log=self.logger)
        self.job.data = result.as_dict()


_interval = get_retention_settings().interval
if _interval > 0:
    system_job(interval=_interval)(PruneJob)
