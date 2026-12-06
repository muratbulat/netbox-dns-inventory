"""Background jobs (documented ``netbox.jobs.JobRunner`` API): one job per source run, periodic from ``sync_interval``."""

from __future__ import annotations

import zlib
from datetime import timedelta
from typing import Any

from core.choices import JobStatusChoices
from core.exceptions import JobFailed
from django.db import connection, transaction
from django.utils import timezone
from netbox.jobs import JobRunner

from netbox_dns_inventory.choices import SyncRunModeChoices
from netbox_dns_inventory.choices import SyncRunStatusChoices as RunStatus
from netbox_dns_inventory.models import DNSSource, SyncRun

from .engine import SyncEngine

_SCHEDULE_LOCK = zlib.crc32(b"netbox_dns_inventory.schedule") & 0x7FFFFFFF


class SourceSyncJob(JobRunner):
    """Synchronize one DNS source, or apply the staged snapshot of a held run (``approve_run``)."""

    class Meta:
        name = "DNS source synchronization"

    def run(self, *args: Any, **kwargs: Any) -> None:
        source = self.job.object
        if not isinstance(source, DNSSource):
            raise JobFailed()
        engine = SyncEngine(source, job=self.job, user=self.job.user, log=self.logger, payload=kwargs.get("payload"))
        approve_run = kwargs.get("approve_run")
        if approve_run is not None:
            held = SyncRun.objects.get(pk=int(approve_run), source=source)
            engine.approve(held)
            return
        mode = SyncRunModeChoices.MODE_SERIAL_GATED if self.job.interval else SyncRunModeChoices.MODE_FULL
        result = engine.run(dry_run=bool(kwargs.get("dry_run")), mode=mode)
        self.job.data = {"sync_run": result.pk, "status": result.status, "counters": result.counters}
        if result.status == RunStatus.STATUS_FAILED:
            raise JobFailed()


def enqueue_sync(
    source: DNSSource,
    *,
    user: Any = None,
    dry_run: bool = False,
    payload: bytes | str | None = None,
    immediate: bool = False,
) -> Any:
    """Enqueue (or with ``immediate`` run synchronously) a manual synchronization of ``source``."""
    kwargs: dict[str, Any] = {"dry_run": dry_run}
    if payload is not None:
        kwargs["payload"] = payload
    return SourceSyncJob.enqueue(instance=source, user=user, immediate=immediate, **kwargs)


def enqueue_approval(run: SyncRun, *, user: Any = None, immediate: bool = False) -> Any:
    """Enqueue the application of a held run's staged snapshot."""
    return SourceSyncJob.enqueue(instance=run.source, user=user, immediate=immediate, approve_run=run.pk)


def schedule_source(source: DNSSource) -> None:
    """Keep exactly one periodic job per enabled source with a ``sync_interval``; remove it otherwise.

    Manual jobs (no interval) are never touched. Serialized per source with a transaction-level advisory lock.
    """
    if source.pk is None:
        return
    with transaction.atomic():
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_advisory_xact_lock(%s, %s)", [_SCHEDULE_LOCK, int(source.pk)])
        periodic = SourceSyncJob.get_jobs(source).filter(
            status__in=(JobStatusChoices.STATUS_PENDING, JobStatusChoices.STATUS_SCHEDULED),
            interval__isnull=False,
        )
        wanted = source.sync_interval if source.enabled and source.sync_interval else None
        if wanted is not None and periodic.filter(interval=wanted).exists():
            return
        for job in periodic:
            job.delete()
        if wanted is not None:
            SourceSyncJob.enqueue(
                instance=source,
                interval=wanted,
                schedule_at=timezone.now() + timedelta(minutes=wanted),
            )
