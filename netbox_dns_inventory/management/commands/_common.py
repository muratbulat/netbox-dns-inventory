"""Helpers shared by the management commands."""

from __future__ import annotations

import time
from typing import Any

from core.choices import JobStatusChoices
from django.core.management.base import BaseCommand, CommandError

from netbox_dns_inventory.models import DNSSource, SyncRun


def get_source(reference: str) -> DNSSource:
    """Find a source by name, or by numeric ID when no source has that name."""
    source: DNSSource | None = DNSSource.objects.filter(name=reference).first()
    if source is None and reference.isdigit():
        source = DNSSource.objects.filter(pk=int(reference)).first()
    if source is None:
        raise CommandError(f"DNS source {reference!r} does not exist")
    return source


def report(command: BaseCommand, job: Any, *, wait: bool, timeout: float, poll: float = 2.0) -> None:
    """Print the job, optionally wait for it, and print the resulting sync run."""
    command.stdout.write(f"job {job.pk} ({job.job_id}): {job.status}")
    if wait:
        deadline = time.monotonic() + timeout
        while job.status not in JobStatusChoices.TERMINAL_STATE_CHOICES:
            if time.monotonic() > deadline:
                raise CommandError(f"job {job.pk} did not finish within {timeout:.0f} seconds")
            time.sleep(poll)
            job.refresh_from_db()
        command.stdout.write(f"job {job.pk}: {job.status}")
    run_id = (job.data or {}).get("sync_run") if isinstance(job.data, dict) else None
    run = SyncRun.objects.filter(pk=run_id).first() if run_id else None
    if run is not None:
        totals = (run.counters or {}).get("totals", {})
        summary = ", ".join(f"{key}={value}" for key, value in sorted(totals.items()))
        command.stdout.write(f"sync run {run.pk}: {run.status} ({summary})")
    if job.status in (JobStatusChoices.STATUS_FAILED, JobStatusChoices.STATUS_ERRORED):
        raise CommandError(f"job {job.pk} ended with status {job.status}")
