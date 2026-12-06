"""Retention (ADR-0012): record changes, resolved findings, staging rows and sync runs; ``dnsinv_prune``."""

from __future__ import annotations

from datetime import timedelta
from io import StringIO

from django.core.management import call_command
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext

from netbox_dns_inventory.models import DNSFinding, DNSRecordChange, SyncRun, SyncStagedRecord
from netbox_dns_inventory.reports.settings import RetentionSettings
from netbox_dns_inventory.retention import PruneJob, prune
from netbox_dns_inventory.tests.helpers import (
    NOW,
    make_change,
    make_record,
    make_rrset,
    make_run,
    make_sighting,
    make_source,
    make_state,
    make_zone,
)

SETTINGS = RetentionSettings(change_days=365, finding_days=365, syncrun_days=90, batch_size=2, interval=0)


def _staged(run: SyncRun, zone: object, n: int) -> None:
    for i in range(n):
        SyncStagedRecord.objects.create(
            run=run,
            zone=zone,
            fqdn=f"h{i}.example.com.",
            fqdn_ci=f"h{i}.example.com.",
            fqdn_rev=f"com.example.h{i}",
            rrtype=1,
            rdata_text="192.0.2.1",
            rdata_digest=b"\x00" * 32,
            server="dns1.internal.example",
        )


def _finding(status: str, last_seen_days: int, n: int) -> DNSFinding:
    return DNSFinding.objects.create(
        kind="unused_candidate",
        fingerprint=f"z0:r{n}",
        status=status,
        first_seen=NOW - timedelta(days=last_seen_days),
        last_seen=NOW - timedelta(days=last_seen_days),
    )


class PruneTest(TestCase):
    def setUp(self) -> None:
        self.zone = make_zone()
        self.rrset = make_rrset(self.zone)
        self.source = make_source()

    def test_changes_older_than_the_retention_are_deleted_in_batches(self) -> None:
        old = [make_change(self.rrset, at=NOW - timedelta(days=366 + i)) for i in range(5)]
        recent = make_change(self.rrset, at=NOW - timedelta(days=364))
        result = prune(now=NOW, settings=SETTINGS)
        self.assertEqual(result.changes, 5)
        self.assertFalse(DNSRecordChange.objects.filter(pk__in=[c.pk for c in old]).exists())
        self.assertTrue(DNSRecordChange.objects.filter(pk=recent.pk).exists())

    def test_only_old_resolved_findings_are_deleted(self) -> None:
        gone = _finding("resolved", 400, 1)
        kept = [_finding("resolved", 10, 2), _finding("open", 400, 3), _finding("suppressed", 400, 4)]
        result = prune(now=NOW, settings=SETTINGS)
        self.assertEqual(result.findings, 1)
        self.assertFalse(DNSFinding.objects.filter(pk=gone.pk).exists())
        self.assertEqual(DNSFinding.objects.filter(pk__in=[f.pk for f in kept]).count(), 3)

    def test_staging_rows_of_finished_runs_only(self) -> None:
        done = make_run(self.source, status="ok")
        held = make_run(self.source, status="held")
        running = make_run(self.source, status="running")
        _staged(done, self.zone, 3)
        _staged(held, self.zone, 2)
        _staged(running, self.zone, 1)
        result = prune(now=NOW, settings=SETTINGS)
        self.assertEqual(result.staged, 3)
        self.assertEqual(SyncStagedRecord.objects.filter(run=done).count(), 0)
        self.assertEqual(SyncStagedRecord.objects.filter(run__in=[held, running]).count(), 3)

    def test_runs_keep_the_last_complete_and_referenced_ones(self) -> None:
        old = NOW - timedelta(days=200)
        prunable = [make_run(self.source, status="failed", started=old - timedelta(hours=i)) for i in range(3)]
        superseded = make_run(self.source, status="ok", started=old - timedelta(days=1))
        last_complete = make_run(self.source, status="ok", started=old)
        held = make_run(self.source, status="held", started=old - timedelta(days=2))
        referenced_by_state = make_run(self.source, status="partial", started=old - timedelta(days=3))
        make_state(self.source, self.zone, last_complete_run=referenced_by_state)
        referenced_by_sighting = make_run(self.source, status="ok", started=old - timedelta(days=4))
        make_sighting(make_record(self.rrset), self.source, referenced_by_sighting)
        recent = make_run(self.source, status="failed", started=NOW - timedelta(days=10))

        result = prune(now=NOW, settings=SETTINGS)
        self.assertEqual(result.runs, 4)
        remaining = set(SyncRun.objects.values_list("pk", flat=True))
        self.assertTrue(remaining.isdisjoint({r.pk for r in [*prunable, superseded]}))
        for run in (last_complete, held, referenced_by_state, referenced_by_sighting, recent):
            self.assertIn(run.pk, remaining)

    def test_dry_run_counts_without_deleting(self) -> None:
        make_change(self.rrset, at=NOW - timedelta(days=400))
        _finding("resolved", 400, 9)
        _staged(make_run(self.source, status="failed", started=NOW - timedelta(days=200)), self.zone, 1)
        make_run(self.source, status="ok", started=NOW)
        result = prune(now=NOW, settings=SETTINGS, dry_run=True)
        self.assertTrue(result.dry_run)
        self.assertEqual((result.changes, result.findings, result.staged, result.runs), (1, 1, 1, 1))
        self.assertEqual(DNSRecordChange.objects.count(), 1)
        self.assertEqual(DNSFinding.objects.count(), 1)
        self.assertEqual(SyncStagedRecord.objects.count(), 1)

    def test_query_count_is_bounded_by_batches_not_rows(self) -> None:
        for i in range(20):
            make_change(self.rrset, at=NOW - timedelta(days=400 + i))
        wide = RetentionSettings(change_days=365, finding_days=365, syncrun_days=90, batch_size=1000, interval=0)
        with CaptureQueriesContext(connection) as ctx:
            result = prune(now=NOW, settings=wide)
        self.assertEqual(result.changes, 20)
        self.assertLess(len(ctx.captured_queries), 20)

    def test_prune_job(self) -> None:
        make_change(self.rrset, at=NOW - timedelta(days=4000))
        from core.models import Job  # noqa: PLC0415

        job = PruneJob.enqueue(immediate=True)
        job = Job.objects.get(pk=job.pk)
        self.assertEqual(job.data["changes"], 1)


class PruneCommandTest(TestCase):
    def test_dry_run_and_real_run(self) -> None:
        rrset = make_rrset()
        make_change(rrset, at=NOW - timedelta(days=4000))
        out = StringIO()
        call_command("dnsinv_prune", "--dry-run", stdout=out)
        self.assertIn("would delete: 1 record changes", out.getvalue())
        self.assertEqual(DNSRecordChange.objects.count(), 1)
        out = StringIO()
        call_command("dnsinv_prune", stdout=out)
        self.assertIn("deleted: 1 record changes", out.getvalue())
        self.assertEqual(DNSRecordChange.objects.count(), 0)
