"""Sync engine behaviour beyond the acceptance criteria: dry run, locks, retries, scopes, replicas, gating, guards."""

from __future__ import annotations

from typing import Any
from unittest import mock

from django.db import connection, connections, transaction
from django.test.utils import CaptureQueriesContext

from netbox_dns_inventory.choices import DNSRecordChangeActionChoices as Action
from netbox_dns_inventory.choices import DNSRecordStateChoices as State
from netbox_dns_inventory.choices import SyncRunStatusChoices as RunStatus
from netbox_dns_inventory.models import (
    DNSFinding,
    DNSRecord,
    DNSRecordChange,
    DNSRecordSighting,
    DNSRRset,
    DNSView,
    DNSZone,
    SourceZoneState,
    SyncStagedRecord,
    ZoneGroup,
)
from netbox_dns_inventory.normalize import rrset_content_hash
from netbox_dns_inventory.providers import TransientError, ZoneError
from netbox_dns_inventory.sync import locks, reconcile
from netbox_dns_inventory.sync.engine import ApprovalError, SyncBusy

from .base import SOA, T0, SyncTestCase, a_records, settings

ZONE = "example.test."


class DryRunTest(SyncTestCase):
    def test_dry_run_reports_the_diff_and_changes_nothing(self) -> None:
        source = self.make_source()
        self.make_zone(ZONE)
        provider = self.provider(source)
        provider.set_zone(ZONE, [SOA, *a_records("host", 5)])
        self.sync(source)
        provider.set_zone(ZONE, [SOA, *a_records("host", 4), ("new", "A", 60, "198.51.100.7")])
        state = SourceZoneState.objects.get()
        changes = DNSRecordChange.objects.count()
        with mock.patch("netbox_dns_inventory.events._flush") as flush:
            run = self.sync(source, dry_run=True)
        flush.assert_not_called()
        self.assertEqual(run.mode, "dry_run")
        self.assertEqual(run.status, RunStatus.STATUS_OK)
        self.assertEqual(run.counters["totals"]["added"], 1)
        self.assertEqual(run.counters["totals"]["removed"], 1)
        self.assertEqual(DNSRecordChange.objects.count(), changes)
        self.assertEqual(DNSRecord.objects.filter(state=State.STATE_PRESENT).count(), 5)
        self.assertFalse(DNSRecord.objects.filter(rdata_text="198.51.100.7").exists())
        self.assertFalse(SyncStagedRecord.objects.exists())
        state.refresh_from_db()
        self.assertEqual(SourceZoneState.objects.get().last_complete_run_id, state.last_complete_run_id)

    def test_dry_run_reports_would_hold(self) -> None:
        source = self.make_source()
        self.make_zone(ZONE)
        provider = self.provider(source)
        provider.set_zone(ZONE, [SOA, *a_records("host", 10)])
        self.sync(source)
        provider.set_zone(ZONE, [SOA, *a_records("host", 2)])
        run = self.sync(source, dry_run=True)
        self.assertEqual(run.counters["zones"][ZONE]["status"], "would_hold")
        self.assertEqual(run.counters["zones"][ZONE]["removed"], 8)
        self.assertEqual(DNSRecordSighting.objects.count(), 10)
        self.assertFalse(DNSFinding.objects.filter(kind="mass_deletion_held").exists())


class LockTest(SyncTestCase):
    def test_busy_lock_skips_the_run(self) -> None:
        source = self.make_source()
        self.make_zone(ZONE)
        self.provider(source).set_zone(ZONE, [SOA, *a_records("host", 3)])
        other = connections.create_connection("default")
        try:
            with other.cursor() as cursor:
                cursor.execute("SELECT pg_advisory_lock(%s, %s)", [locks.LOCK_NAMESPACE, source.pk])
            run = self.sync(source)
            self.assertEqual(run.status, RunStatus.STATUS_SKIPPED)
            self.assertEqual(run.counters, {"reason": "already running"})
            self.assertFalse(DNSRecord.objects.exists())
            self.assertEqual(self.provider(source).fetches, [])
            held = self.make_held_run(source)
            with self.assertRaises(SyncBusy):
                self.engine(source).approve(held)
        finally:
            other.close()
        self.assertEqual(self.sync(source).status, RunStatus.STATUS_OK)

    def make_held_run(self, source: Any) -> Any:
        from netbox_dns_inventory.models import SyncRun  # noqa: PLC0415

        return SyncRun.objects.create(source=source, started=self.clock.value, status=RunStatus.STATUS_HELD)

    def test_lock_is_released_after_a_run(self) -> None:
        source = self.make_source()
        self.make_zone(ZONE)
        self.provider(source).set_zone(ZONE, [SOA])
        self.sync(source)
        self.assertTrue(locks.try_lock(source.pk))
        locks.unlock(source.pk)


class RetryTest(SyncTestCase):
    def test_transient_errors_are_retried_with_backoff_and_jitter(self) -> None:
        source = self.make_source()
        self.make_zone(ZONE)
        provider = self.provider(source)
        provider.set_zone(ZONE, [SOA, *a_records("host", 3)])
        provider.failures[ZONE] = [TransientError("timeout"), TransientError("timeout")]
        run = self.sync(source, conf=settings(retry_backoff_seconds=1.0))
        self.assertEqual(run.status, RunStatus.STATUS_OK)
        self.assertEqual(self.sleeps, [1.5, 2.5])  # base * 2**n + base * jitter(0.5)
        self.assertEqual(run.counters["zones"][ZONE]["attempts"], 3)
        self.assertEqual(DNSRecord.objects.count(), 3)

    def test_exhausted_retries_fail_the_zone_and_delete_nothing(self) -> None:
        source = self.make_source()
        self.make_zone(ZONE)
        provider = self.provider(source)
        provider.set_zone(ZONE, [SOA, *a_records("host", 3)])
        self.sync(source)
        provider.failures[ZONE] = [TransientError("timeout")] * 4
        run = self.sync(source, conf=settings(retry_backoff_seconds=1.0))
        self.assertEqual(run.status, RunStatus.STATUS_FAILED)
        self.assertEqual(len(self.sleeps), 3)
        self.assertEqual(run.counters["zones"][ZONE]["error"], "TransientError")
        self.assertEqual(DNSRecordSighting.objects.count(), 3)
        self.assertEqual(SourceZoneState.objects.get().last_attempt_status, RunStatus.STATUS_FAILED)
        self.assertFalse(SyncStagedRecord.objects.exists())

    def test_one_failed_zone_makes_a_partial_run(self) -> None:
        source = self.make_source()
        self.make_zone(ZONE)
        self.make_zone("example.net.")
        provider = self.provider(source)
        provider.set_zone(ZONE, [SOA, *a_records("host", 3)])
        provider.set_zone("example.net.", [SOA, ("www", "A", 60, "203.0.113.5")])
        self.sync(source)
        provider.set_zone(ZONE, [SOA])
        provider.failures[ZONE] = [ZoneError("refused")]
        provider.set_zone("example.net.", [SOA, ("www", "A", 60, "203.0.113.6")])
        run = self.sync(source)
        self.assertEqual(run.status, RunStatus.STATUS_PARTIAL)
        self.assertEqual(DNSRecordSighting.objects.filter(record__rrset__zone__name=ZONE).count(), 3)
        self.assertTrue(DNSRecord.objects.filter(rdata_text="203.0.113.6", state=State.STATE_PRESENT).exists())
        self.assertEqual(self.sleeps, [])  # ZoneError is not transient


class ValidationTest(SyncTestCase):
    def test_missing_soa_rejects_an_authoritative_zone(self) -> None:
        source = self.make_source()
        self.make_zone(ZONE)
        provider = self.provider(source)
        provider.set_zone(ZONE, [SOA, *a_records("host", 3)])
        self.sync(source)
        provider.set_zone(ZONE, a_records("host", 3)[:1])
        run = self.sync(source)
        self.assertEqual(run.status, RunStatus.STATUS_FAILED)
        self.assertEqual(run.counters["zones"][ZONE]["error"], "missing_soa")
        self.assertEqual(DNSRecordSighting.objects.count(), 3)

    def test_soa_not_required_for_forwarders_or_when_disabled(self) -> None:
        source = self.make_source()
        DNSZone.objects.create(view=self.view, name=ZONE, kind="forwarder")
        self.provider(source).set_zone(ZONE, a_records("host", 2))
        self.assertEqual(self.sync(source).status, RunStatus.STATUS_OK)
        other = self.make_source()
        self.make_zone("example.net.")
        self.provider(other).set_zone("example.net.", a_records("h", 2))
        self.assertEqual(self.sync(other, conf=settings(require_soa=False)).status, RunStatus.STATUS_OK)

    def test_dnssec_types_dropped_invalid_counted_signed_flag_set(self) -> None:
        source = self.make_source()
        zone = self.make_zone(ZONE)
        rrsig = "A 13 2 300 20260401000000 20260301000000 12345 example.test. dGVzdA=="
        self.provider(source).set_zone(
            ZONE,
            [
                SOA,
                ("www", "A", 300, "192.0.2.1"),
                ("www", "RRSIG", 300, rrsig),
                ("bad", "A", 300, "not-an-address"),
                ("svc", "TYPE65280", 300, r"\# 2 abcd"),
            ],
        )
        run = self.sync(source)
        info = run.counters["zones"][ZONE]
        self.assertEqual(info["skipped_types"], 1)
        self.assertEqual(info["invalid"], 1)
        self.assertEqual(DNSRecord.objects.count(), 2)
        self.assertTrue(DNSRRset.objects.filter(rrtype=65280).exists())
        zone.refresh_from_db()
        self.assertTrue(zone.dnssec_signed)


class StateTransitionTest(SyncTestCase):
    def test_value_change_removal_stale_and_absent(self) -> None:
        source = self.make_source(stale_after=24)
        self.make_zone(ZONE)
        provider = self.provider(source)
        base = [SOA, *a_records("host", 9)]
        provider.set_zone(ZONE, [*base, ("www", "A", 300, "192.0.2.200"), ("www", "A", 300, "192.0.2.201")])
        self.sync(source)
        provider.set_zone(ZONE, [*base, ("www", "A", 300, "192.0.2.200"), ("www", "A", 300, "192.0.2.202")])
        self.clock.advance(hours=1)
        run = self.sync(source)
        actions = sorted(DNSRecordChange.objects.filter(run=run).values_list("action", flat=True))
        self.assertEqual(actions, [Action.ACTION_ADDED, Action.ACTION_REMOVED, Action.ACTION_VALUE_CHANGED])
        value = DNSRecordChange.objects.get(run=run, action=Action.ACTION_VALUE_CHANGED)
        self.assertEqual(value.before["removed"], ["192.0.2.201"])
        self.assertEqual(value.after["added"], ["192.0.2.202"])
        rrset = DNSRRset.objects.get(fqdn_ci="www.example.test.")
        digests = [
            bytes(d) for d in rrset.records.filter(sightings__isnull=False).values_list("rdata_digest", flat=True)
        ]
        self.assertEqual(bytes(rrset.content_hash), rrset_content_hash(digests))
        removed = DNSRecord.objects.get(rdata_text="192.0.2.201")
        self.assertEqual(removed.state, State.STATE_STALE)
        self.assertEqual(removed.stale_since, self.clock.value)

        self.clock.advance(hours=25)
        self.sync(source)
        removed.refresh_from_db()
        self.assertEqual(removed.state, State.STATE_ABSENT)

        # The record comes back: present again, one reappeared change, no "added".
        provider.set_zone(ZONE, [*base, ("www", "A", 300, "192.0.2.200"), ("www", "A", 300, "192.0.2.201")])
        self.clock.advance(hours=1)
        run = self.sync(source)
        removed.refresh_from_db()
        self.assertEqual(removed.state, State.STATE_PRESENT)
        self.assertIsNone(removed.stale_since)
        actions = sorted(DNSRecordChange.objects.filter(run=run, record=removed).values_list("action", flat=True))
        self.assertEqual(actions, [Action.ACTION_REAPPEARED])


class ScopeTest(SyncTestCase):
    def test_reconciling_one_scope_never_touches_another(self) -> None:
        source = self.make_source()
        self.make_zone(ZONE)
        provider = self.provider(source)
        provider.set_zone(ZONE, [SOA, *a_records("a", 10)], scope="branch-a")
        provider.set_zone(ZONE, [SOA, *a_records("b", 10)], scope="branch-b")
        self.sync(source)
        self.assertEqual(SourceZoneState.objects.filter(source=source).count(), 2)
        self.assertEqual(DNSRecordSighting.objects.filter(scope="branch-b").count(), 10)
        del provider.zones[("default", ZONE, "branch-b")]
        provider.set_zone(ZONE, [SOA, *a_records("a", 9)], scope="branch-a")
        self.clock.advance(hours=1)
        run = self.sync(source)
        self.assertEqual(run.status, RunStatus.STATUS_OK)
        self.assertEqual(DNSRecordSighting.objects.filter(scope="branch-a").count(), 9)
        self.assertEqual(DNSRecordSighting.objects.filter(scope="branch-b").count(), 10)
        state_b = SourceZoneState.objects.get(scope="branch-b")
        self.assertEqual(state_b.last_complete_at, T0)


class ReplicaTtlTest(SyncTestCase):
    def test_replicas_with_different_ttls_are_stable(self) -> None:
        group = ZoneGroup.objects.create(name="pair", slug="pair")
        self.make_zone(ZONE)
        first = self.make_source("ns1", zone_group=group)
        second = self.make_source("ns2", zone_group=group)
        self.provider(first).set_zone(ZONE, [SOA, ("www", "A", 300, "192.0.2.10", "ns1.example.test")])
        self.provider(second).set_zone(ZONE, [SOA, ("WWW", "A", 600, "192.0.2.10", "ns2.example.test")])
        self.sync(first)
        self.sync(second)
        changes = DNSRecordChange.objects.count()
        for _ in range(3):
            self.clock.advance(hours=1)
            self.sync(first)
            self.sync(second)
        self.assertEqual(DNSRecordChange.objects.count(), changes)
        record = DNSRecord.objects.get()
        self.assertEqual(record.ttl, 300)
        self.assertEqual(sorted(record.sightings.values_list("ttl", flat=True)), [300, 600])
        rrset = record.rrset
        self.assertEqual((rrset.ttl_min, rrset.ttl_max), (300, 600))
        self.assertFalse(DNSFinding.objects.filter(kind="replica_divergence").exists())

        # One replica changes its TTL: exactly one ttl_changed row, for that server.
        self.provider(second).set_zone(ZONE, [SOA, ("www", "A", 900, "192.0.2.10", "ns2.example.test")])
        run = self.sync(second)
        change = DNSRecordChange.objects.get(run=run)
        self.assertEqual(change.action, Action.ACTION_TTL_CHANGED)
        self.assertEqual(change.server, "ns2.example.test")
        self.assertEqual(change.before, {"ttl": 600})
        rrset.refresh_from_db()
        self.assertEqual(rrset.ttl_max, 900)


class SerialGatingTest(SyncTestCase):
    def test_unchanged_serial_skips_until_forced_refresh(self) -> None:
        source = self.make_source()
        self.make_zone(ZONE)
        provider = self.provider(source)
        provider.set_zone(ZONE, [SOA, *a_records("host", 3)], serial=5)
        conf = settings(forced_full_refresh_runs=3)
        self.sync(source, mode="serial_gated", conf=conf)
        self.assertEqual(len(provider.fetches), 1)
        for _ in range(2):
            self.clock.advance(hours=1)
            run = self.sync(source, mode="serial_gated", conf=conf)
            self.assertEqual(run.counters["zones"][ZONE]["status"], "unchanged")
        self.assertEqual(len(provider.fetches), 1)
        state = SourceZoneState.objects.get()
        self.assertEqual(state.skipped_runs, 2)
        self.assertEqual(state.last_complete_at, self.clock.value)
        self.clock.advance(hours=1)
        self.sync(source, mode="serial_gated", conf=conf)  # forced full refresh
        self.assertEqual(len(provider.fetches), 2)
        self.assertEqual(SourceZoneState.objects.get().skipped_runs, 0)
        provider.set_zone(ZONE, [SOA, *a_records("host", 4)], serial=6)
        self.sync(source, mode="serial_gated", conf=conf)
        self.assertEqual(len(provider.fetches), 3)
        self.assertEqual(DNSRecord.objects.count(), 4)

    def test_full_mode_always_fetches(self) -> None:
        source = self.make_source()
        self.make_zone(ZONE)
        provider = self.provider(source)
        provider.set_zone(ZONE, [SOA], serial=5)
        self.sync(source)
        self.sync(source)
        self.assertEqual(len(provider.fetches), 2)


class MappingTest(SyncTestCase):
    def test_named_views_unknown_views_and_unknown_zones(self) -> None:
        external = DNSView.objects.create(name="external", kind="external")
        source = self.make_source()
        self.make_zone(ZONE)
        DNSZone.objects.create(view=external, name=ZONE)
        provider = self.provider(source)
        provider.set_zone(ZONE, [SOA, ("www", "A", 60, "192.0.2.10")])
        provider.set_zone(ZONE, [SOA, ("www", "A", 60, "203.0.113.10")], view="external")
        provider.set_zone(ZONE, [SOA, ("www", "A", 60, "198.51.100.10")], view="lab")
        provider.set_zone("unknown.example.test.", [SOA])
        run = self.sync(source)
        self.assertEqual(run.status, RunStatus.STATUS_OK)
        self.assertEqual(run.counters["unmapped_views"], ["lab"])
        self.assertEqual(run.counters["unmapped_zones"], [f"{self.view.name}/unknown.example.test."])
        self.assertEqual(
            set(DNSRecord.objects.values_list("rrset__zone__view__name", "rdata_text")),
            {(self.view.name, "192.0.2.10"), ("external", "203.0.113.10")},
        )
        self.assertFalse(DNSZone.objects.filter(name="unknown.example.test.").exists())
        self.assertEqual(DNSFinding.objects.filter(kind="unmapped_view", status="open").count(), 1)
        self.assertEqual(DNSFinding.objects.filter(kind="unmapped_zone", status="open").count(), 1)

        del provider.zones[("default", "unknown.example.test.", "")]
        self.sync(source)
        self.assertEqual(DNSFinding.objects.filter(kind="unmapped_zone", status="resolved").count(), 1)


class ApprovalTest(SyncTestCase):
    def _held(self) -> tuple[Any, Any]:
        source = self.make_source()
        self.make_zone(ZONE)
        provider = self.provider(source)
        provider.set_zone(ZONE, [SOA, *a_records("host", 10)])
        self.sync(source)
        provider.set_zone(ZONE, [SOA, *a_records("host", 3)])
        held = self.sync(source)
        self.assertEqual(held.status, RunStatus.STATUS_HELD)
        return source, held

    def test_only_held_runs_can_be_approved(self) -> None:
        source, _held = self._held()
        ok = self.sync(source, conf=settings(mass_delete_threshold=1.0))
        with self.assertRaises(ApprovalError):
            self.engine(source).approve(ok)

    def test_superseded_held_run_cannot_be_applied(self) -> None:
        source, held = self._held()
        self.assertEqual(self.sync(source, conf=settings(mass_delete_threshold=1.0)).status, RunStatus.STATUS_OK)
        with self.assertRaises(ApprovalError):
            self.engine(source).approve(held)

    def test_a_newer_held_run_replaces_the_older_snapshot(self) -> None:
        source, held = self._held()
        newer = self.sync(source)
        self.assertEqual(newer.status, RunStatus.STATUS_HELD)
        self.assertFalse(SyncStagedRecord.objects.filter(run=held).exists())
        with self.assertRaises(ApprovalError):
            self.engine(source).approve(held)
        self.assertEqual(DNSFinding.objects.filter(kind="mass_deletion_held").count(), 1)


class EventTest(SyncTestCase):
    def test_events_wait_for_the_commit(self) -> None:
        source = self.make_source()
        self.make_zone(ZONE)
        self.provider(source).set_zone(ZONE, [SOA, ("www", "A", 60, "192.0.2.1")])
        with mock.patch("netbox_dns_inventory.events._flush") as flush:
            with self.captureOnCommitCallbacks(execute=False) as callbacks:
                self.engine(source).run()
            flush.assert_not_called()
            for callback in callbacks:
                callback()
            flush.assert_called_once()

    def test_rolled_back_runs_emit_nothing(self) -> None:
        source = self.make_source()
        self.make_zone(ZONE)
        self.provider(source).set_zone(ZONE, [SOA, ("www", "A", 60, "192.0.2.1")])
        with mock.patch("netbox_dns_inventory.events._flush") as flush, self.captureOnCommitCallbacks(execute=True):
            try:
                with transaction.atomic():
                    self.engine(source).run()
                    raise RuntimeError("abort")
            except RuntimeError:
                pass
        flush.assert_not_called()
        self.assertFalse(DNSRecord.objects.exists())

    def test_large_runs_emit_one_summary_per_event_type(self) -> None:
        source = self.make_source()
        self.make_zone(ZONE)
        self.provider(source).set_zone(ZONE, [SOA, *a_records("host", 20)])
        with mock.patch("netbox_dns_inventory.events._flush") as flush:
            self.sync(source, conf=settings(max_events_per_run=5))
        contexts = [ctx for call in flush.call_args_list for ctx in call.args[0]]
        self.assertEqual(len(contexts), 1)
        self.assertEqual(contexts[0]["event_type"], "dns_record_added")
        self.assertEqual(contexts[0]["data"]["count"], 20)
        self.assertTrue(contexts[0]["data"]["summary"])
        self.assertEqual(contexts[0]["object_id"], source.pk)


class QueryCountTest(SyncTestCase):
    """The number of statements per zone does not depend on the zone size."""

    def _count(self, n: int) -> tuple[int, int, int]:
        source = self.make_source()
        zone = f"z{n}.example.test."
        self.make_zone(zone)
        provider = self.provider(source)
        provider.set_zone(zone, [SOA, *a_records("host", n)])
        with CaptureQueriesContext(connection) as first:
            self.sync(source)
        with CaptureQueriesContext(connection) as unchanged:
            self.sync(source)
        records = a_records("host", n)
        records[0] = ("host0", "A", 300, "203.0.113.250")
        provider.set_zone(zone, [SOA, *records])
        with CaptureQueriesContext(connection) as changed:
            self.sync(source)
        return len(first), len(unchanged), len(changed)

    def test_query_count_is_constant_for_10_and_1000_records(self) -> None:
        # Statistics are refreshed whenever rows are written, so both sizes issue the same statements (and the test
        # does not depend on whatever estimates the test database holds); the real thresholds are tested below.
        with mock.patch.object(reconcile, "ANALYZE_MIN_ROWS", 1), mock.patch.object(reconcile, "ANALYZE_GROWTH", 0):
            small = self._count(10)
            large = self._count(1000)
        self.assertEqual(small, large)

    def test_large_first_import_refreshes_planner_statistics(self) -> None:
        source = self.make_source()
        self.make_zone(ZONE)
        self.provider(source).set_zone(ZONE, [SOA, *a_records("host", 1500)])
        with mock.patch.object(reconcile, "ANALYZE_MIN_ROWS", 200), CaptureQueriesContext(connection) as ctx:
            run = self.sync(source)
        self.assertEqual(run.status, RunStatus.STATUS_OK)
        analyzed = [q["sql"] for q in ctx.captured_queries if q["sql"].startswith("ANALYZE")]
        # staging, record sets, records, sightings, plus the association table after the correlation of the zone
        self.assertLessEqual(len(analyzed), 5)
        self.assertEqual(DNSRecord.objects.count(), 1500)
        with mock.patch.object(reconcile, "_fetch", return_value=[(reconcile.D, 10**9)]):
            self.assertEqual(reconcile.refresh_statistics({reconcile.D: 5000}), [])
        self.assertEqual(reconcile.refresh_statistics({reconcile.D: 10}), [])
