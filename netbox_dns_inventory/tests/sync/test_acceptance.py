"""Acceptance criteria of the sync engine (prompt section 9): A1, A2, A3, A4, A7, A8, A13."""

from __future__ import annotations

from typing import Any
from unittest import mock

from ipam.models import IPAddress

from netbox_dns_inventory.choices import DNSRecordChangeActionChoices as Action
from netbox_dns_inventory.choices import DNSRecordStateChoices as State
from netbox_dns_inventory.choices import DNSSourceStatusChoices, SyncRunStatusChoices
from netbox_dns_inventory.models import (
    DNSFinding,
    DNSRecord,
    DNSRecordChange,
    DNSRecordSighting,
    DNSRRset,
    SyncStagedRecord,
    ZoneGroup,
)

from .base import SOA, SyncTestCase, a_records

REVERSE = "2.0.192.in-addr.arpa."
PTRS = [
    ("10", "PTR", 3600, "alpha.example.test."),
    ("10", "PTR", 3600, "beta.example.test."),
    ("10", "PTR", 3600, "gamma.example.test."),
]


def _rotate(items: list[Any], n: int) -> list[Any]:
    n %= len(items)
    return items[n:] + items[:n]


class A1RotatingPtrOrderTest(SyncTestCase):
    def test_a1_rotating_ptr_order(self) -> None:
        ip = IPAddress.objects.create(address="192.0.2.10/24", dns_name="original.example.test")
        source = self.make_source()
        self.make_zone(REVERSE)
        provider = self.provider(source)
        baseline = 0
        for i in range(10):
            provider.set_zone(REVERSE, [SOA, *_rotate(PTRS, i)])
            run = self.sync(source)
            self.assertEqual(run.status, SyncRunStatusChoices.STATUS_OK)
            if i == 0:
                baseline = self.change_count()
                self.assertEqual(baseline, 3)
            self.clock.advance(minutes=15)
        records = DNSRecord.objects.filter(rrset__zone__name=REVERSE, rrset__rrtype=12)
        self.assertEqual(records.count(), 3)
        self.assertEqual(set(records.values_list("address", flat=True)), {"192.0.2.10"})
        self.assertEqual(self.change_count(), baseline)
        ip.refresh_from_db()
        self.assertEqual(ip.dns_name, "original.example.test")


class A2UnreachableSourceTest(SyncTestCase):
    def test_a2_unreachable_source(self) -> None:
        source = self.make_source(stale_after=24)
        self.make_zone("example.test.")
        provider = self.provider(source)
        provider.set_zone("example.test.", [SOA, *a_records("host", 5)])
        self.assertEqual(self.sync(source).status, SyncRunStatusChoices.STATUS_OK)
        changes = self.change_count()

        provider.unreachable = True
        with mock.patch("netbox_dns_inventory.events._flush") as flush:
            for _ in range(3):
                self.clock.advance(hours=1)
                run = self.sync(source)
                self.assertEqual(run.status, SyncRunStatusChoices.STATUS_FAILED)
        emitted = [ctx["event_type"] for call in flush.call_args_list for ctx in call.args[0]]
        self.assertEqual(emitted, ["dns_sync_failed"] * 3)
        self.assertEqual(DNSRecord.objects.filter(state=State.STATE_PRESENT).count(), 5)
        self.assertEqual(DNSRecordSighting.objects.count(), 5)
        self.assertEqual(self.change_count(), changes)
        source.refresh_from_db()
        self.assertEqual(source.status, DNSSourceStatusChoices.STATUS_FAILED)
        finding = DNSFinding.objects.get(kind="source_unreachable")
        self.assertEqual(finding.details["consecutive_failures"], 3)

        # Past stale_after without a complete snapshot: the records turn stale, still nothing is deleted.
        self.clock.advance(hours=22)
        self.sync(source)
        self.assertEqual(DNSRecord.objects.filter(state=State.STATE_STALE).count(), 5)
        self.assertEqual(DNSRecordSighting.objects.count(), 5)
        self.assertEqual(DNSRecordChange.objects.filter(action=Action.ACTION_BECAME_STALE).count(), 5)

        # The source comes back: the records reappear and the finding is resolved.
        provider.unreachable = False
        self.clock.advance(hours=1)
        self.assertEqual(self.sync(source).status, SyncRunStatusChoices.STATUS_OK)
        self.assertEqual(DNSRecord.objects.filter(state=State.STATE_PRESENT).count(), 5)
        self.assertEqual(DNSRecordChange.objects.filter(action=Action.ACTION_REAPPEARED).count(), 5)
        finding.refresh_from_db()
        self.assertEqual(finding.status, "resolved")


class A3ReplicaRemovedOnOneOfFiveTest(SyncTestCase):
    def test_a3_replica_removed_on_one_of_five(self) -> None:
        group = ZoneGroup.objects.create(name="corp", slug="corp")
        zone = self.make_zone("corp.example.test.")
        sources = [self.make_source(f"dc{i}", zone_group=group) for i in range(1, 6)]
        common = [SOA, *a_records("app", 9)]
        records = [*common, ("db", "A", 600, "198.51.100.21")]
        for source in sources:
            self.provider(source).set_zone("corp.example.test.", records, serial=7)
            self.sync(source)
        self.assertEqual(DNSRecordSighting.objects.count(), 50)
        self.assertEqual(DNSRecordChange.objects.count(), 10)

        self.provider(sources[4]).set_zone("corp.example.test.", common, serial=8)
        with mock.patch("netbox_dns_inventory.events._flush") as flush:
            self.sync(sources[4])
        record = DNSRecord.objects.get(rdata_text="198.51.100.21")
        self.assertEqual(record.state, State.STATE_PRESENT)
        self.assertEqual(record.sightings.count(), 4)
        self.assertEqual(DNSRecordChange.objects.count(), 10)  # not removed from the inventory
        finding = DNSFinding.objects.get(kind="replica_divergence")
        self.assertEqual(finding.object_id, record.pk)
        self.assertEqual(finding.details["missing_on"], ["dc5"])
        self.assertEqual(len(finding.details["present_on"]), 4)
        self.assertEqual(finding.view_id, zone.view_id)
        emitted = [ctx["event_type"] for call in flush.call_args_list for ctx in call.args[0]]
        self.assertEqual(emitted, ["dns_replica_divergence"])

        # A re-run updates the same finding (stable fingerprint) and does not emit again.
        self.clock.advance(hours=1)
        with mock.patch("netbox_dns_inventory.events._flush") as flush:
            self.sync(sources[4])
        self.assertEqual(DNSFinding.objects.filter(kind="replica_divergence").count(), 1)
        flush.assert_not_called()

        # The replica catches up: the finding resolves automatically.
        self.provider(sources[4]).set_zone("corp.example.test.", records, serial=9)
        self.sync(sources[4])
        finding.refresh_from_db()
        self.assertEqual(finding.status, "resolved")
        self.assertEqual(record.sightings.count(), 5)


class A4OrderAndCaseTest(SyncTestCase):
    def test_a4_order_and_case(self) -> None:
        source = self.make_source()
        self.make_zone("example.test.")
        provider = self.provider(source)
        records = [
            SOA,
            ("www", "A", 300, "192.0.2.10"),
            ("www", "A", 300, "192.0.2.11"),
            ("www", "AAAA", 300, "2001:db8::10"),
            ("alias", "CNAME", 300, "www.example.test."),
            ("@", "MX", 300, "10 mail.example.test."),
            ("@", "TXT", 300, '"v=spf1 -all"'),
        ]
        provider.set_zone("example.test.", records)
        self.sync(source)
        before = self.change_count()
        shuffled = [
            records[0],
            ("@", "TXT", 300, '"v=spf1 -all"'),
            ("ALIAS.Example.TEST.", "CNAME", 300, "WWW.EXAMPLE.TEST."),
            ("WWW", "AAAA", 300, "2001:DB8:0:0::10"),
            ("@", "MX", 300, "10 MAIL.example.test."),
            ("Www", "A", 300, "192.0.2.11"),
            ("www", "A", 300, "192.0.2.10"),
        ]
        provider.set_zone("example.test.", shuffled)
        self.clock.advance(hours=1)
        objects = self.object_change_count()
        run = self.sync(source)
        self.assertEqual(run.counters["totals"]["changes"], 0)
        self.assertEqual(self.change_count(), before)
        self.assertEqual(self.object_change_count(), objects)
        self.assertEqual(DNSRecord.objects.count(), 6)
        self.assertEqual(DNSRRset.objects.count(), 5)


class A7UnchangedTwiceTest(SyncTestCase):
    def test_a7_unchanged_twice_zero_changes(self) -> None:
        source = self.make_source()
        self.make_zone("example.test.")
        self.provider(source).set_zone("example.test.", [SOA, *a_records("host", 20)])
        first = self.sync(source)
        self.assertEqual(first.counters["totals"]["added"], 20)
        changes, objects = self.change_count(), self.object_change_count()
        written = list(DNSRecordSighting.objects.values_list("pk", "last_seen", "last_run_id"))
        records = list(DNSRecord.objects.values_list("pk", "last_seen", "ttl", "state"))
        self.clock.advance(hours=1)
        second = self.sync(source)
        self.assertEqual(second.status, SyncRunStatusChoices.STATUS_OK)
        self.assertEqual(self.change_count(), changes)
        self.assertEqual(self.object_change_count(), objects)
        self.assertEqual(second.snapshot_digest, first.snapshot_digest)
        # Unchanged rows are not rewritten (ADR-0007): last_seen and last_run stay as written by the first run.
        self.assertEqual(list(DNSRecordSighting.objects.values_list("pk", "last_seen", "last_run_id")), written)
        self.assertEqual(list(DNSRecord.objects.values_list("pk", "last_seen", "ttl", "state")), records)
        sighting = DNSRecordSighting.objects.first()
        assert sighting is not None
        self.assertEqual(sighting.last_confirmed, self.clock.value)


class A8MassDeletionGuardTest(SyncTestCase):
    def test_a8_mass_deletion_guard_held_then_approved(self) -> None:
        source = self.make_source()
        self.make_zone("example.test.")
        provider = self.provider(source)
        provider.set_zone("example.test.", [SOA, *a_records("host", 10)])
        self.sync(source)
        provider.set_zone("example.test.", [SOA, *a_records("host", 6)])  # 40 % smaller
        self.clock.advance(hours=1)
        held = self.sync(source)
        self.assertEqual(held.status, SyncRunStatusChoices.STATUS_HELD)
        self.assertEqual(DNSRecordSighting.objects.count(), 10)
        self.assertEqual(DNSRecord.objects.filter(state=State.STATE_PRESENT).count(), 10)
        self.assertEqual(SyncStagedRecord.objects.filter(run=held).count(), 6)
        finding = DNSFinding.objects.get(kind="mass_deletion_held")
        self.assertEqual(finding.details["previous"], 10)
        self.assertEqual(finding.details["current"], 6)
        source.refresh_from_db()
        self.assertEqual(source.status, DNSSourceStatusChoices.STATUS_HELD)

        self.clock.advance(minutes=5)
        with self.captureOnCommitCallbacks(execute=True):
            approved = self.engine(source, user=self.user_for_approval()).approve(held)
        self.assertEqual(approved.status, SyncRunStatusChoices.STATUS_OK)
        self.assertIsNotNone(approved.approved_at)
        self.assertEqual(approved.approved_by.username, "approver")
        self.assertEqual(DNSRecordSighting.objects.count(), 6)
        self.assertEqual(DNSRecord.objects.filter(state=State.STATE_STALE).count(), 4)
        self.assertEqual(DNSRecordChange.objects.filter(action=Action.ACTION_REMOVED, run=held).count(), 4)
        self.assertFalse(SyncStagedRecord.objects.exists())
        finding.refresh_from_db()
        self.assertEqual(finding.status, "resolved")

    def user_for_approval(self) -> Any:
        from django.contrib.auth import get_user_model  # noqa: PLC0415

        return get_user_model().objects.create(username="approver")


class A13RecordAddedEventTest(SyncTestCase):
    def test_a13_added_record_one_change_and_one_event(self) -> None:
        source = self.make_source()
        zone = self.make_zone("example.test.")
        provider = self.provider(source)
        provider.set_zone("example.test.", [SOA, ("www", "A", 300, "192.0.2.10")])
        self.sync(source)
        provider.set_zone("example.test.", [SOA, ("www", "A", 300, "192.0.2.10"), ("new", "A", 300, "192.0.2.99")])
        self.clock.advance(hours=1)
        before = self.change_count()
        with mock.patch("netbox_dns_inventory.events._flush") as flush:
            run = self.sync(source)
        self.assertEqual(self.change_count(), before + 1)
        change = DNSRecordChange.objects.get(run=run)
        self.assertEqual(change.action, Action.ACTION_ADDED)
        self.assertEqual(change.fqdn, "new.example.test.")
        self.assertEqual(change.zone_name, "example.test.")
        contexts = [ctx for call in flush.call_args_list for ctx in call.args[0]]
        self.assertEqual(len(contexts), 1)
        self.assertEqual(contexts[0]["event_type"], "dns_record_added")
        self.assertEqual(contexts[0]["object_id"], zone.pk)
        self.assertEqual(contexts[0]["data"]["change_id"], change.pk)
        self.assertEqual(contexts[0]["data"]["fqdn"], "new.example.test.")
