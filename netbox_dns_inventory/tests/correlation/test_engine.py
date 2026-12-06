"""Correlation engine: scopes, states, pins, idempotency, query count, findings (ADR-0003, A10)."""

from __future__ import annotations

from datetime import timedelta
from typing import Any
from unittest import mock

from core.models import ObjectChange
from django.db import connection
from django.test.utils import CaptureQueriesContext
from ipam.models import VRF, IPAddress

from netbox_dns_inventory.choices import DNSFindingStatusChoices as Status
from netbox_dns_inventory.choices import IPAssociationPinChoices as Pin
from netbox_dns_inventory.choices import IPAssociationStateChoices as State
from netbox_dns_inventory.correlation import engine
from netbox_dns_inventory.correlation.findings import KIND_AMBIGUOUS_ASSOCIATION
from netbox_dns_inventory.correlation.run import correlate_one_zone
from netbox_dns_inventory.models import DNSFinding, DNSRecordChange, IPAssociation
from netbox_dns_inventory.sync import reconcile
from netbox_dns_inventory.tests.helpers import NOW

from .base import CorrelationTestCase


class ScopeTest(CorrelationTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.dmz, self.test = self.tag("dmz"), self.tag("test")
        self.view_internal = self.view()
        self.zone_internal = self.zone(self.view_internal)

    def correlate(self, zone: Any = None, **kwargs: Any) -> Any:
        return correlate_one_zone(zone or self.zone_internal, now=kwargs.pop("now", NOW), **kwargs)

    def test_a10_scope_disambiguation(self) -> None:
        # Address present in prefixes tagged dmz and test, as two (duplicate) IP objects in the global table.
        self.prefix("10.20.0.0/24", self.dmz)
        self.prefix("10.20.0.0/24", self.test)
        ip_dmz = self.ip("10.20.0.5/24", self.dmz)
        ip_test = self.ip("10.20.0.5/24", self.test)
        scoped = self.source(self.view_internal, environment_tag=self.dmz)
        unscoped_view = self.view()
        unscoped_zone = self.zone(unscoped_view)
        unscoped = self.source(unscoped_view)
        rec_scoped = self.record(self.zone_internal, "app.example.com.", "A", "10.20.0.5", source=scoped)
        rec_unscoped = self.record(unscoped_zone, "app.example.com.", "A", "10.20.0.5", source=unscoped)

        self.correlate()
        self.correlate(unscoped_zone)

        linked = self.association(rec_scoped)
        self.assertEqual(linked.ip_address, ip_dmz)
        self.assertEqual(linked.state, State.STATE_CONFIRMED)
        self.assertNotEqual(linked.ip_address, ip_test)
        ambiguous = self.association(rec_unscoped)
        self.assertEqual(ambiguous.state, State.STATE_AMBIGUOUS)
        self.assertIsNone(ambiguous.ip_address)
        self.assertEqual(ambiguous.candidates, 2)
        finding = DNSFinding.objects.get(kind=KIND_AMBIGUOUS_ASSOCIATION)
        self.assertEqual(finding.object_id, rec_unscoped.pk)
        self.assertEqual(finding.details["candidates"], 2)

    def test_a10_vrf_variant(self) -> None:
        vrf_dmz, vrf_test = VRF.objects.create(name="dmz"), VRF.objects.create(name="test")
        ip_dmz = self.ip("10.30.0.5/24", vrf=vrf_dmz)
        self.ip("10.30.0.5/24", vrf=vrf_test)
        source = self.source(self.view_internal, vrf=vrf_dmz)
        record = self.record(self.zone_internal, "db.example.com.", "A", "10.30.0.5", source=source)
        self.correlate()
        association = self.association(record)
        self.assertEqual((association.ip_address, association.state), (ip_dmz, State.STATE_CONFIRMED))
        self.assertEqual(association.vrf, vrf_dmz)

    def test_prefix_tag_containment_and_other_scope_hint(self) -> None:
        self.prefix("10.40.0.0/16", self.dmz)
        self.prefix("10.41.0.0/16", self.test)
        ip_dmz = self.ip("10.40.1.1/32")
        self.ip("10.41.1.1/32")
        source = self.source(self.view_internal, environment_tag=self.dmz)
        in_scope = self.record(self.zone_internal, "a.example.com.", "A", "10.40.1.1", source=source)
        elsewhere = self.record(self.zone_internal, "b.example.com.", "A", "10.41.1.1", source=source)
        prefix_only = self.record(self.zone_internal, "c.example.com.", "A", "10.40.9.9", source=source)
        missing = self.record(self.zone_internal, "d.example.com.", "A", "192.0.2.99", source=source)
        self.correlate()
        self.assertEqual(self.association(in_scope).ip_address, ip_dmz)
        hint = self.association(elsewhere)
        self.assertEqual((hint.state, hint.reason), (State.STATE_UNRESOLVED, engine.REASON_EXISTS_IN_OTHER_SCOPE))
        self.assertIsNone(hint.ip_address)
        context = self.association(prefix_only)
        self.assertEqual((context.state, context.reason), (State.STATE_INFERRED, engine.REASON_PREFIX_ONLY))
        self.assertEqual(str(context.prefix.prefix), "10.40.0.0/16")
        self.assertIsNone(context.ip_address)
        self.assertEqual(self.association(missing).reason, engine.REASON_NOT_IN_NETBOX)

    def test_view_scope_is_the_fallback_and_unscoped_single_is_inferred(self) -> None:
        ip = self.ip("192.0.2.10/24")
        unscoped = self.record(
            self.zone_internal, "www.example.com.", "A", "192.0.2.10", source=self.source(self.view_internal)
        )
        self.correlate()
        association = self.association(unscoped)
        self.assertEqual((association.ip_address, association.state), (ip, State.STATE_INFERRED))
        self.assertEqual(association.reason, engine.REASON_UNSCOPED_SINGLE_MATCH)
        # Declaring the scope on the view makes the same match confirmed (and moves the row to the new scope key).
        vrf = VRF.objects.create(name="internal")
        IPAddress.objects.filter(pk=ip.pk).update(vrf=vrf)
        self.view_internal.vrf = vrf
        self.view_internal.save()
        self.correlate()
        association = self.association(unscoped)
        self.assertEqual((association.state, association.vrf), (State.STATE_CONFIRMED, vrf))

    def test_ptr_agreement_and_mismatch(self) -> None:
        vrf = VRF.objects.create(name="lab")
        self.ip("192.0.2.20/24", vrf=vrf)
        self.ip("192.0.2.21/24", vrf=vrf)
        source = self.source(self.view_internal, vrf=vrf)
        reverse = self.zone(self.view_internal, "2.0.192.in-addr.arpa.")
        agree = self.record(self.zone_internal, "ok.example.com.", "A", "192.0.2.20", source=source)
        self.record(reverse, "20.2.0.192.in-addr.arpa.", "PTR", "ok.example.com.", source=source)
        disagree = self.record(self.zone_internal, "new.example.com.", "A", "192.0.2.21", source=source)
        ptr = self.record(reverse, "21.2.0.192.in-addr.arpa.", "PTR", "old.example.com.", source=source)
        self.correlate()
        self.correlate(reverse)
        self.assertEqual(self.association(agree).state, State.STATE_CONFIRMED)
        mismatch = self.association(disagree)
        self.assertEqual((mismatch.state, mismatch.reason), (State.STATE_INFERRED, engine.REASON_PTR_MISMATCH))
        self.assertIsNotNone(mismatch.ip_address)
        self.assertEqual(self.association(ptr).state, State.STATE_CONFIRMED)

    def test_vip_role_preference_for_forward_records_only(self) -> None:
        vrf = VRF.objects.create(name="lab")
        vip = self.ip("192.0.2.30/24", vrf=vrf, role="vip")
        self.ip("192.0.2.30/24", vrf=vrf)
        source = self.source(self.view_internal, vrf=vrf)
        forward = self.record(self.zone_internal, "vip.example.com.", "A", "192.0.2.30", source=source)
        self.correlate()
        association = self.association(forward)
        self.assertEqual((association.ip_address, association.state), (vip, State.STATE_INFERRED))
        self.assertEqual(association.reason, engine.REASON_ROLE_PREFERENCE)
        self.correlate(prefer_vip_role=False)
        self.assertEqual(self.association(forward).state, State.STATE_AMBIGUOUS)

    def test_ipv6_canonical_host_match(self) -> None:
        ip = self.ip("2001:db8::10/64")
        record = self.record(self.zone_internal, "v6.example.com.", "AAAA", "2001:DB8:0:0::10")
        self.correlate()
        self.assertEqual(self.association(record).ip_address, ip)


class LifecycleTest(CorrelationTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.vrf = VRF.objects.create(name="lab")
        self.v = self.view(vrf=self.vrf)
        self.z = self.zone(self.v)

    def test_pinned_association_survives_recompute(self) -> None:
        ip = self.ip("192.0.2.40/24", vrf=self.vrf)
        other = self.ip("192.0.2.41/24", vrf=self.vrf)
        record = self.record(self.z, "pin.example.com.", "A", "192.0.2.40")
        correlate_one_zone(self.z, now=NOW)
        IPAssociation.objects.filter(record=record).update(pinned=Pin.PIN_PINNED, ip_address=other, reason="manual")
        ip.delete()  # the computed outcome would now be "not in NetBox"
        correlate_one_zone(self.z, now=NOW + timedelta(hours=1))
        association = self.association(record)
        self.assertEqual(
            (association.pinned, association.ip_address, association.reason), (Pin.PIN_PINNED, other, "manual")
        )
        self.assertEqual(IPAssociation.objects.filter(record=record).count(), 1)

    def test_rejected_association_is_not_relinked(self) -> None:
        self.ip("192.0.2.42/24", vrf=self.vrf)
        record = self.record(self.z, "rej.example.com.", "A", "192.0.2.42")
        correlate_one_zone(self.z, now=NOW)
        IPAssociation.objects.filter(record=record).update(pinned=Pin.PIN_REJECTED, ip_address=None)
        correlate_one_zone(self.z, now=NOW)
        self.assertIsNone(self.association(record).ip_address)

    def test_unchanged_recompute_writes_nothing_and_dns_name_untouched(self) -> None:
        ip = self.ip("192.0.2.50/24", vrf=self.vrf, dns_name="netbox-sync.example.com")
        record = self.record(self.z, "x.example.com.", "A", "192.0.2.50")
        first = correlate_one_zone(self.z, now=NOW)
        self.assertEqual((first.associations, first.written, first.deleted), (1, 1, 0))
        computed = self.association(record).computed_at
        changes, object_changes = DNSRecordChange.objects.count(), ObjectChange.objects.count()
        second = correlate_one_zone(self.z, now=NOW + timedelta(days=1))
        self.assertEqual((second.written, second.deleted), (0, 0))
        self.assertEqual(self.association(record).computed_at, computed)
        self.assertEqual(DNSRecordChange.objects.count(), changes)
        self.assertEqual(ObjectChange.objects.count(), object_changes)
        ip.refresh_from_db()
        self.assertEqual(ip.dns_name, "netbox-sync.example.com")

    def test_deleted_ip_turns_unresolved_and_reassigned_follows(self) -> None:
        ip = self.ip("192.0.2.60/24", vrf=self.vrf)
        record = self.record(self.z, "gone.example.com.", "A", "192.0.2.60")
        correlate_one_zone(self.z, now=NOW)
        ip.delete()
        self.assertEqual(self.association(record).state, State.STATE_CONFIRMED)  # SET_NULL only
        correlate_one_zone(self.z, now=NOW)
        self.assertEqual(self.association(record).state, State.STATE_UNRESOLVED)
        replacement = self.ip("192.0.2.60/32", vrf=self.vrf)
        correlate_one_zone(self.z, now=NOW)
        self.assertEqual(self.association(record).ip_address, replacement)

    def test_record_without_address_type_has_no_association(self) -> None:
        self.record(self.z, "alias.example.com.", "CNAME", "x.example.com.")
        stats = correlate_one_zone(self.z, now=NOW)
        self.assertEqual(stats.associations, 0)

    def test_ambiguous_finding_lifecycle(self) -> None:
        self.ip("192.0.2.70/24", vrf=self.vrf)
        duplicate = self.ip("192.0.2.70/24", vrf=self.vrf)
        record = self.record(self.z, "dup.example.com.", "A", "192.0.2.70")
        correlate_one_zone(self.z, now=NOW)
        finding = DNSFinding.objects.get(kind=KIND_AMBIGUOUS_ASSOCIATION)
        self.assertEqual((finding.status, finding.object_id), (Status.STATUS_OPEN, record.pk))
        fingerprint = finding.fingerprint
        correlate_one_zone(self.z, now=NOW + timedelta(hours=1))
        finding.refresh_from_db()
        self.assertEqual((finding.status, finding.last_seen), (Status.STATUS_OPEN, NOW + timedelta(hours=1)))
        duplicate.delete()
        correlate_one_zone(self.z, now=NOW + timedelta(hours=2))
        finding.refresh_from_db()
        self.assertEqual(finding.status, Status.STATUS_RESOLVED)
        self.ip("192.0.2.70/24", vrf=self.vrf)
        correlate_one_zone(self.z, now=NOW + timedelta(hours=3))
        finding = DNSFinding.objects.get(kind=KIND_AMBIGUOUS_ASSOCIATION)
        self.assertEqual((finding.status, finding.fingerprint), (Status.STATUS_OPEN, fingerprint))


class QueryCountTest(CorrelationTestCase):
    """The number of statements per zone does not depend on the zone size."""

    def _count(self, n: int) -> int:
        vrf = VRF.objects.create(name=f"vrf-{n}")
        view = self.view(vrf=vrf)
        zone = self.zone(view, f"z{n}.example.com.")
        source = self.source(view)
        IPAddress.objects.bulk_create(
            [IPAddress(address=f"10.{n % 250}.{i // 250}.{i % 250 + 1}/32", vrf=vrf) for i in range(n)]
        )
        for i in range(n):
            self.record(zone, f"h{i}.z{n}.example.com.", "A", f"10.{n % 250}.{i // 250}.{i % 250 + 1}", source=source)
        self.ip(f"10.{n % 250}.0.1/32", vrf=vrf)  # one duplicate: an ambiguous finding in both sizes
        correlate_one_zone(zone, now=NOW)  # warm the content type cache
        IPAssociation.objects.filter(record__rrset__zone=zone).delete()
        with CaptureQueriesContext(connection) as ctx:
            stats = correlate_one_zone(zone, now=NOW)
        self.assertEqual(stats.associations, n)
        return len(ctx)

    def test_constant_query_count_for_10_and_1000_records(self) -> None:
        # Statistics are refreshed whenever rows are written, so both sizes issue the same statements (the real
        # thresholds are tested in test_runs.PlannerStatisticsTest).
        with mock.patch.object(reconcile, "ANALYZE_MIN_ROWS", 1), mock.patch.object(reconcile, "ANALYZE_GROWTH", 0):
            self.assertEqual(self._count(10), self._count(1000))
