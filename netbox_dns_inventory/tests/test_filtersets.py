"""Filter set tests (reserved data only)."""

from datetime import timedelta
from typing import Any

from django.test import TestCase
from extras.models import Tag
from ipam.models import VRF, IPAddress
from tenancy.models import Tenant
from utilities.testing import BaseFilterSetTestMixin, ChangeLoggedFilterSetTestMixin

from netbox_dns_inventory.choices import (
    DNSFindingSeverityChoices,
    DNSFindingStatusChoices,
    DNSRecordChangeActionChoices,
    DNSRecordStateChoices,
    DNSSourceStatusChoices,
    DNSViewKindChoices,
    DNSZoneKindChoices,
    IPAssociationPinChoices,
    IPAssociationStateChoices,
    SyncRunStatusChoices,
)
from netbox_dns_inventory.filtersets import (
    DNSFindingFilterSet,
    DNSRecordChangeFilterSet,
    DNSRecordFilterSet,
    DNSRecordSightingFilterSet,
    DNSRRsetFilterSet,
    DNSSourceFilterSet,
    DNSViewFilterSet,
    DNSZoneFilterSet,
    IPAssociationFilterSet,
    SourceZoneStateFilterSet,
    SyncRunFilterSet,
    ZoneGroupFilterSet,
)
from netbox_dns_inventory.models import (
    DNSFinding,
    DNSRecord,
    DNSRecordChange,
    DNSRecordSighting,
    DNSRRset,
    DNSSource,
    DNSView,
    DNSZone,
    IPAssociation,
    SourceZoneState,
    SyncRun,
    ZoneGroup,
)

from .helpers import (
    NOW,
    make_association,
    make_change,
    make_finding,
    make_group,
    make_record,
    make_rrset,
    make_run,
    make_sighting,
    make_source,
    make_state,
    make_view,
    make_zone,
)


def count(filterset: Any, queryset: Any, params: dict[str, Any]) -> int:
    return int(filterset(params, queryset).qs.count())


class DNSViewFilterSetTest(TestCase, ChangeLoggedFilterSetTestMixin):
    queryset = DNSView.objects.all()
    filterset = DNSViewFilterSet

    @classmethod
    def setUpTestData(cls) -> None:
        cls.vrf = VRF.objects.create(name="dmz-test")
        cls.tenant = Tenant.objects.create(name="Tenant A", slug="tenant-a")
        cls.tag = Tag.objects.create(name="dmz", slug="dmz")
        make_view("internal.example", kind=DNSViewKindChoices.KIND_INTERNAL, description="primary namespace")
        make_view("external.example", kind=DNSViewKindChoices.KIND_EXTERNAL, vrf=cls.vrf)
        make_view("scope.example", kind=DNSViewKindChoices.KIND_SCOPE, tenant=cls.tenant, environment_tag=cls.tag)

    def test_q(self) -> None:
        self.assertEqual(count(self.filterset, self.queryset, {"q": "primary"}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"q": "example"}), 3)
        self.assertEqual(count(self.filterset, self.queryset, {"q": "  "}), 3)

    def test_kind(self) -> None:
        self.assertEqual(count(self.filterset, self.queryset, {"kind": ["external", "scope"]}), 2)

    def test_scope(self) -> None:
        self.assertEqual(count(self.filterset, self.queryset, {"vrf_id": [self.vrf.pk]}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"tenant_id": [self.tenant.pk]}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"environment_tag_id": [self.tag.pk]}), 1)


class ZoneGroupFilterSetTest(TestCase, ChangeLoggedFilterSetTestMixin):
    queryset = ZoneGroup.objects.all()
    filterset = ZoneGroupFilterSet

    @classmethod
    def setUpTestData(cls) -> None:
        for name in ("ad-forest-a", "ad-forest-b", "primary-secondary"):
            make_group(name)

    def test_q(self) -> None:
        self.assertEqual(count(self.filterset, self.queryset, {"q": "forest"}), 2)

    def test_name_and_slug(self) -> None:
        self.assertEqual(count(self.filterset, self.queryset, {"name": ["ad-forest-a"]}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"slug": ["primary-secondary"]}), 1)


class DNSSourceFilterSetTest(TestCase, ChangeLoggedFilterSetTestMixin):
    queryset = DNSSource.objects.all()
    filterset = DNSSourceFilterSet
    ignore_fields = ("config", "secret_ref")

    @classmethod
    def setUpTestData(cls) -> None:
        cls.view1, cls.view2 = make_view(), make_view()
        cls.group = make_group()
        cls.vrf = VRF.objects.create(name="test-vrf")
        cls.source1 = make_source(cls.view1, "dns1", provider="windows", enabled=True, priority=10)
        cls.source2 = make_source(cls.view1, "dns2", provider="axfr", enabled=False, zone_group=cls.group)
        cls.source3 = make_source(cls.view2, "dns3", provider="windows", vrf=cls.vrf, description="dmz resolver")
        DNSSource.objects.filter(pk=cls.source2.pk).update(status=DNSSourceStatusChoices.STATUS_FAILED)

    def test_q(self) -> None:
        self.assertEqual(count(self.filterset, self.queryset, {"q": "windows"}), 2)
        self.assertEqual(count(self.filterset, self.queryset, {"q": "dmz"}), 1)

    def test_attributes(self) -> None:
        self.assertEqual(count(self.filterset, self.queryset, {"provider": ["windows"]}), 2)
        self.assertEqual(count(self.filterset, self.queryset, {"enabled": False}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"priority": [10]}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"status": ["failed"]}), 1)

    def test_relations(self) -> None:
        self.assertEqual(count(self.filterset, self.queryset, {"view_id": [self.view1.pk]}), 2)
        self.assertEqual(count(self.filterset, self.queryset, {"zone_group_id": [self.group.pk]}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"vrf_id": [self.vrf.pk]}), 1)


class DNSZoneFilterSetTest(TestCase, ChangeLoggedFilterSetTestMixin):
    queryset = DNSZone.objects.all()
    filterset = DNSZoneFilterSet

    @classmethod
    def setUpTestData(cls) -> None:
        cls.view1, cls.view2 = make_view(), make_view()
        cls.group = make_group()
        make_zone(cls.view1, "example.com.", group=cls.group, dnssec_signed=True)
        make_zone(cls.view1, "example.net.", kind=DNSZoneKindChoices.KIND_SECONDARY)
        make_zone(cls.view2, "2.0.192.in-addr.arpa.", is_reverse=True)

    def test_q_is_case_insensitive(self) -> None:
        self.assertEqual(count(self.filterset, self.queryset, {"q": "EXAMPLE"}), 2)
        self.assertEqual(count(self.filterset, self.queryset, {"q": "arpa"}), 1)

    def test_filters(self) -> None:
        self.assertEqual(count(self.filterset, self.queryset, {"view_id": [self.view1.pk]}), 2)
        self.assertEqual(count(self.filterset, self.queryset, {"group_id": [self.group.pk]}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"kind": ["secondary"]}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"is_reverse": True}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"dnssec_signed": True}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"name_ci": ["example.com."]}), 1)


class DNSFindingFilterSetTest(TestCase, ChangeLoggedFilterSetTestMixin):
    queryset = DNSFinding.objects.all()
    filterset = DNSFindingFilterSet
    ignore_fields = ("details", "object_type")

    @classmethod
    def setUpTestData(cls) -> None:
        cls.view = make_view()
        make_finding(kind="stale_record", severity="low", view=cls.view, reason_code="not_seen")
        make_finding(kind="dangling_cname", severity="high", status="acknowledged", ack_comment="known issue")
        make_finding(kind="ptr_mismatch", severity="medium", status="resolved", score=7)

    def test_q(self) -> None:
        self.assertEqual(count(self.filterset, self.queryset, {"q": "dangling"}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"q": "known issue"}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"q": "not_seen"}), 1)

    def test_filters(self) -> None:
        self.assertEqual(
            count(self.filterset, self.queryset, {"severity": [DNSFindingSeverityChoices.SEVERITY_HIGH]}), 1
        )
        self.assertEqual(count(self.filterset, self.queryset, {"status": [DNSFindingStatusChoices.STATUS_OPEN]}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"view_id": [self.view.pk]}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"kind": ["ptr_mismatch"]}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"score": [7]}), 1)


class SyncRunFilterSetTest(TestCase, BaseFilterSetTestMixin):
    queryset = SyncRun.objects.all()
    filterset = SyncRunFilterSet
    ignore_fields = ("counters",)

    @classmethod
    def setUpTestData(cls) -> None:
        cls.source1, cls.source2 = make_source(name="alpha"), make_source(name="beta")
        make_run(cls.source1, status=SyncRunStatusChoices.STATUS_OK, mode="full")
        make_run(cls.source1, status=SyncRunStatusChoices.STATUS_FAILED, mode="dry_run", snapshot_digest="abc123")
        make_run(cls.source2, status=SyncRunStatusChoices.STATUS_OK, started=NOW - timedelta(days=2))

    def test_filters(self) -> None:
        self.assertEqual(count(self.filterset, self.queryset, {"source_id": [self.source1.pk]}), 2)
        self.assertEqual(count(self.filterset, self.queryset, {"status": ["ok"]}), 2)
        self.assertEqual(count(self.filterset, self.queryset, {"mode": ["dry_run"]}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"started__gte": ["2026-01-14T12:00:00"]}), 2)

    def test_q(self) -> None:
        self.assertEqual(count(self.filterset, self.queryset, {"q": "beta"}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"q": "abc123"}), 1)


class SourceZoneStateFilterSetTest(TestCase, BaseFilterSetTestMixin):
    queryset = SourceZoneState.objects.all()
    filterset = SourceZoneStateFilterSet

    @classmethod
    def setUpTestData(cls) -> None:
        cls.source1, cls.source2 = make_source(name="alpha"), make_source(name="beta")
        cls.zone = make_zone(name="example.com.")
        make_state(cls.source1, cls.zone, last_serial=10, record_count=5, last_attempt_status="ok")
        make_state(cls.source2, cls.zone, last_serial=11, record_count=6, last_attempt_status="failed")
        make_state(cls.source1, make_zone(name="example.net."), record_count=7)

    def test_filters(self) -> None:
        self.assertEqual(count(self.filterset, self.queryset, {"source_id": [self.source1.pk]}), 2)
        self.assertEqual(count(self.filterset, self.queryset, {"zone_id": [self.zone.pk]}), 2)
        self.assertEqual(count(self.filterset, self.queryset, {"last_attempt_status": ["failed"]}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"record_count": [7]}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"q": "example.net"}), 1)


class DNSRRsetFilterSetTest(TestCase, BaseFilterSetTestMixin):
    queryset = DNSRRset.objects.all()
    filterset = DNSRRsetFilterSet
    ignore_fields = ("content_hash",)

    @classmethod
    def setUpTestData(cls) -> None:
        cls.view = make_view()
        cls.zone = make_zone(cls.view, "example.com.")
        cls.other_zone = make_zone(make_view(), "example.org.")
        make_rrset(cls.zone, "www.example.com.", 1)
        make_rrset(cls.zone, "WWW.example.com.", 28)
        make_rrset(cls.zone, "example.com.", 15)
        make_rrset(cls.zone, "notexample.test.", 1)
        make_rrset(cls.other_zone, "*.example.org.", 1, is_wildcard=True)

    def test_q(self) -> None:
        self.assertEqual(count(self.filterset, self.queryset, {"q": "WWW"}), 2)

    def test_filters(self) -> None:
        self.assertEqual(count(self.filterset, self.queryset, {"zone_id": [self.zone.pk]}), 4)
        self.assertEqual(count(self.filterset, self.queryset, {"view_id": [self.view.pk]}), 4)
        self.assertEqual(count(self.filterset, self.queryset, {"rrtype": [1]}), 3)
        self.assertEqual(count(self.filterset, self.queryset, {"is_wildcard": True}), 1)

    def test_q_folds_case_and_encodes_idn_without_upper(self) -> None:
        make_rrset(self.zone, "xn--bcher-kva.example.com.", 1)
        self.assertEqual(count(self.filterset, self.queryset, {"q": "B\u00dcCHER"}), 1)  # U-label input
        self.assertEqual(count(self.filterset, self.queryset, {"q": "XN--BCHER"}), 1)  # partial A-label
        self.assertEqual(count(self.filterset, self.queryset, {"q": "www.example.com."}), 2)  # trailing dot kept
        sql = str(self.filterset({"q": "WWW"}, self.queryset).qs.query)
        self.assertNotIn("UPPER(", sql)
        self.assertIn("LIKE", sql)

    def test_q_does_not_treat_like_wildcards_as_wildcards(self) -> None:
        self.assertEqual(count(self.filterset, self.queryset, {"q": "%"}), 0)
        self.assertEqual(count(self.filterset, self.queryset, {"q": "_"}), 0)

    def test_under_rejects_invalid_names_and_accepts_idn(self) -> None:
        make_rrset(self.zone, "www.xn--bcher-kva.example.com.", 1)
        self.assertEqual(count(self.filterset, self.queryset, {"under": "b\u00fccher.example.com"}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"under": "bad name..example"}), 0)
        self.assertEqual(count(self.filterset, self.queryset, {"under": "."}), self.queryset.count())

    def test_under_matches_domain_and_subdomains_only(self) -> None:
        names = set(self.filterset({"under": "Example.COM."}, self.queryset).qs.values_list("fqdn_ci", flat=True))
        self.assertEqual(names, {"www.example.com.", "example.com."})
        self.assertEqual(count(self.filterset, self.queryset, {"under": ""}), 5)
        self.assertEqual(count(self.filterset, self.queryset, {"under": "org"}), 1)


class DNSRecordFilterSetTest(TestCase, BaseFilterSetTestMixin):
    queryset = DNSRecord.objects.all()
    filterset = DNSRecordFilterSet
    ignore_fields = ("rdata_digest", "provider_meta")

    @classmethod
    def setUpTestData(cls) -> None:
        cls.view = make_view()
        cls.zone = make_zone(cls.view, "example.com.")
        cls.rrset_a = make_rrset(cls.zone, "www.example.com.", 1)
        cls.rrset_cname = make_rrset(cls.zone, "alias.example.com.", 5)
        cls.rec1 = make_record(cls.rrset_a, "192.0.2.10", address="192.0.2.10")
        cls.rec2 = make_record(
            cls.rrset_a, "198.51.100.7", address="198.51.100.7", state=DNSRecordStateChoices.STATE_STALE
        )
        cls.rec3 = make_record(cls.rrset_a, "2001:db8::1", address="2001:db8::1", standard=False)
        cls.rec4 = make_record(cls.rrset_cname, "www.example.com.", target_ci="www.example.com.")

    def test_q(self) -> None:
        self.assertEqual(count(self.filterset, self.queryset, {"q": "192.0.2"}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"q": "ALIAS.example"}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"q": "www.example"}), 4)

    def test_filters(self) -> None:
        self.assertEqual(count(self.filterset, self.queryset, {"state": ["stale"]}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"standard": False}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"rrset_id": [self.rrset_a.pk]}), 3)
        self.assertEqual(count(self.filterset, self.queryset, {"zone_id": [self.zone.pk]}), 4)
        self.assertEqual(count(self.filterset, self.queryset, {"view_id": [self.view.pk]}), 4)
        self.assertEqual(count(self.filterset, self.queryset, {"rrtype": 5}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"target_ci": ["www.example.com."]}), 1)

    def test_address_exact(self) -> None:
        self.assertEqual(count(self.filterset, self.queryset, {"address": ["192.0.2.10"]}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"address": ["192.0.2.10", "2001:DB8:0::1"]}), 2)
        # Invalid input yields no rows and no database error.
        self.assertEqual(count(self.filterset, self.queryset, {"address": ["not-an-ip"]}), 0)

    def test_address_within_cidr(self) -> None:
        self.assertEqual(count(self.filterset, self.queryset, {"within": "192.0.2.0/24"}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"within": "192.0.2.10"}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"within": "2001:db8::/32"}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"within": "0.0.0.0/0"}), 2)
        self.assertEqual(count(self.filterset, self.queryset, {"within": "203.0.113.0/24"}), 0)
        self.assertEqual(count(self.filterset, self.queryset, {"within": "garbage"}), 0)


class DNSRecordSightingFilterSetTest(TestCase, BaseFilterSetTestMixin):
    queryset = DNSRecordSighting.objects.all()
    filterset = DNSRecordSightingFilterSet
    ignore_fields = ("meta",)

    @classmethod
    def setUpTestData(cls) -> None:
        cls.source = make_source()
        cls.sync_run = make_run(cls.source)
        cls.record = make_record()
        make_sighting(cls.record, cls.source, cls.sync_run, server="dns1.internal.example", scope="")
        make_sighting(cls.record, cls.source, cls.sync_run, server="dns2.internal.example", scope="dmz")
        make_sighting(make_record(), make_source(), server="dns3.internal.example")

    def test_filters(self) -> None:
        self.assertEqual(count(self.filterset, self.queryset, {"record_id": [self.record.pk]}), 2)
        self.assertEqual(count(self.filterset, self.queryset, {"source_id": [self.source.pk]}), 2)
        self.assertEqual(count(self.filterset, self.queryset, {"last_run_id": [self.sync_run.pk]}), 2)
        self.assertEqual(count(self.filterset, self.queryset, {"server": ["dns3.internal.example"]}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"scope": ["dmz"]}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"q": "dns2"}), 1)


class IPAssociationFilterSetTest(TestCase, BaseFilterSetTestMixin):
    queryset = IPAssociation.objects.all()
    filterset = IPAssociationFilterSet

    @classmethod
    def setUpTestData(cls) -> None:
        cls.vrf = VRF.objects.create(name="dmz-test")
        cls.ip = IPAddress.objects.create(address="192.0.2.10/24")
        cls.record = make_record(make_rrset(make_zone(), "www.example.com."), "192.0.2.10")
        cls.a1 = make_association(
            cls.record,
            address="192.0.2.10",
            ip_address=cls.ip,
            state=IPAssociationStateChoices.STATE_CONFIRMED,
            candidates=1,
        )
        cls.a2 = make_association(
            cls.record, address="198.51.100.9", vrf=cls.vrf, state="ambiguous", candidates=2, reason="duplicate_ip"
        )
        cls.a3 = make_association(
            cls.record, address="2001:db8::5", state="unresolved", pinned=IPAssociationPinChoices.PIN_REJECTED
        )

    def test_filters(self) -> None:
        self.assertEqual(count(self.filterset, self.queryset, {"state": ["ambiguous", "confirmed"]}), 2)
        self.assertEqual(count(self.filterset, self.queryset, {"pinned": ["rejected"]}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"vrf_id": [self.vrf.pk]}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"ip_address_id": [self.ip.pk]}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"record_id": [self.record.pk]}), 3)
        self.assertEqual(count(self.filterset, self.queryset, {"candidates": [2]}), 1)

    def test_address_filters(self) -> None:
        self.assertEqual(count(self.filterset, self.queryset, {"address": ["198.51.100.9"]}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"within": "198.51.100.0/24"}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"within": "2001:db8::/32"}), 1)

    def test_q(self) -> None:
        self.assertEqual(count(self.filterset, self.queryset, {"q": "duplicate"}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"q": "WWW.example"}), 3)


class DNSRecordChangeFilterSetTest(TestCase, BaseFilterSetTestMixin):
    queryset = DNSRecordChange.objects.all()
    filterset = DNSRecordChangeFilterSet
    ignore_fields = ("before", "after")

    @classmethod
    def setUpTestData(cls) -> None:
        cls.source = make_source()
        cls.sync_run = make_run(cls.source)
        cls.rrset = make_rrset(make_zone(), "www.example.com.")
        cls.record = make_record(cls.rrset)
        make_change(cls.rrset, record=cls.record, run=cls.sync_run, source=cls.source, action="added", server="dns1")
        make_change(cls.rrset, action=DNSRecordChangeActionChoices.ACTION_REMOVED, server="dns2")
        make_change(make_rrset(), action="ttl_changed")

    def test_filters(self) -> None:
        self.assertEqual(count(self.filterset, self.queryset, {"rrset_id": [self.rrset.pk]}), 2)
        self.assertEqual(count(self.filterset, self.queryset, {"record_id": [self.record.pk]}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"run_id": [self.sync_run.pk]}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"source_id": [self.source.pk]}), 1)
        self.assertEqual(count(self.filterset, self.queryset, {"action": ["removed", "ttl_changed"]}), 2)
        self.assertEqual(count(self.filterset, self.queryset, {"server": ["dns2"]}), 1)

    def test_q(self) -> None:
        self.assertEqual(count(self.filterset, self.queryset, {"q": "WWW.example"}), 2)
        self.assertEqual(count(self.filterset, self.queryset, {"q": "dns1"}), 1)
