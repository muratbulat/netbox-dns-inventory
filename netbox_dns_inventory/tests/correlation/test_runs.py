"""Load balancer findings, the mapping adapter (synthetic configuration), recompute, job, command and sync hook."""

from __future__ import annotations

from datetime import timedelta
from io import StringIO
from typing import Any
from unittest import mock

from django.contrib.contenttypes.models import ContentType
from django.core.management import call_command
from django.db import DatabaseError
from extras.choices import CustomFieldTypeChoices
from extras.models import CustomField
from ipam.models import IPAddress

from netbox_dns_inventory.choices import DNSFindingStatusChoices as Status
from netbox_dns_inventory.correlation import findings as f
from netbox_dns_inventory.correlation import jobs, mapping
from netbox_dns_inventory.correlation.mapping import MappingError, apply_mapping, parse_mapping
from netbox_dns_inventory.correlation.run import (
    ASSOCIATIONS,
    CorrelationSettings,
    correlate_one_zone,
    get_correlation_settings,
    recompute,
)
from netbox_dns_inventory.models import (
    DNSFinding,
    IPAssociation,
    LoadBalancer,
    LoadBalancerMember,
    LoadBalancerVIP,
)
from netbox_dns_inventory.sync.reconcile import ANALYZE_MIN_ROWS, refresh_statistics
from netbox_dns_inventory.tests.helpers import NOW, make_state
from netbox_dns_inventory.tests.sync.base import SOA, SyncTestCase

from .base import CorrelationTestCase


def _status(kind: str) -> dict[str, str]:
    return dict(DNSFinding.objects.filter(kind=kind).values_list("fingerprint", "status"))


class LoadBalancerFindingsTest(CorrelationTestCase):
    def test_findings_lifecycle(self) -> None:
        view = self.view()
        zone = self.zone(view)
        source = self.source(view)
        lb = LoadBalancer.objects.create(name="haproxy-1", kind="haproxy")
        vip = LoadBalancerVIP.objects.create(load_balancer=lb, ip_address=self.ip("192.0.2.60/24"), name="web")
        key = f"{vip.pk}"

        f.sync_load_balancer_findings(now=NOW)
        self.assertEqual(_status(f.KIND_VIP_WITHOUT_DNS), {f"vnd:{key}": Status.STATUS_OPEN})
        finding = DNSFinding.objects.get(kind=f.KIND_VIP_WITHOUT_DNS)
        self.assertEqual((finding.severity, finding.object_id), ("info", vip.pk))

        # A name now reaches the VIP: no longer "without DNS", but it has no members.
        self.record(zone, "web.example.com.", "A", "192.0.2.60", source=source)
        correlate_one_zone(zone, now=NOW)
        counts = f.sync_load_balancer_findings(now=NOW + timedelta(minutes=1))
        self.assertEqual(counts[f.KIND_DNS_TO_VIP_WITHOUT_MEMBERS], 1)
        self.assertEqual(_status(f.KIND_VIP_WITHOUT_DNS), {f"vnd:{key}": Status.STATUS_RESOLVED})
        self.assertEqual(_status(f.KIND_DNS_TO_VIP_WITHOUT_MEMBERS), {f"dvm:{key}": Status.STATUS_OPEN})

        # An address-only member whose address is not in NetBox.
        LoadBalancerMember.objects.create(vip=vip, address="10.250.0.9", port=8080)
        f.sync_load_balancer_findings(now=NOW + timedelta(minutes=2))
        self.assertEqual(_status(f.KIND_DNS_TO_VIP_WITHOUT_MEMBERS), {f"dvm:{key}": Status.STATUS_RESOLVED})
        self.assertEqual(_status(f.KIND_MEMBER_IP_NOT_IN_NETBOX), {f"mnn:{key}:10.250.0.9": Status.STATUS_OPEN})

        # The address is documented in NetBox: resolved; refreshing again keeps one row per fingerprint.
        self.ip("10.250.0.9/24")
        f.sync_load_balancer_findings(now=NOW + timedelta(minutes=3))
        self.assertEqual(_status(f.KIND_MEMBER_IP_NOT_IN_NETBOX), {f"mnn:{key}:10.250.0.9": Status.STATUS_RESOLVED})

        # NAT: a name on the outside address also reaches the VIP.
        other = LoadBalancerVIP.objects.create(load_balancer=lb, ip_address=self.ip("10.250.1.1/24"), name="inner")
        self.ip("203.0.113.61/24", nat_inside=other.ip_address)
        self.record(zone, "pub.example.com.", "A", "203.0.113.61", source=source)
        correlate_one_zone(zone, now=NOW)
        f.sync_load_balancer_findings(now=NOW + timedelta(minutes=4))
        self.assertNotIn(f"vnd:{other.pk}", {k for k, v in _status(f.KIND_VIP_WITHOUT_DNS).items() if v == "open"})
        self.assertEqual(_status(f.KIND_DNS_TO_VIP_WITHOUT_MEMBERS)[f"dvm:{other.pk}"], Status.STATUS_OPEN)

        # The VIP disappears: its findings resolve; a resolved finding that is detected again reopens.
        vip.members.all().delete()
        f.sync_load_balancer_findings(now=NOW + timedelta(minutes=5))
        self.assertEqual(_status(f.KIND_DNS_TO_VIP_WITHOUT_MEMBERS)[f"dvm:{key}"], Status.STATUS_OPEN)


class MappingParseTest(CorrelationTestCase):
    def test_disabled_and_invalid_settings(self) -> None:
        self.assertIsNone(parse_mapping(None))
        self.assertIsNone(parse_mapping({}))
        self.assertFalse(apply_mapping(None).enabled)
        bad: list[Any] = [
            ["not a mapping"],
            {"load_balancer": {"name": "x"}, "vip": {"tag": "t"}, "extra": 1},
            {"vip": {"tag": "t"}},
            {"load_balancer": {"name": "x", "kind": "citrix"}, "vip": {"tag": "t"}},
            {"load_balancer": {"name": "x"}, "vip": {}},
            {"load_balancer": {"name": "x"}, "vip": {"role": "printer"}},
            {"load_balancer": {"name": "x"}, "vip": {"tag": "t"}, "members": {"custom_field": "a", "vip_field": "b"}},
            {"load_balancer": {"name": "x"}, "vip": {"tag": "t"}, "protocol": "sctp"},
            {"load_balancer": {"name": "x" * 101}, "vip": {"tag": "t"}},
            {"load_balancer": {"name": "x"}, "vip": {"tag": 5}},
        ]
        for raw in bad:
            with self.subTest(raw=raw), self.assertRaises(MappingError):
                parse_mapping(raw)
        parsed = parse_mapping(
            {"load_balancer": {"name": " f5-dmz ", "kind": "f5"}, "vip": {"role": "vip"}, "protocol": "tcp"}
        )
        self.assertEqual(
            (parsed.load_balancer_name, parsed.load_balancer_kind, parsed.vip_role, parsed.protocol),  # type: ignore[union-attr]
            ("f5-dmz", "f5", "vip", "tcp"),
        )

    def test_member_entries(self) -> None:
        self.assertEqual(
            mapping._member_entries("192.0.2.10, 192.0.2.11:8443 [2001:db8::1]:443 2001:db8::2 bad 192.0.2.10 h:x"),
            [("192.0.2.10", None), ("192.0.2.11", 8443), ("2001:db8::1", 443), ("2001:db8::2", None)],
        )
        self.assertEqual(mapping._member_entries(["192.0.2.12:70000", ""]), [("192.0.2.12", None)])
        self.assertEqual(mapping._member_entries(42), [])
        self.assertEqual((mapping._port("443"), mapping._port("x"), mapping._port(0)), (443, None, None))


class MappingAdapterTest(CorrelationTestCase):
    """A synthetic mapping: the real field names are configured once the external sync is confirmed."""

    CONFIG: dict[str, Any] = {
        "load_balancer": {"name": "f5-dmz", "kind": "f5"},
        "load_balancer_field": "f5_device",
        "vip": {"tag": "f5-vip", "custom_field": "f5_vip"},
        "members": {"custom_field": "f5_pool_members"},
        "port_field": "f5_vip_port",
        "protocol": "tcp",
    }

    def setUp(self) -> None:
        super().setUp()
        ip_type = ContentType.objects.get_for_model(IPAddress)
        for name, kind in (
            ("f5_vip", CustomFieldTypeChoices.TYPE_BOOLEAN),
            ("f5_pool_members", CustomFieldTypeChoices.TYPE_TEXT),
            ("f5_vip_port", CustomFieldTypeChoices.TYPE_INTEGER),
            ("f5_device", CustomFieldTypeChoices.TYPE_TEXT),
            ("f5_serves", CustomFieldTypeChoices.TYPE_TEXT),
        ):
            field = CustomField.objects.create(name=name, type=kind)
            field.object_types.set([ip_type])
        self.tag_vip = self.tag("f5-vip")
        self.ip("10.3.0.1/24")
        self.ip("10.3.0.2/24")
        self.ip("10.3.0.3/24")
        self.ip("10.3.0.3/24")  # duplicate: never guessed, stored as address-only
        self.vip_ip = self.ip("198.51.100.80/24", self.tag_vip)
        self.vip_ip.custom_field_data = {
            "f5_vip": True,
            "f5_pool_members": "10.3.0.1:8080, 10.3.0.2:8080, 10.3.0.3, 10.3.0.99",
            "f5_vip_port": 443,
        }
        self.vip_ip.save()
        untagged = self.ip("198.51.100.81/24")
        untagged.custom_field_data = {"f5_vip": True, "f5_pool_members": "10.3.0.1"}
        untagged.save()

    def apply(self, config: dict[str, Any] | None = None) -> Any:
        return apply_mapping(parse_mapping(config or self.CONFIG))

    def test_mapping_materializes_and_is_idempotent(self) -> None:
        result = self.apply()
        self.assertEqual((result.vips, result.vips_created, result.members_created), (1, 1, 4))
        vip = LoadBalancerVIP.objects.get(origin="netbox_mapping")
        self.assertEqual(
            (vip.load_balancer.name, vip.load_balancer.kind, vip.port, vip.protocol), ("f5-dmz", "f5", 443, "tcp")
        )
        members = {(str(m.target.address.ip) if m.target else m.address, m.port) for m in vip.members.all()}
        self.assertEqual(members, {("10.3.0.1", 8080), ("10.3.0.2", 8080), ("10.3.0.3", None), ("10.3.0.99", None)})
        again = self.apply()
        self.assertEqual(
            (again.vips_created, again.members_created, again.members_deleted, again.vips_deleted), (0, 0, 0, 0)
        )
        counts = f.sync_load_balancer_findings(now=NOW)
        self.assertEqual(counts[f.KIND_MEMBER_IP_NOT_IN_NETBOX], 1)  # 10.3.0.99 only; 10.3.0.3 exists (twice)

        # Member removed upstream and the load balancer named by a custom field.
        self.vip_ip.custom_field_data = {
            **self.vip_ip.custom_field_data,
            "f5_pool_members": "10.3.0.1:8080",
            "f5_device": "f5-edge",
        }
        self.vip_ip.save()
        changed = self.apply()
        self.assertEqual((changed.vips_created, changed.vips_deleted, changed.members_created), (1, 1, 1))
        self.assertEqual(LoadBalancerVIP.objects.get(origin="netbox_mapping").load_balancer.name, "f5-edge")

        # The VIP is no longer tagged: its mapping rows go away, manual rows stay.
        manual = LoadBalancerVIP.objects.create(
            load_balancer=LoadBalancer.objects.create(name="manual-lb"), ip_address=self.vip_ip
        )
        self.vip_ip.tags.clear()
        gone = self.apply()
        self.assertEqual(gone.vips_deleted, 1)
        self.assertEqual(list(LoadBalancerVIP.objects.all()), [manual])

    def test_manual_vip_is_never_overwritten(self) -> None:
        lb = LoadBalancer.objects.create(name="f5-dmz", kind="f5")
        manual = LoadBalancerVIP.objects.create(load_balancer=lb, ip_address=self.vip_ip, protocol="tcp", port=443)
        result = self.apply()
        self.assertEqual(result.skipped, [f"vip {manual.pk}: exists with origin manual"])
        self.assertFalse(manual.members.exists())
        self.assertEqual(result.as_dict()["skipped"], result.skipped)

    def test_members_by_vip_field_and_role(self) -> None:
        for address in ("10.3.0.1/24", "10.3.0.2/24"):
            ip = IPAddress.objects.get(address=address)
            ip.custom_field_data = {"f5_serves": "198.51.100.80"}
            ip.save()
        config = {
            "load_balancer": {"name": "f5-dmz"},
            "vip": {"tag": "f5-vip"},
            "members": {"vip_field": "f5_serves"},
        }
        result = self.apply(config)
        self.assertEqual(result.members_created, 2)
        vip = LoadBalancerVIP.objects.get(origin="netbox_mapping")
        self.assertEqual((vip.protocol, vip.port, vip.load_balancer.kind), ("any", None, "other"))
        self.vip_ip.role = "vip"
        self.vip_ip.save()
        self.assertEqual(self.apply({**config, "vip": {"role": "vip"}}).vips, 1)


class RecomputeTest(CorrelationTestCase):
    def test_recompute_command_job_and_settings(self) -> None:
        view = self.view()
        zone = self.zone(view)
        source = self.source(view)
        make_state(source, zone)
        self.ip("192.0.2.70/24")
        self.record(zone, "r.example.com.", "A", "192.0.2.70", source=source)
        settings = CorrelationSettings(lb_mapping=None)
        result = recompute(settings=settings, now=NOW)
        self.assertEqual((result.zones, result.associations, result.written), (1, 1, 1))
        self.assertEqual(result.as_dict()["mapping"]["enabled"], False)
        self.assertIn(f.KIND_VIP_WITHOUT_DNS, result.findings)
        self.assertEqual(recompute(settings=settings, now=NOW).written, 0)  # idempotent

        defaults = get_correlation_settings()
        self.assertEqual(
            (defaults.correlate_after_sync, defaults.interval, defaults.prefer_vip_role, defaults.lb_mapping),
            (True, 60, True, None),
        )

        out = StringIO()
        call_command("dnsinv_correlate", "--all", "--inline", stdout=out)
        self.assertIn("correlated 1 zones: 1 associations, 0 written, 0 deleted", out.getvalue())
        job = jobs.enqueue_correlation(source, immediate=True)
        self.assertEqual(job.data["zones"], 1)
        self.assertEqual(job.data["findings"], {})  # a per-source run leaves the load balancer findings alone
        other = self.source(view)
        self.assertEqual(recompute(source=other, settings=settings, now=NOW).zones, 0)


class SyncHookTest(SyncTestCase):
    def test_sync_correlates_reconciled_zones(self) -> None:
        IPAddress.objects.create(address="192.0.2.90/24")
        source = self.make_source()
        zone = self.make_zone("example.test.")
        self.provider(source).set_zone("example.test.", [SOA, ("www", "A", 300, "192.0.2.90")])
        self.sync(source)
        assoc = IPAssociation.objects.get(record__rrset__zone=zone)
        self.assertEqual(str(assoc.address), "192.0.2.90")
        self.assertIsNotNone(assoc.ip_address_id)

        # Unchanged snapshot (A7): no DNSRecordChange, no ObjectChange, and the association is not rewritten.
        changes, objects = self.change_count(), self.object_change_count()
        before = list(IPAssociation.objects.values_list("pk", "computed_at"))
        self.clock.advance(minutes=5)
        self.sync(source)
        self.assertEqual((self.change_count(), self.object_change_count()), (changes, objects))
        self.assertEqual(list(IPAssociation.objects.values_list("pk", "computed_at")), before)

    def test_correlation_can_be_disabled_and_errors_do_not_fail_the_sync(self) -> None:
        IPAddress.objects.create(address="192.0.2.91/24")
        source = self.make_source()
        self.make_zone("example.test.")
        self.provider(source).set_zone("example.test.", [SOA, ("www", "A", 300, "192.0.2.91")])
        self.sync(source, correlation=CorrelationSettings(correlate_after_sync=False))
        self.assertFalse(IPAssociation.objects.exists())
        self.provider(source).set_zone("example.test.", [SOA, ("www", "A", 300, "192.0.2.92")], serial=2)
        with mock.patch("netbox_dns_inventory.correlation.run.correlate_one_zone", side_effect=DatabaseError("boom")):
            run = self.sync(source)
        self.assertEqual(run.status, "ok")
        self.assertFalse(IPAssociation.objects.exists())


class PlannerStatisticsTest(CorrelationTestCase):
    """A large write is followed by an ANALYZE of the association table (regression of a measured 20 s report query)."""

    def test_large_correlation_refreshes_statistics_before_the_reports(self) -> None:
        view = self.view()
        zone = self.zone(view)
        source = self.source(view)
        make_state(source, zone)
        count = ANALYZE_MIN_ROWS + 5
        IPAddress.objects.bulk_create([IPAddress(address=f"10.77.{i // 250}.{i % 250 + 1}/32") for i in range(count)])
        for i in range(count):
            self.record(zone, f"h{i}.example.com.", "A", f"10.77.{i // 250}.{i % 250 + 1}", source=source)

        order: list[str] = []
        real = refresh_statistics

        def analyze(written: dict[str, int]) -> list[str]:
            order.append("analyze")
            return real(written)

        def reports(*args: Any, **kwargs: Any) -> None:
            order.append("reports")

        with (
            mock.patch("netbox_dns_inventory.correlation.run.refresh_statistics", side_effect=analyze) as spy,
            mock.patch("netbox_dns_inventory.reports.run.safe_zone_reports", side_effect=reports),
        ):
            stats = correlate_one_zone(zone, now=NOW)

        self.assertEqual(stats.written, count)
        spy.assert_called_once_with({ASSOCIATIONS: count})
        self.assertEqual(order, ["analyze", "reports"])

    def test_small_correlation_runs_no_analyze(self) -> None:
        view = self.view()
        zone = self.zone(view)
        self.ip("192.0.2.80/24")
        self.record(zone, "one.example.com.", "A", "192.0.2.80")
        with mock.patch("netbox_dns_inventory.sync.reconcile._fetch") as fetch:
            correlate_one_zone(zone, now=NOW)
        fetch.assert_not_called()  # below ANALYZE_MIN_ROWS: not even the estimate query is issued
