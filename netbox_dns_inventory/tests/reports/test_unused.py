"""Rules of the unused-record report (prompt 5.2), one test per reason code, plus scoring and lifecycle."""

from __future__ import annotations

from datetime import timedelta

from core.models import ObjectChange
from dcim.choices import DeviceStatusChoices
from dcim.models import Interface
from django.db import connection
from django.test.utils import CaptureQueriesContext
from ipam.choices import IPAddressRoleChoices, IPAddressStatusChoices
from ipam.models import IPAddress, Service
from virtualization.choices import VirtualMachineStatusChoices

from netbox_dns_inventory.choices import DNSRecordStateChoices as RecordState
from netbox_dns_inventory.models import DNSFinding, DNSRecord, LoadBalancer, LoadBalancerMember, LoadBalancerVIP
from netbox_dns_inventory.reports import codes
from netbox_dns_inventory.reports.run import run_reports, run_zone_reports
from netbox_dns_inventory.reports.settings import ReportSettings
from netbox_dns_inventory.tests.helpers import NOW, make_rrset

from .base import ReportTestCase


class UnusedRuleTest(ReportTestCase):
    def test_no_netbox_ip_and_orphan_forward(self) -> None:
        record = self.rec(self.fwd, "host1.example.com.", "A", "192.0.2.10")
        self.evaluate()
        self.assertEqual(self.reasons(record), {codes.NO_NETBOX_IP, codes.ORPHAN_FORWARD})
        finding = self.finding(record)
        assert finding is not None
        self.assertEqual(finding.reason_code, codes.NO_NETBOX_IP)
        self.assertEqual(finding.score, 45)
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(finding.details["reasons"][codes.NO_NETBOX_IP]["address"], "192.0.2.10")
        self.assertEqual(finding.details["fqdn"], "host1.example.com.")

    def test_ambiguous_address_is_not_missing(self) -> None:
        record = self.rec(self.fwd, "host1.example.com.", "A", "192.0.2.10")
        self.ip("192.0.2.10/24")
        self.ip("192.0.2.10/32")
        self.evaluate()
        self.assertNotIn(codes.NO_NETBOX_IP, self.reasons(record))

    def test_uncorrelated_record_is_not_judged(self) -> None:
        record = self.rec(self.fwd, "host1.example.com.", "A", "192.0.2.10")
        self.evaluate(correlate=False)
        self.assertEqual(self.reasons(record), {codes.ORPHAN_FORWARD})

    def test_ip_deprecated_by_ip_status_and_host_status(self) -> None:
        deprecated = self.rec(self.fwd, "old.example.com.", "A", "192.0.2.11")
        self.ip("192.0.2.11/24", status=IPAddressStatusChoices.STATUS_DEPRECATED)
        vm, _ips = self.vm("offline", "192.0.2.12/24")
        vm.status = VirtualMachineStatusChoices.STATUS_OFFLINE
        vm.save()
        offline = self.rec(self.fwd, "offline.example.com.", "A", "192.0.2.12")
        device = self.device("planned")
        device.status = DeviceStatusChoices.STATUS_PLANNED
        device.save()
        iface = Interface.objects.create(device=device, name="eth0", type="1000base-t")
        IPAddress.objects.create(address="192.0.2.13/24", assigned_object=iface)
        planned = self.rec(self.fwd, "planned.example.com.", "A", "192.0.2.13")
        self.evaluate()
        self.assertIn(codes.IP_DEPRECATED, self.reasons(deprecated))
        self.assertIn(codes.IP_DEPRECATED, self.reasons(offline))
        self.assertIn(codes.IP_DEPRECATED, self.reasons(planned))
        facts = self.finding(offline).details["reasons"][codes.IP_DEPRECATED]  # type: ignore[union-attr]
        self.assertEqual(facts["host"], "offline")
        self.assertEqual(facts["host_status"], "offline")
        # the keys of the NetBox objects behind the facts, for the per-user redaction (visibility.py)
        self.assertEqual((facts["host_id"], facts["host_model"]), (vm.pk, "virtualmachine"))
        self.assertIsNotNone(facts["ip_id"])
        planned_facts = self.finding(planned).details["reasons"][codes.IP_DEPRECATED]  # type: ignore[union-attr]
        self.assertEqual((planned_facts["host_id"], planned_facts["host_model"]), (device.pk, "device"))

    def test_ip_unassigned_and_the_signals_that_mean_in_use(self) -> None:
        lone = self.rec(self.fwd, "lone.example.com.", "A", "192.0.2.20")
        self.ip("192.0.2.20/24")
        vip_role = self.rec(self.fwd, "anycast.example.com.", "A", "192.0.2.21")
        self.ip("192.0.2.21/24", role=IPAddressRoleChoices.ROLE_ANYCAST)
        lb_vip = self.rec(self.fwd, "app.example.com.", "A", "192.0.2.22")
        vip_ip = self.ip("192.0.2.22/24")
        lb = LoadBalancer.objects.create(name="haproxy-1", kind="haproxy")
        LoadBalancerVIP.objects.create(load_balancer=lb, ip_address=vip_ip, name="app")
        natted = self.rec(self.fwd, "public.example.com.", "A", "192.0.2.23")
        inside = self.ip("10.0.0.23/24")
        self.ip("192.0.2.23/24", nat_inside=inside)
        serviced = self.rec(self.fwd, "svc.example.com.", "A", "192.0.2.24")
        svc_ip = self.ip("192.0.2.24/24")
        device = self.device("svc-host")
        service = Service.objects.create(parent=device, name="dns", port_mappings=["udp/53"])
        service.ipaddresses.add(svc_ip)
        member = self.rec(self.fwd, "member.example.com.", "A", "192.0.2.25")
        self.ip("192.0.2.25/24")
        vip = LoadBalancerVIP.objects.get(name="app")
        LoadBalancerMember.objects.create(vip=vip, address="192.0.2.25")
        self.evaluate()
        self.assertIn(codes.IP_UNASSIGNED, self.reasons(lone))
        for record in (vip_role, lb_vip, natted, serviced, member):
            self.assertNotIn(codes.IP_UNASSIGNED, self.reasons(record), record)

    def test_orphan_ptr(self) -> None:
        orphan = self.rec(self.rev, "30.2.0.192.in-addr.arpa.", "PTR", "ghost.example.com.")
        paired = self.rec(self.rev, "31.2.0.192.in-addr.arpa.", "PTR", "real.example.com.")
        forward = self.rec(self.fwd, "real.example.com.", "A", "192.0.2.31")
        self.evaluate()
        self.assertIn(codes.ORPHAN_PTR, self.reasons(orphan))
        self.assertNotIn(codes.ORPHAN_PTR, self.reasons(paired))
        self.assertNotIn(codes.ORPHAN_FORWARD, self.reasons(forward))

    def test_dangling_cname_and_external_targets(self) -> None:
        dangling = self.rec(self.fwd, "old.example.com.", "CNAME", "gone.example.com.")
        alive = self.rec(self.fwd, "www.example.com.", "CNAME", "web.example.com.")
        self.rec(self.fwd, "web.example.com.", "A", "192.0.2.40")
        wildcard = self.rec(self.fwd, "x.example.com.", "CNAME", "a.dyn.example.com.")
        self.rec(self.fwd, "*.dyn.example.com.", "A", "192.0.2.41")
        external = self.rec(self.fwd, "cdn.example.com.", "CNAME", "edge.example.net.")
        self.evaluate()
        self.assertIn(codes.DANGLING_CNAME, self.reasons(dangling))
        facts = self.finding(dangling).details["reasons"][codes.DANGLING_CNAME]  # type: ignore[union-attr]
        self.assertEqual(facts["target_zone"], "example.com.")
        for record in (alive, wildcard, external):
            self.assertNotIn(codes.DANGLING_CNAME, self.reasons(record))

    def test_cname_loop(self) -> None:
        a = self.rec(self.fwd, "a.example.com.", "CNAME", "b.example.com.")
        b = self.rec(self.fwd, "b.example.com.", "CNAME", "a.example.com.")
        selfloop = self.rec(self.fwd, "c.example.com.", "CNAME", "c.example.com.")
        chain = self.rec(self.fwd, "d.example.com.", "CNAME", "a.example.com.")
        fine = self.rec(self.fwd, "e.example.com.", "CNAME", "f.example.com.")
        self.rec(self.fwd, "f.example.com.", "A", "192.0.2.50")
        self.evaluate()
        for record in (a, b, selfloop, chain):
            self.assertIn(codes.CNAME_LOOP, self.reasons(record))
        self.assertNotIn(codes.CNAME_LOOP, self.reasons(fine))
        loop = self.finding(a).details["reasons"][codes.CNAME_LOOP]["chain"]  # type: ignore[union-attr]
        self.assertEqual(loop, "a.example.com. -> b.example.com. -> a.example.com.")

    def test_not_seen(self) -> None:
        gone = self.rec(self.fwd, "gone.example.com.", "A", "192.0.2.60")
        DNSRecord.objects.filter(pk=gone.pk).update(state=RecordState.STATE_STALE, stale_since=NOW - timedelta(days=20))
        recent = self.rec(self.fwd, "recent.example.com.", "A", "192.0.2.61")
        DNSRecord.objects.filter(pk=recent.pk).update(
            state=RecordState.STATE_STALE, stale_since=NOW - timedelta(days=2)
        )
        absent = self.rec(self.fwd, "absent.example.com.", "A", "192.0.2.62")
        DNSRecord.objects.filter(pk=absent.pk).update(
            state=RecordState.STATE_ABSENT, stale_since=NOW - timedelta(days=90)
        )
        self.evaluate()
        self.assertIn(codes.NOT_SEEN, self.reasons(gone))
        self.assertNotIn(codes.NOT_SEEN, self.reasons(recent))
        self.assertEqual(self.reasons(absent), {codes.NOT_SEEN})

    def test_name_mismatch(self) -> None:
        self.vm("srv01", "192.0.2.70/24")
        match = self.rec(self.fwd, "srv01.example.com.", "A", "192.0.2.70")
        mismatch = self.rec(self.fwd, "mail.example.com.", "A", "192.0.2.70")
        ptr = self.rec(self.rev, "70.2.0.192.in-addr.arpa.", "PTR", "oldname.example.com.")
        self.vm("web.example.com", "192.0.2.71/24")
        full = self.rec(self.fwd, "web.example.com.", "A", "192.0.2.71")
        self.evaluate()
        self.assertNotIn(codes.NAME_MISMATCH, self.reasons(match))
        self.assertIn(codes.NAME_MISMATCH, self.reasons(mismatch))
        self.assertIn(codes.NAME_MISMATCH, self.reasons(ptr))
        self.assertNotIn(codes.NAME_MISMATCH, self.reasons(full))

    def test_empty_zone(self) -> None:
        empty = self.zone(self.dns_view, "empty.example.com.")
        self.complete(empty)
        ns = make_rrset(empty, "empty.example.com.", rrtype=2)
        DNSRecord.objects.create(
            rrset=ns, rdata_text="ns1.example.com.", rdata_digest=b"n" * 32, first_seen=NOW, last_seen=NOW
        )
        never_synced = self.zone(self.dns_view, "new.example.com.")
        self.evaluate(empty, never_synced)
        self.assertEqual(self.reasons(empty), {codes.EMPTY_ZONE})
        self.assertEqual(self.reasons(never_synced), set())
        finding = self.finding(empty)
        assert finding is not None
        self.assertEqual(finding.details["fqdn"], "empty.example.com.")

    def test_disabled_reasons_scores_and_cap(self) -> None:
        record = self.rec(self.fwd, "host1.example.com.", "A", "192.0.2.10")
        settings = ReportSettings(
            enabled_reasons=frozenset({codes.NO_NETBOX_IP, codes.ORPHAN_FORWARD}),
            scores={codes.NO_NETBOX_IP: 90, codes.ORPHAN_FORWARD: 30},
        )
        self.evaluate(settings=settings)
        finding = self.finding(record)
        assert finding is not None
        self.assertEqual(finding.score, 100)
        self.assertEqual(finding.severity, "high")
        self.evaluate(settings=ReportSettings(enabled_reasons=frozenset({codes.EMPTY_ZONE})))
        finding.refresh_from_db()
        self.assertEqual(finding.status, "resolved")


class LifecycleTest(ReportTestCase):
    def test_reevaluation_is_idempotent_and_writes_no_object_changes(self) -> None:
        record = self.rec(self.fwd, "host1.example.com.", "A", "192.0.2.10")
        self.evaluate()
        changes = ObjectChange.objects.count()
        first = list(DNSFinding.objects.values_list("pk", "last_seen", "status"))
        with CaptureQueriesContext(connection) as ctx:
            run_zone_reports(self.fwd, now=NOW + timedelta(hours=1), settings=ReportSettings())
        self.assertEqual(list(DNSFinding.objects.values_list("pk", "last_seen", "status")), first)
        self.assertEqual(ObjectChange.objects.count(), changes)
        self.assertFalse(any(q["sql"].lstrip().upper().startswith('INSERT INTO "CORE') for q in ctx.captured_queries))
        run_zone_reports(self.fwd, now=NOW + timedelta(days=2), settings=ReportSettings())
        self.assertEqual(
            DNSFinding.objects.get(object_id=record.pk, kind=codes.KIND_UNUSED).last_seen, NOW + timedelta(days=2)
        )

    def test_resolution_and_reopening(self) -> None:
        record = self.rec(self.fwd, "host1.example.com.", "A", "192.0.2.10")
        self.evaluate()
        self.rec(self.rev, "10.2.0.192.in-addr.arpa.", "PTR", "host1.example.com.")
        _vm, ips = self.vm("host1", "192.0.2.10/24")
        self.evaluate()
        finding = self.finding(record)
        assert finding is not None
        self.assertEqual(finding.status, "resolved")
        ips[0].delete()
        self.evaluate()
        finding.refresh_from_db()
        self.assertEqual(finding.status, "open")

    def test_run_reports_over_all_zones_reactivates_expired_suppressions(self) -> None:
        record = self.rec(self.fwd, "host1.example.com.", "A", "192.0.2.10")
        self.evaluate()
        finding = self.finding(record)
        assert finding is not None
        DNSFinding.objects.filter(pk=finding.pk).update(status="suppressed", suppressed_until=NOW + timedelta(days=1))
        other = DNSFinding.objects.create(
            kind="stale_record",
            fingerprint="x",
            status="suppressed",
            suppressed_until=NOW - timedelta(days=1),
            first_seen=NOW,
            last_seen=NOW,
        )
        result = run_reports(now=NOW, settings=ReportSettings())
        self.assertEqual(result.zones, 2)
        self.assertEqual(result.reactivated, 1)
        other.refresh_from_db()
        self.assertEqual(other.status, "open")
        finding.refresh_from_db()
        self.assertEqual(finding.status, "suppressed")
        result = run_reports(now=NOW + timedelta(days=2), settings=ReportSettings())
        finding.refresh_from_db()
        self.assertEqual(finding.status, "open")
        self.assertIn("zones", result.as_dict())
