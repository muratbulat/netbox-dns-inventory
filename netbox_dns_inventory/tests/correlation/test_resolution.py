"""Resolution service, VIP marks and split-horizon comparison (A5, A6, A9, A15)."""

from __future__ import annotations

from typing import Any

from dcim.models import Interface
from django.contrib.contenttypes.models import ContentType
from django.db import connection
from django.test.utils import CaptureQueriesContext
from ipam.choices import IPAddressRoleChoices
from ipam.models import FHRPGroup, FHRPGroupAssignment, IPAddress, Service
from virtualization.models import VirtualMachine

from netbox_dns_inventory.correlation import (
    compare_views,
    names_for_object,
    resolve_rrset,
    views_differ,
    vip_hops_for_ips,
    vip_marks_for_ips,
    vip_marks_for_records,
    vip_marks_for_rrsets,
)
from netbox_dns_inventory.correlation import resolve as r
from netbox_dns_inventory.correlation.run import correlate_one_zone
from netbox_dns_inventory.correlation.vips import ORIGIN_NETBOX_NATIVE
from netbox_dns_inventory.models import DNSFinding, DNSRRset, LoadBalancer, LoadBalancerMember, LoadBalancerVIP
from netbox_dns_inventory.tests.helpers import NOW, make_rrset

from .base import ALL_VIEW_MODELS, CorrelationTestCase


class ResolutionTestCase(CorrelationTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.v = self.view(name="internal.internal.example")
        self.z = self.zone(self.v)
        self.src = self.source(self.v)
        self.admin = self.user_with(*ALL_VIEW_MODELS)

    def rec(self, fqdn: str, rrtype: str, rdata: str, zone: Any = None, source: Any = None) -> Any:
        return self.record(zone or self.z, fqdn, rrtype, rdata, source=source or self.src)

    def correlate(self, zone: Any = None) -> None:
        correlate_one_zone(zone or self.z, now=NOW)

    def rrset(self, fqdn: str, zone: Any = None) -> DNSRRset:
        return DNSRRset.objects.filter(zone=zone or self.z, fqdn_ci=fqdn).order_by("rrtype").first()

    def haproxy(self, address: str, *members: Any, name: str = "haproxy-1") -> LoadBalancerVIP:
        lb = LoadBalancer.objects.get_or_create(name=name, defaults={"kind": "haproxy"})[0]
        vip = LoadBalancerVIP.objects.create(
            load_balancer=lb,
            ip_address=self.ip(address),
            name="web",
            protocol="tcp",
            port=443,
            hostnames=["app.example.com"],
        )
        for target in members:
            LoadBalancerMember.objects.create(
                vip=vip,
                target_object_type=ContentType.objects.get_for_model(type(target)),
                target_object_id=target.pk,
                port=8443,
            )
        return vip


class A9VipCnameMembersTest(ResolutionTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.vms = [self.vm(f"web-{n}", f"10.1.0.{n}/24")[0] for n in (1, 2, 3)]
        self.vip = self.haproxy("192.0.2.10/24", *self.vms)
        self.rec("app.example.com.", "CNAME", "lb.example.com.")
        self.lb_record = self.rec("lb.example.com.", "A", "192.0.2.10")
        self.correlate()

    def test_a9_forward_chain_reaches_members(self) -> None:
        chain = resolve_rrset(self.rrset("app.example.com."), self.admin)
        assert chain is not None
        self.assertEqual(chain.status, r.STATUS_RESOLVED)
        self.assertEqual([s.target for s in chain.cname_chain], ["lb.example.com."])
        hop = chain.addresses[0]
        self.assertEqual((hop.address, hop.ip.pk), ("192.0.2.10", self.vip.ip_address_id))  # type: ignore[union-attr]
        self.assertTrue(hop.is_vip)
        vip = hop.vips[0]
        self.assertEqual((vip.load_balancer.display, vip.kind, vip.origin), ("haproxy-1", "haproxy", "manual"))  # type: ignore[union-attr]
        self.assertEqual(vip.hostnames, ("app.example.com.",))
        self.assertEqual(sorted(m.host.display for m in vip.members), ["web-1", "web-2", "web-3"])  # type: ignore[union-attr]
        self.assertEqual(
            {m.host_key for m in vip.members}, {("virtualization.virtualmachine", vm.pk) for vm in self.vms}
        )

    def test_a9_reverse_lists_names_via_vip_grouped_by_lb(self) -> None:
        result = names_for_object(self.vms[0], self.admin)
        self.assertEqual(result.direct, [])
        self.assertEqual(len(result.via_vip), 1)
        group = result.via_vip[0]
        self.assertEqual(
            (group.key, group.kind, group.load_balancer.display),  # type: ignore[union-attr]
            (
                f"lb:{self.vip.load_balancer_id}",
                "haproxy",
                "haproxy-1",
            ),
        )
        names = {(n.fqdn, n.alias_of) for n in group.names}
        self.assertEqual(names, {("lb.example.com.", None), ("app.example.com.", "lb.example.com.")})
        self.assertTrue(all(n.via == r.VIA_VIP for n in group.names))
        self.assertFalse(result.is_empty)

    def test_marks_for_rrsets_and_records(self) -> None:
        app = self.rrset("app.example.com.")
        lb = self.rrset("lb.example.com.")
        marks = vip_marks_for_rrsets([app.pk, lb.pk, None], self.admin)  # type: ignore[list-item]
        ((mark, through),) = marks[app.pk]
        self.assertTrue(through)
        self.assertEqual(
            (mark.load_balancer, mark.kind, mark.label), ("haproxy-1", "haproxy", "VIP haproxy-1 (haproxy)")
        )
        self.assertFalse(marks[lb.pk][0][1])
        self.assertEqual(vip_marks_for_records([self.lb_record.pk], self.admin)[self.lb_record.pk][0][0], mark)
        self.assertEqual(vip_marks_for_rrsets([], self.admin), {})

    def test_member_address_and_ip_targets(self) -> None:
        ip_target = IPAddress.objects.get(address="10.1.0.1/24")
        LoadBalancerMember.objects.create(vip=self.vip, address="10.250.0.9", port=8080, weight=5)
        LoadBalancerMember.objects.create(
            vip=self.vip,
            target_object_type=ContentType.objects.get_for_model(IPAddress),
            target_object_id=ip_target.pk,
            port=9000,
        )
        hops = vip_hops_for_ips([self.vip.ip_address_id], self.admin)[self.vip.ip_address_id]
        members = hops[0].members
        self.assertEqual(members[0].address, "10.250.0.9")  # highest weight first
        by_ip = next(m for m in members if m.port == 9000)
        self.assertEqual((by_ip.address, by_ip.host.display), ("10.1.0.1", "web-1"))  # type: ignore[union-attr]
        limited = vip_hops_for_ips([self.vip.ip_address_id], self.admin, member_limit=2)[self.vip.ip_address_id][0]
        self.assertEqual(len(limited.members), 2)
        self.assertTrue(limited.members_truncated)
        # The IP target's VM appears in the reverse lookup of that IP as well.
        self.assertEqual(len(names_for_object(ip_target, self.admin).via_vip), 1)

    def test_query_count_does_not_depend_on_members_or_names(self) -> None:
        def count() -> tuple[int, int]:
            with CaptureQueriesContext(connection) as forward:
                resolve_rrset(self.rrset("app.example.com.").pk, self.admin)
            with CaptureQueriesContext(connection) as reverse:
                names_for_object(self.vms[0], self.admin)
            return len(forward), len(reverse)

        count()  # warm the permission and content type caches
        before = count()
        more = [self.vm(f"extra-{n}", f"10.1.1.{n}/24")[0] for n in range(1, 8)]
        ct = ContentType.objects.get_for_model(VirtualMachine)
        for vm in more:
            LoadBalancerMember.objects.create(vip=self.vip, target_object_type=ct, target_object_id=vm.pk)
        for n in range(5):
            self.rec(f"alias{n}.example.com.", "CNAME", "lb.example.com.")
            self.rec("lb.example.com.", "A", f"192.0.2.{20 + n}")
            self.ip(f"192.0.2.{20 + n}/24")
        self.correlate()
        self.assertEqual(count(), before)


class A6NatPathTest(ResolutionTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.web, (self.inside,) = self.vm("web-nat", "10.1.0.20/24")
        self.outside = self.ip("203.0.113.10/24", nat_inside=self.inside)
        self.rec("www.example.com.", "A", "203.0.113.10")
        self.rec(
            "10.113.0.203.in-addr.arpa.", "PTR", "www.example.com.", zone=self.zone(self.v, "113.0.203.in-addr.arpa.")
        )
        self.correlate()
        self.correlate(self.rrset_zone("113.0.203.in-addr.arpa."))

    def rrset_zone(self, name: str) -> Any:
        return self.v.zones.get(name=name)

    def test_a6_forward_nat_hop(self) -> None:
        chain = resolve_rrset(self.rrset("www.example.com."), self.admin)
        assert chain is not None
        hop = chain.addresses[0]
        self.assertEqual(hop.ip.pk, self.outside.pk)  # type: ignore[union-attr]
        self.assertIsNone(hop.host)
        self.assertEqual(hop.nat_inside.ip.pk, self.inside.pk)  # type: ignore[union-attr]
        self.assertEqual(hop.nat_inside.host.display, "web-nat")  # type: ignore[union-attr]
        self.assertEqual(hop.nat_inside.address, "10.1.0.20")  # type: ignore[union-attr]

    def test_a6_reverse_via_nat(self) -> None:
        result = names_for_object(self.web, self.admin)
        self.assertEqual(result.direct, [])
        self.assertEqual(
            [(n.fqdn, n.through.pk, n.via) for n in result.via_nat],  # type: ignore[union-attr]
            [("www.example.com.", self.outside.pk, r.VIA_NAT)],
        )
        public = names_for_object(self.outside, self.admin)
        self.assertEqual([n.fqdn for n in public.direct], ["www.example.com."])
        self.assertEqual([n.fqdn for n in public.ptr], ["10.113.0.203.in-addr.arpa."])
        chain = resolve_rrset(self.rrset("www.example.com."), self.admin)
        assert chain is not None
        inside_chain = names_for_object(self.inside, self.admin)
        self.assertEqual(len(inside_chain.via_nat), 1)
        self.assertEqual(chain.addresses[0].ip.pk, inside_chain.via_nat[0].through.pk)  # type: ignore[union-attr]

    def test_nat_outside_of_a_vip_is_marked(self) -> None:
        LoadBalancerVIP.objects.create(
            load_balancer=LoadBalancer.objects.create(name="nginx-1", kind="nginx"), ip_address=self.inside
        )
        marks = vip_marks_for_ips([self.outside.pk], self.admin)
        (mark,) = marks[self.outside.pk]
        self.assertTrue(mark.via_nat)
        self.assertEqual(mark.vip_ip_id, self.inside.pk)
        rrset_marks = vip_marks_for_rrsets([self.rrset("www.example.com.").pk], self.admin)
        self.assertEqual(rrset_marks[self.rrset("www.example.com.").pk][0][0].load_balancer, "nginx-1")


class NativeVipTest(ResolutionTestCase):
    def test_role_and_fhrp_are_native_vips(self) -> None:
        anycast = self.ip("198.51.100.53/24", role=IPAddressRoleChoices.ROLE_ANYCAST)
        device = self.device("edge-1")
        iface = Interface.objects.create(device=device, name="eth0", type="1000base-t")
        self.ip("10.2.0.2/24", assigned_object=iface)
        group = FHRPGroup.objects.create(protocol="vrrp2", group_id=10)
        gateway = self.ip("10.2.0.1/24", assigned_object=group)
        FHRPGroupAssignment.objects.create(group=group, interface=iface, priority=200)
        self.rec("gw.example.com.", "A", "10.2.0.1")
        self.rec("ns.example.com.", "A", "198.51.100.53")
        self.correlate()

        marks = vip_marks_for_ips([anycast.pk, gateway.pk], self.admin)
        self.assertEqual((marks[anycast.pk][0].kind, marks[anycast.pk][0].origin), ("anycast", ORIGIN_NETBOX_NATIVE))
        self.assertEqual(marks[gateway.pk][0].kind, "fhrp")
        self.assertEqual(marks[anycast.pk][0].label, "VIP (anycast)")

        hops = vip_hops_for_ips([gateway.pk], self.admin)[gateway.pk]
        self.assertEqual((hops[0].vip.pk, hops[0].members[0].host.display), (group.pk, "edge-1"))  # type: ignore[union-attr]

        result = names_for_object(device, self.admin)
        (fhrp,) = result.via_vip
        self.assertEqual((fhrp.key, fhrp.kind, fhrp.origin), (f"fhrp:{group.pk}", "fhrp", ORIGIN_NETBOX_NATIVE))
        self.assertEqual([n.fqdn for n in fhrp.names], ["gw.example.com."])

        chain = resolve_rrset(self.rrset("gw.example.com."), self.admin)
        assert chain is not None
        self.assertEqual(chain.addresses[0].fhrp_group.pk, group.pk)  # type: ignore[union-attr]

    def test_service_uses_its_addresses_or_parent(self) -> None:
        vm, (ip,) = self.vm("svc-host", "10.1.2.3/24")
        self.rec("svc.example.com.", "A", "10.1.2.3")
        self.correlate()
        own = Service.objects.create(parent=vm, name="https", port_mappings=["tcp/443"])
        self.assertEqual([n.fqdn for n in names_for_object(own, self.admin).direct], ["svc.example.com."])
        own.ipaddresses.add(ip)
        self.assertEqual([n.pk for n in names_for_object(own, self.admin).ip_addresses], [ip.pk])
        group = FHRPGroup.objects.create(protocol="vrrp2", group_id=11)
        self.ip("10.1.2.254/24", assigned_object=group)
        on_group = Service.objects.create(parent=group, name="dns", port_mappings=["udp/53"])
        self.assertEqual(len(names_for_object(on_group, self.admin).ip_addresses), 1)
        with self.assertRaises(TypeError):
            names_for_object(self.z, self.admin)


class CnameChainTest(ResolutionTestCase):
    def status(self, fqdn: str, **kwargs: Any) -> str:
        chain = resolve_rrset(self.rrset(fqdn), self.admin, **kwargs)
        assert chain is not None
        return chain.status

    def test_loop_dangling_external_depth(self) -> None:
        self.rec("a.example.com.", "CNAME", "b.example.com.")
        self.rec("b.example.com.", "CNAME", "a.example.com.")
        self.rec("dangling.example.com.", "CNAME", "missing.example.com.")
        self.rec("ext.example.com.", "CNAME", "www.example.net.")
        for n in range(4):
            self.rec(f"c{n}.example.com.", "CNAME", f"c{n + 1}.example.com.")
        self.rec("c4.example.com.", "A", "192.0.2.44")
        self.rec("empty.example.com.", "A", "192.0.2.45")
        self.assertEqual(self.status("a.example.com."), r.STATUS_LOOP)
        self.assertEqual(self.status("dangling.example.com."), r.STATUS_DANGLING)
        self.assertEqual(self.status("ext.example.com."), r.STATUS_EXTERNAL)
        self.assertEqual(self.status("c0.example.com."), r.STATUS_RESOLVED)
        self.assertEqual(self.status("c0.example.com.", max_depth=2), r.STATUS_DEPTH_EXCEEDED)
        txt = make_rrset(self.z, "txt.example.com.", rrtype=16)
        self.assertEqual(resolve_rrset(txt, self.admin).status, r.STATUS_NOT_ADDRESS_TYPE)  # type: ignore[union-attr]
        empty_cname = make_rrset(self.z, "nothing.example.com.", rrtype=5)
        self.assertEqual(resolve_rrset(empty_cname, self.admin).status, r.STATUS_NO_ADDRESS)  # type: ignore[union-attr]
        # An address record without a NetBox IP still resolves to its address, with no IP object.
        chain = resolve_rrset(self.rrset("empty.example.com."), self.admin)
        assert chain is not None
        self.assertEqual((chain.addresses[0].address, chain.addresses[0].ip), ("192.0.2.45", None))
        self.assertFalse(chain.addresses[0].is_vip)

    def test_max_addresses_truncates(self) -> None:
        for n in range(1, 5):
            self.rec("many.example.com.", "A", f"192.0.2.{n}")
        chain = resolve_rrset(self.rrset("many.example.com."), self.admin, max_addresses=2)
        assert chain is not None
        self.assertTrue(chain.truncated)
        self.assertEqual(len(chain.addresses), 2)

    def test_alias_names_are_inherited_for_direct_names(self) -> None:
        vm, _ips = self.vm("direct", "10.1.3.3/24")
        self.rec("host.example.com.", "A", "10.1.3.3")
        self.rec("alias.example.com.", "CNAME", "host.example.com.")
        self.rec("alias2.example.com.", "CNAME", "alias.example.com.")
        self.correlate()
        result = names_for_object(vm, self.admin)
        self.assertEqual(
            [(n.fqdn, n.alias_of) for n in result.direct],
            [
                ("host.example.com.", None),
                ("alias.example.com.", "host.example.com."),
                ("alias2.example.com.", "alias.example.com."),
            ],
        )
        limited = names_for_object(vm, self.admin, limit=1)
        self.assertEqual(len(limited.direct), 1)


class A5SplitHorizonCompareTest(ResolutionTestCase):
    def test_a5_split_horizon_compare(self) -> None:
        external = self.view(name="external.internal.example", kind="external")
        ext_zone = self.zone(external)
        ext_src = self.source(external)
        self.rec("app.example.com.", "A", "10.1.0.5")
        self.rec("app.example.com.", "A", "203.0.113.5", zone=ext_zone, source=ext_src)
        self.correlate()
        self.correlate(ext_zone)

        answers = compare_views("App.Example.com", self.admin)
        self.assertEqual([a.view.display for a in answers], ["external.internal.example", "internal.internal.example"])
        self.assertEqual(answers[0].answers, {"A": ["203.0.113.5"]})
        self.assertEqual(answers[1].answers, {"A": ["10.1.0.5"]})
        self.assertEqual(answers[0].view_kind, "external")
        self.assertTrue(views_differ(answers))
        self.assertFalse(views_differ(answers[:1]))
        # Split horizon is expected, not an error (unused candidates judge each record on its own; see reports).
        self.assertFalse(DNSFinding.objects.exclude(kind="unused_candidate").exists())
        self.assertEqual(compare_views("not a name..", self.admin), [])
        # A user who may view only the internal view sees only its answer.
        limited = self.user_with(
            "netbox_dns_inventory.dnsrrset", "netbox_dns_inventory.dnsrecord", "netbox_dns_inventory.dnszone"
        )
        self.assertEqual(compare_views("app.example.com.", limited), [])


class A15PermissionsTest(ResolutionTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.vm_obj, (self.member_ip,) = self.vm("perm-web", "10.1.0.30/24")
        self.vip = self.haproxy("192.0.2.30/24", self.vm_obj)
        self.rec("app.example.com.", "CNAME", "lb.example.com.")
        self.rec("lb.example.com.", "A", "192.0.2.30")
        self.rec("direct.example.com.", "A", "10.1.0.30")
        self.correlate()

    def test_a15_resolution_respects_permissions(self) -> None:
        nobody = self.user_with()
        app = self.rrset("app.example.com.")
        self.assertIsNone(resolve_rrset(app, nobody))
        self.assertTrue(names_for_object(self.vm_obj, nobody).is_empty)
        self.assertEqual(vip_marks_for_rrsets([app.pk], nobody), {})
        self.assertEqual(vip_marks_for_ips([self.vip.ip_address_id], nobody), {})

        dns_only = self.user_with(
            "netbox_dns_inventory.dnsrrset",
            "netbox_dns_inventory.dnsrecord",
            "netbox_dns_inventory.dnszone",
            "netbox_dns_inventory.dnsview",
            "netbox_dns_inventory.ipassociation",
        )
        chain = resolve_rrset(app, dns_only)
        assert chain is not None
        self.assertEqual(chain.status, r.STATUS_RESOLVED)
        self.assertEqual(chain.addresses[0].address, "192.0.2.30")
        self.assertIsNone(chain.addresses[0].ip)  # no view on IP addresses
        self.assertEqual(chain.addresses[0].vips, [])
        self.assertTrue(names_for_object(self.vm_obj, dns_only).is_empty)

        no_lb = self.user_with(*(m for m in ALL_VIEW_MODELS if "loadbalancer" not in m))
        chain = resolve_rrset(app, no_lb)
        assert chain is not None
        self.assertIsNotNone(chain.addresses[0].ip)
        self.assertEqual(chain.addresses[0].vips, [])
        result = names_for_object(self.vm_obj, no_lb)
        self.assertEqual([n.fqdn for n in result.direct], ["direct.example.com."])
        self.assertEqual(result.via_vip, [])
        self.assertEqual(vip_marks_for_rrsets([app.pk], no_lb), {})

        no_vm = self.user_with(*(m for m in ALL_VIEW_MODELS if not m.startswith("virtualization")))
        chain = resolve_rrset(app, no_vm)
        assert chain is not None
        member = chain.addresses[0].vips[0].members[0]
        self.assertIsNone(member.host)  # the VM is hidden, the member row is not
        self.assertNotIn("perm-web", member.member.display)  # type: ignore[union-attr]
        self.assertEqual(member.host_key, ("virtualization.virtualmachine", self.vm_obj.pk))

        full = names_for_object(self.vm_obj, self.admin)
        self.assertEqual(len(full.via_vip[0].names), 2)
        self.assertIsNone(resolve_rrset(999999, self.admin))
        self.assertEqual(vip_marks_for_ips([None], self.admin), {})  # type: ignore[list-item]
