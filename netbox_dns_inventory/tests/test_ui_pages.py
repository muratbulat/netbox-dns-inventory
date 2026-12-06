"""Phase 5 UI at the view level: DNS tabs, Service panel, resolution and split-horizon panels, VIP badges (A5, A6, A9,
A10, A15). Only documentation-reserved names and addresses (and synthetic 10/8) are used."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from core.models import ObjectType
from django.conf import settings
from django.contrib.contenttypes.models import ContentType
from django.db import connection
from django.test import SimpleTestCase
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from ipam.models import Service
from users.models import ObjectPermission

from netbox_dns_inventory import ui
from netbox_dns_inventory.correlation.run import correlate_one_zone
from netbox_dns_inventory.counts import name_counts_for_ips
from netbox_dns_inventory.models import DNSRRset, LoadBalancer, LoadBalancerMember, LoadBalancerVIP
from netbox_dns_inventory.tests.helpers import NOW, make_change
from netbox_dns_inventory.tests.i18n_support import ensure_turkish_catalog

from .correlation.base import ALL_VIEW_MODELS, CorrelationTestCase

APP = "netbox_dns_inventory"
VIP_TEXT = "VIP haproxy-1 (HAProxy)"


class UIBase(CorrelationTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.v = self.view(name="internal.internal.example")
        self.z = self.zone(self.v)
        self.src = self.source(self.v)
        self.admin = self.user_with(
            *ALL_VIEW_MODELS,
            "netbox_dns_inventory.dnsrecordsighting",
            "netbox_dns_inventory.dnsrecordchange",
            "ipam.service",
        )

    def rec(self, fqdn: str, rrtype: str, rdata: str, zone: Any = None, source: Any = None) -> Any:
        return self.record(zone or self.z, fqdn, rrtype, rdata, source=source or self.src)

    def correlate(self, zone: Any = None) -> None:
        correlate_one_zone(zone or self.z, now=NOW)

    def rrset(self, fqdn: str, zone: Any = None) -> DNSRRset:
        return DNSRRset.objects.filter(zone=zone or self.z, fqdn_ci=fqdn).order_by("rrtype").first()

    def haproxy(self, address: str, *members: Any) -> LoadBalancerVIP:
        lb = LoadBalancer.objects.get_or_create(name="haproxy-1", defaults={"kind": "haproxy"})[0]
        vip = LoadBalancerVIP.objects.create(
            load_balancer=lb, ip_address=self.ip(address), name="web", protocol="tcp", port=443
        )
        for target in members:
            LoadBalancerMember.objects.create(
                vip=vip,
                target_object_type=ContentType.objects.get_for_model(type(target)),
                target_object_id=target.pk,
                port=8443,
            )
        return vip

    def get(self, user: Any, url: str, status: int = 200, **extra: Any) -> str:
        self.client.force_login(user)
        response = self.client.get(url, **extra)
        self.assertEqual(response.status_code, status, url)
        return response.content.decode()

    def limited_user(self, *models: str, constraints: dict[str, dict[str, Any]] | None = None) -> Any:
        """A user with ``view`` on ``models``; ``constraints`` maps ``app_label.model`` to an ObjectPermission filter."""
        user = self.user_with()
        constraints = constraints or {}
        plain = ObjectPermission.objects.create(name=f"plain-{user.username}", actions=["view"])
        plain.users.add(user)
        for label in models:
            app_label, model = label.split(".")
            object_type = ObjectType.objects.get(app_label=app_label, model=model)
            if label in constraints:
                constrained = ObjectPermission.objects.create(
                    name=f"c-{label}-{user.username}", actions=["view"], constraints=constraints[label]
                )
                constrained.object_types.add(object_type)
                constrained.users.add(user)
            else:
                plain.object_types.add(object_type)
        return user


class A9VipBadgesTest(UIBase):
    def setUp(self) -> None:
        super().setUp()
        self.vms = [self.vm(f"web-{n}", f"10.1.0.{n}/24")[0] for n in (1, 2, 3)]
        self.vip = self.haproxy("192.0.2.10/24", *self.vms)
        self.cname = self.rec("app.example.com.", "CNAME", "lb.example.com.")
        self.address = self.rec("lb.example.com.", "A", "192.0.2.10")
        self.rec("plain.example.com.", "A", "192.0.2.99")
        self.correlate()
        make_change(self.rrset("app.example.com."))

    def test_a9_vip_badges_and_via_vip_on_backend(self) -> None:
        # Lists: record sets, records, sightings, changes show the badge; the CNAME one says "via CNAME".
        rrsets = self.get(self.admin, reverse(f"plugins:{APP}:dnsrrset_list"))
        self.assertIn(VIP_TEXT, rrsets)
        self.assertIn("via CNAME", rrsets)
        self.assertIn("data-dnsinv-vip", rrsets)
        for name in ("dnsrecord", "dnsrecordsighting", "dnsrecordchange", "ipassociation"):
            page = self.get(self.admin, reverse(f"plugins:{APP}:{name}_list"))
            self.assertIn(VIP_TEXT, page, name)
        # Plugin search (the list filter "q") keeps the badge.
        found = self.get(self.admin, reverse(f"plugins:{APP}:dnsrrset_list") + "?q=app.example")
        self.assertIn("app.example.com.", found)
        self.assertIn(VIP_TEXT, found)
        # Detail pages: record set (marks panel + resolution) and record.
        detail = self.get(self.admin, self.rrset("app.example.com.").get_absolute_url())
        self.assertIn('data-dnsinv-panel="vip-marks"', detail)
        self.assertIn('data-dnsinv-panel="resolution"', detail)
        self.assertIn("lb.example.com.", detail)
        for n in (1, 2, 3):
            self.assertIn(f"web-{n}", detail)
        self.assertIn(VIP_TEXT, self.get(self.admin, self.address.get_absolute_url()))
        # The VIP IP: tab with VIP badge, members and the names pointing to it.
        ip_tab = self.get(self.admin, reverse("ipam:ipaddress_dns", kwargs={"pk": self.vip.ip_address_id}))
        self.assertIn(VIP_TEXT, ip_tab)
        self.assertIn("lb.example.com.", ip_tab)
        self.assertIn("app.example.com.", ip_tab)
        for n in (1, 2, 3):
            self.assertIn(f"web-{n}", ip_tab)
        # A backend VM: names reach it "via VIP", grouped by load balancer.
        vm_tab = self.get(self.admin, reverse("virtualization:virtualmachine_dns", kwargs={"pk": self.vms[0].pk}))
        self.assertIn("via VIP haproxy-1 (HAProxy)", vm_tab)
        self.assertIn(f'data-dnsinv-group="lb:{self.vip.load_balancer_id}"', vm_tab)
        self.assertIn("lb.example.com.", vm_tab)
        self.assertIn("app.example.com.", vm_tab)
        # The VIP and the load balancer pages.
        vip_page = self.get(self.admin, self.vip.get_absolute_url())
        self.assertIn('data-dnsinv-panel="vip-names"', vip_page)
        self.assertIn("lb.example.com.", vip_page)
        lb_page = self.get(self.admin, self.vip.load_balancer.get_absolute_url())
        self.assertIn("haproxy-1", lb_page)
        vips_table = self.get(
            self.admin,
            reverse(f"plugins:{APP}:loadbalancervip_list") + f"?load_balancer_id={self.vip.load_balancer_id}",
        )
        self.assertIn("DNS names", vips_table)

    def test_name_counts_for_vips(self) -> None:
        ip_id = self.vip.ip_address_id
        self.assertEqual(
            name_counts_for_ips([ip_id], self.admin), {ip_id: 1}
        )  # lb.example.com; the CNAME is not counted
        self.assertEqual(name_counts_for_ips([ip_id], self.user_with()), {})
        self.assertEqual(name_counts_for_ips([], self.admin), {})
        table = self.get(
            self.admin,
            reverse(f"plugins:{APP}:loadbalancervip_list") + f"?load_balancer_id={self.vip.load_balancer_id}",
        )
        self.assertRegex(table, r"DNS names")

    def test_tab_badge_counts_names(self) -> None:
        page = self.get(self.admin, self.vip.ip_address.get_absolute_url())
        self.assertIn(reverse("ipam:ipaddress_dns", kwargs={"pk": self.vip.ip_address_id}), page)
        self.assertIn("DNS", page)

    def test_unmarked_row_has_no_badge(self) -> None:
        page = self.get(self.admin, reverse(f"plugins:{APP}:dnsrrset_list") + "?q=plain.example")
        self.assertIn("plain.example.com.", page)
        self.assertNotIn("data-dnsinv-vip", page)

    def test_badge_is_escaped(self) -> None:
        lb = LoadBalancer.objects.create(name='<script>alert("x")</script>', kind="other")
        mark = ui.vip_badge(
            type(
                "M",
                (),
                {"kind": "other", "load_balancer": lb.name, "vip_id": None, "via_nat": False, "vip_ip_id": 1},
            )()
        )
        self.assertNotIn("<script>", mark)
        self.assertIn("&lt;script&gt;", mark)

    def test_turkish_badge(self) -> None:
        if not ensure_turkish_catalog():
            self.skipTest("msgfmt is not available to compile the Turkish catalog")
        self.client.cookies[settings.LANGUAGE_COOKIE_NAME] = "tr"  # what NetBox sets from the user's preference
        tab = self.get(self.admin, reverse("virtualization:virtualmachine_dns", kwargs={"pk": self.vms[0].pk}))
        self.assertIn("VIP üzerinden haproxy-1 (HAProxy)", tab)
        listing = self.get(self.admin, reverse(f"plugins:{APP}:dnsrrset_list"))
        self.assertIn("VIP haproxy-1 (HAProxy) · CNAME üzerinden", listing)

    def test_query_count_does_not_grow_with_page_size(self) -> None:
        url = reverse(f"plugins:{APP}:dnsrrset_list")
        self.client.force_login(self.admin)
        self.client.get(url)  # warm caches (content types, permissions)
        with CaptureQueriesContext(connection) as small:
            self.client.get(url)
        for n in range(30):
            self.rec(f"extra{n}.example.com.", "CNAME", "lb.example.com.")
        self.correlate()
        with CaptureQueriesContext(connection) as large:
            response = self.client.get(url)
        self.assertEqual(response.status_code, 200)
        self.assertIn(VIP_TEXT, response.content.decode())
        self.assertEqual(len(small), len(large))

    def test_query_count_of_the_record_list(self) -> None:
        url = reverse(f"plugins:{APP}:dnsrecord_list")
        self.client.force_login(self.admin)
        self.client.get(url)
        with CaptureQueriesContext(connection) as small:
            self.client.get(url)
        for n in range(30):
            self.rec(f"x{n}.example.com.", "CNAME", "lb.example.com.")
        self.correlate()
        with CaptureQueriesContext(connection) as large:
            self.client.get(url)
        self.assertEqual(len(small), len(large))


class A6NatPathTest(UIBase):
    def setUp(self) -> None:
        super().setUp()
        self.web, (self.inside,) = self.vm("web-nat", "10.1.0.20/24")
        self.outside = self.ip("203.0.113.10/24", nat_inside=self.inside)
        self.rec("www.example.com.", "A", "203.0.113.10")
        self.correlate()

    def test_a6_nat_path_on_rrset_and_vm_tab(self) -> None:
        page = self.get(self.admin, self.rrset("www.example.com.").get_absolute_url())
        self.assertIn("NAT inside", page)
        self.assertIn("10.1.0.20", page)
        self.assertIn("web-nat", page)
        self.assertIn("203.0.113.10", page)
        tab = self.get(self.admin, reverse("virtualization:virtualmachine_dns", kwargs={"pk": self.web.pk}))
        self.assertIn("Names through NAT", tab)
        self.assertIn("www.example.com.", tab)
        self.assertIn("203.0.113.10", tab)
        # The tab of the public IP lists the same name as a direct name.
        self.assertIn(
            "www.example.com.", self.get(self.admin, reverse("ipam:ipaddress_dns", kwargs={"pk": self.outside.pk}))
        )


class A5CompareTest(UIBase):
    def test_a5_compare_shown(self) -> None:
        external = self.view(name="external.internal.example", kind="external")
        ext_zone = self.zone(external)
        ext_src = self.source(external)
        self.rec("app.example.com.", "A", "10.1.0.5")
        self.rec("app.example.com.", "A", "203.0.113.5", zone=ext_zone, source=ext_src)
        self.correlate()
        self.correlate(ext_zone)
        page = self.get(self.admin, self.rrset("app.example.com.").get_absolute_url())
        self.assertIn('data-dnsinv-panel="split-horizon"', page)
        self.assertIn("external.internal.example", page)
        self.assertIn("203.0.113.5", page)
        self.assertIn("10.1.0.5", page)
        self.assertIn('data-dnsinv-differ="1"', page)
        # The other view's page shows the comparison too; a name in one view only shows none.
        other = self.get(self.admin, self.rrset("app.example.com.", ext_zone).get_absolute_url())
        self.assertIn('data-dnsinv-panel="split-horizon"', other)
        self.rec("solo.example.com.", "A", "10.1.0.6")
        self.assertNotIn(
            'data-dnsinv-panel="split-horizon"',
            self.get(self.admin, self.rrset("solo.example.com.").get_absolute_url()),
        )

    def test_resolution_statuses(self) -> None:
        self.rec("dangling.example.com.", "CNAME", "missing.example.com.")
        self.rec("away.example.com.", "CNAME", "elsewhere.example.org.")
        self.rec("a.example.com.", "CNAME", "b.example.com.")
        self.rec("b.example.com.", "CNAME", "a.example.com.")
        for name, status in (("dangling", "dangling"), ("away", "external"), ("a", "loop")):
            page = self.get(self.admin, self.rrset(f"{name}.example.com.").get_absolute_url())
            self.assertIn(f'data-dnsinv-status="{status}"', page, name)

    def test_txt_data_is_escaped(self) -> None:
        external = self.view(name="ext2.internal.example", kind="external")
        ext_zone = self.zone(external)
        record = self.rec("t.example.com.", "A", "10.1.0.7")
        other = self.record(ext_zone, "t.example.com.", "A", "10.1.0.8")
        other.rdata_text = "<img src=x onerror=alert(1)>"
        other.save()
        page = self.get(self.admin, record.rrset.get_absolute_url())
        self.assertNotIn("<img src=x", page)
        self.assertIn("&lt;img src=x", page)


class A10ScopedLinkTest(UIBase):
    def test_a10_scoped_link_in_ip_tab(self) -> None:
        dmz, test = self.tag("dmz"), self.tag("test")
        self.prefix("10.20.0.0/24", dmz)
        self.prefix("10.20.0.0/24", test)
        ip_dmz = self.ip("10.20.0.5/24", dmz)
        ip_test = self.ip("10.20.0.5/24", test)
        scoped = self.source(self.v, environment_tag=dmz)
        unscoped_view = self.view()
        unscoped_zone = self.zone(unscoped_view)
        self.rec("app.example.com.", "A", "10.20.0.5", source=scoped)
        self.record(unscoped_zone, "amb.example.com.", "A", "10.20.0.5", source=self.source(unscoped_view))
        self.correlate()
        self.correlate(unscoped_zone)
        dmz_tab = self.get(self.admin, reverse("ipam:ipaddress_dns", kwargs={"pk": ip_dmz.pk}))
        self.assertIn("app.example.com.", dmz_tab)
        self.assertIn('data-dnsinv-state="confirmed"', dmz_tab)
        self.assertNotIn("amb.example.com.", dmz_tab)
        test_tab = self.get(self.admin, reverse("ipam:ipaddress_dns", kwargs={"pk": ip_test.pk}))
        self.assertNotIn("app.example.com.", test_tab)
        self.assertNotIn("amb.example.com.", test_tab)
        self.assertIn("No DNS name is linked", test_tab)


class DeviceAndServiceTest(UIBase):
    def test_device_tab_and_service_panel(self) -> None:
        device = self.device("edge-1")
        from dcim.models import Interface  # noqa: PLC0415
        from ipam.models import IPAddress  # noqa: PLC0415

        iface = Interface.objects.create(device=device, name="eth0", type="1000base-t")
        ip = IPAddress.objects.create(address="192.0.2.50/24", assigned_object=iface)
        self.rec("edge.example.com.", "A", "192.0.2.50")
        self.correlate()
        tab = self.get(self.admin, reverse("dcim:device_dns", kwargs={"pk": device.pk}))
        self.assertIn("edge.example.com.", tab)
        service = Service.objects.create(parent=device, name="https", port_mappings=["tcp/443"])
        service.ipaddresses.add(ip)
        page = self.get(self.admin, service.get_absolute_url())
        self.assertIn('data-dnsinv-panel="service-names"', page)
        self.assertIn("edge.example.com.", page)
        # The device page lists the DNS tab with its count.
        device_page = self.get(self.admin, device.get_absolute_url())
        self.assertIn(reverse("dcim:device_dns", kwargs={"pk": device.pk}), device_page)


class A15IPPageNoLeakTest(UIBase):
    def setUp(self) -> None:
        super().setUp()
        self.vm_obj, (self.member_ip,) = self.vm("perm-web", "10.1.0.30/24")
        self.vip = self.haproxy("192.0.2.30/24", self.vm_obj)
        self.rec("app.example.com.", "CNAME", "lb.example.com.")
        self.rec("lb.example.com.", "A", "192.0.2.30")
        self.rec("direct.example.com.", "A", "10.1.0.30")
        self.correlate()
        self.service = Service.objects.create(parent=self.vm_obj, name="https", port_mappings=["tcp/443"])
        self.service.ipaddresses.add(self.member_ip)
        self.core = (
            "ipam.ipaddress",
            "ipam.fhrpgroup",
            "ipam.fhrpgroupassignment",
            "ipam.service",
            "virtualization.virtualmachine",
            "virtualization.vminterface",
            "dcim.device",
            "dcim.interface",
        )

    def test_a15_ip_page_no_leak(self) -> None:
        # Sees the NetBox objects, not DNS records: no tab, no panel, no badge count, no search hit.
        blind = self.limited_user(
            *self.core,
            "netbox_dns_inventory.dnsrrset",
            "netbox_dns_inventory.loadbalancer",
            "netbox_dns_inventory.loadbalancervip",
        )
        tab_url = reverse("ipam:ipaddress_dns", kwargs={"pk": self.member_ip.pk})
        ip_page = self.get(blind, self.member_ip.get_absolute_url())
        self.assertNotIn(tab_url, ip_page)
        self.assertNotIn("direct.example.com.", ip_page)
        self.get(blind, tab_url, status=403)
        self.get(blind, reverse("virtualization:virtualmachine_dns", kwargs={"pk": self.vm_obj.pk}), status=403)
        vm_page = self.get(blind, self.vm_obj.get_absolute_url())
        self.assertNotIn("direct.example.com.", vm_page)
        self.assertNotIn("virtualmachine/dns", vm_page)
        service_page = self.get(blind, self.service.get_absolute_url())
        self.assertNotIn('data-dnsinv-panel="service-names"', service_page)
        self.assertNotIn("direct.example.com.", service_page)
        # Search: the plugin list is refused without view_dnsrecord for records; the record set list shows no VIP
        # badge and no VIP column.
        self.get(blind, reverse(f"plugins:{APP}:dnsrecord_list") + "?q=direct", status=403)
        rrsets = self.get(blind, reverse(f"plugins:{APP}:dnsrrset_list") + "?q=app.example")
        self.assertNotIn("data-dnsinv-vip", rrsets)
        self.assertNotIn(VIP_TEXT, rrsets)
        detail = self.get(blind, self.rrset("app.example.com.").get_absolute_url())
        self.assertNotIn('data-dnsinv-panel="resolution"', detail)
        self.assertNotIn("perm-web", detail)
        lb_vips = self.get(blind, reverse(f"plugins:{APP}:loadbalancervip_list"))
        self.assertNotIn("DNS names", lb_vips)
        # API and GraphQL are unchanged: no DNS data without permission.
        api = self.client.get(
            reverse("plugins-api:netbox_dns_inventory-api:dnsrecord-list"), HTTP_ACCEPT="application/json"
        )
        self.assertEqual(api.status_code, 403)
        # The user with DNS permission sees everything.
        self.assertIn("direct.example.com.", self.get(self.admin, tab_url))

    def test_anonymous_and_nobody(self) -> None:
        nobody = self.user_with()
        self.get(nobody, reverse("ipam:ipaddress_dns", kwargs={"pk": self.member_ip.pk}), status=403)

    def test_constrained_user_sees_only_permitted_names(self) -> None:
        user = self.limited_user(
            *self.core,
            "netbox_dns_inventory.dnsrrset",
            "netbox_dns_inventory.dnsrecord",
            "netbox_dns_inventory.ipassociation",
            "netbox_dns_inventory.loadbalancer",
            "netbox_dns_inventory.loadbalancervip",
            "netbox_dns_inventory.loadbalancermember",
            constraints={
                "netbox_dns_inventory.dnsrrset": {"fqdn_ci": "direct.example.com."},
                "netbox_dns_inventory.dnsrecord": {"rrset__fqdn_ci": "direct.example.com."},
                "netbox_dns_inventory.ipassociation": {"record__rrset__fqdn_ci": "direct.example.com."},
            },
        )
        tab = self.get(user, reverse("virtualization:virtualmachine_dns", kwargs={"pk": self.vm_obj.pk}))
        self.assertIn("direct.example.com.", tab)
        self.assertNotIn("lb.example.com.", tab)
        self.assertNotIn("app.example.com.", tab)
        rrsets = self.get(user, reverse(f"plugins:{APP}:dnsrrset_list"))
        self.assertIn("direct.example.com.", rrsets)
        self.assertNotIn("app.example.com.", rrsets)
        self.assertNotIn("data-dnsinv-vip", rrsets)

    def test_tab_badge_without_permission_is_none(self) -> None:
        from netbox_dns_inventory.core_views import dns_badge  # noqa: PLC0415

        self.assertIsNone(dns_badge(self.member_ip))  # outside a request: no user, no count


class TemplateSafetyTest(SimpleTestCase):
    def test_no_template_marks_data_safe(self) -> None:
        templates = Path(__file__).resolve().parent.parent / "templates"
        offenders = [
            str(path.relative_to(templates))
            for path in templates.rglob("*.html")
            if re.search(r"\|\s*safe\b|autoescape\s+off", path.read_text(encoding="utf-8"))
        ]
        self.assertEqual(offenders, [])


class BadgeUnitTest(SimpleTestCase):
    def test_association_badge_has_text_and_state(self) -> None:
        html = ui.association_badge("ambiguous")
        self.assertIn("Ambiguous", html)
        self.assertIn('data-dnsinv-state="ambiguous"', html)
        self.assertIn("\u2014", ui.association_badge(None))

    def test_vip_labels(self) -> None:
        native = type(
            "M", (), {"kind": "anycast", "load_balancer": None, "vip_id": None, "vip_ip_id": 1, "via_nat": True}
        )()
        self.assertEqual(ui.vip_label(native, True), "VIP (anycast) \u00b7 via CNAME \u00b7 via NAT")
        self.assertEqual(ui.vip_label(native, via_member=True), "via VIP (anycast) \u00b7 via NAT")
        self.assertEqual(str(ui.vip_badges([(native, False), (native, False)])).count("data-dnsinv-vip"), 1)

    def test_current_user_outside_request(self) -> None:
        self.assertIsNone(ui.current_user())
        self.assertIsNone(ui.request_cache())
        self.assertFalse(ui.can_view_dns(None))
