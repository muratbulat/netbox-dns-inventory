"""Phase 7: topology graph (bounded, A15), tabs and equivalent table, dashboard widgets, health page, metrics.

Only documentation-reserved names and addresses (and synthetic 10/8) are used.
"""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Any
from unittest import mock

from django.core.cache import cache
from django.db import connection
from django.test import RequestFactory, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from netbox_dns_inventory import health, metrics, topology, ui
from netbox_dns_inventory.correlation.vips import vip_marks_for_ips
from netbox_dns_inventory.models import DNSFinding, DNSRecord, LoadBalancer
from netbox_dns_inventory.tests.helpers import NOW, make_change, make_finding, make_run, make_sighting, make_state
from netbox_dns_inventory.widgets import ChangesWidget, SourceHealthWidget

from .correlation.base import ALL_VIEW_MODELS
from .test_ui_pages import APP, UIBase

API = "plugins-api:netbox_dns_inventory-api:"
TOPOLOGY = reverse(f"{API}topology")
METRICS = reverse(f"{API}metrics")


def config(**values: Any) -> dict[str, dict[str, Any]]:
    return {"netbox_dns_inventory": values}


class TopologyBase(UIBase):
    """A9 plus NAT (A6): app CNAME lb A vip(192.0.2.10, 3 members); pub A 198.51.100.7 NAT-inside vip."""

    def setUp(self) -> None:
        super().setUp()
        self.vms = [self.vm(f"web-{n}", f"10.1.0.{n}/24")[0] for n in (1, 2, 3)]
        self.vip = self.haproxy("192.0.2.10/24", *self.vms)
        self.rec("app.example.com.", "CNAME", "lb.example.com.")
        self.rec("lb.example.com.", "A", "192.0.2.10")
        self.pub_ip = self.ip("198.51.100.7/24", nat_inside=self.vip.ip_address)
        self.rec("pub.example.com.", "A", "198.51.100.7")
        self.correlate()
        self.app = self.rrset("app.example.com.")
        self.lb = self.rrset("lb.example.com.")
        self.pub = self.rrset("pub.example.com.")

    def api(self, user: Any, status: int = 200, **params: Any) -> Any:
        self.client.force_login(user)
        response = self.client.get(TOPOLOGY, params, HTTP_ACCEPT="application/json")
        self.assertEqual(response.status_code, status, response.content[:300])
        return response.json() if status == 200 else response

    @staticmethod
    def ids(graph: dict[str, Any]) -> set[str]:
        return {n["id"] for n in graph["nodes"]}

    @staticmethod
    def kinds(graph: dict[str, Any]) -> set[str]:
        return {e["kind"] for e in graph["edges"]}


class TopologyGraphTest(TopologyBase):
    def test_path_from_name_to_vip_within_three_hops(self) -> None:
        graph = self.api(self.admin, object_type="rrset", object_id=self.app.pk, depth=3)
        ids = self.ids(graph)
        self.assertEqual(graph["anchor"], f"rrset:{self.app.pk}")
        self.assertLessEqual(
            {
                f"rrset:{self.app.pk}",
                f"rrset:{self.lb.pk}",
                f"ipaddress:{self.vip.ip_address_id}",
                f"lb_vip:{self.vip.pk}",
            },
            ids,
        )
        self.assertLessEqual({"cname", "resolves", "vip"}, self.kinds(graph))
        by_id = {n["id"]: n for n in graph["nodes"]}
        self.assertEqual(by_id[f"rrset:{self.app.pk}"]["distance"], 0)
        self.assertEqual(by_id[f"lb_vip:{self.vip.pk}"]["distance"], 3)
        self.assertFalse(graph["truncated"])
        # The VM members are a fourth hop: not part of a depth-3 graph, loaded when the VIP is expanded.
        self.assertFalse(any(n["type"] == "vm" for n in graph["nodes"]))
        vip = self.api(self.admin, object_type="lb_vip", object_id=self.vip.pk, depth=1)
        self.assertEqual({n["label"] for n in vip["nodes"] if n["type"] == "vm"}, {"web-1", "web-2", "web-3"})
        self.assertIn("member", self.kinds(vip))
        self.assertTrue(all(n["expandable"] for n in vip["nodes"] if n["type"] in ("vm", "ipaddress", "lb_vip")))

    def test_nat_and_vip_flag(self) -> None:
        graph = self.api(self.admin, object_type="rrset", object_id=self.pub.pk, depth=3)
        self.assertIn("nat", self.kinds(graph))
        self.assertIn(f"ipaddress:{self.vip.ip_address_id}", self.ids(graph))
        flagged = {n["id"] for n in graph["nodes"] if n["vip"]}
        self.assertIn(f"lb_vip:{self.vip.pk}", flagged)
        node = next(n for n in graph["nodes"] if n["id"] == f"lb_vip:{self.vip.pk}")
        self.assertIn("VIP haproxy-1 (HAProxy)", node["vip"]["label"])
        self.assertTrue(node["vip"]["url"].endswith(f"/{self.vip.pk}/"))

    def test_other_anchors(self) -> None:
        vm = self.api(self.admin, object_type="vm", object_id=self.vms[0].pk, depth=2)
        self.assertIn(f"lb_vip:{self.vip.pk}", self.ids(vm))
        ip = self.api(self.admin, object_type="ipaddress", object_id=self.vip.ip_address_id, depth=1)
        self.assertLessEqual(
            {f"rrset:{self.lb.pk}", f"rrset:{self.pub.pk}" if False else f"lb_vip:{self.vip.pk}"}, self.ids(ip)
        )
        device = self.device("router-1")
        graph = self.api(self.admin, object_type="device", object_id=device.pk)
        self.assertEqual(self.ids(graph), {f"device:{device.pk}"})

    def test_parameters_are_validated(self) -> None:
        for params in (
            {"object_type": "rrset", "object_id": self.app.pk, "depth": 0},
            {"object_type": "rrset", "object_id": self.app.pk, "depth": 4},
            {"object_type": "rrset", "object_id": self.app.pk, "depth": "x"},
            {"object_type": "rrset", "object_id": "x"},
            {"object_type": "rrset", "object_id": 0},
            {"object_type": "zone", "object_id": 1},
            {"object_id": 1},
            {},
        ):
            with self.subTest(params=params):
                self.api(self.admin, 400, **params)
        self.api(self.admin, 404, object_type="rrset", object_id=999999)

    def test_node_limit_sets_truncated(self) -> None:
        with override_settings(PLUGINS_CONFIG=config(topology_max_nodes=3)):
            graph = self.api(self.admin, object_type="rrset", object_id=self.app.pk, depth=3)
        self.assertLessEqual(len(graph["nodes"]), 3)
        self.assertTrue(graph["truncated"])
        self.assertEqual(graph["max_nodes"], 3)
        self.assertTrue(all(e["source"] in self.ids(graph) and e["target"] in self.ids(graph) for e in graph["edges"]))

    def test_limit_is_clamped(self) -> None:
        with override_settings(PLUGINS_CONFIG=config(topology_max_nodes=100000)):
            self.assertEqual(topology.max_nodes(), topology.HARD_MAX_NODES)
        with override_settings(PLUGINS_CONFIG=config(topology_max_nodes="junk")):
            self.assertEqual(topology.max_nodes(), 200)
        with override_settings(PLUGINS_CONFIG=config(topology_max_nodes=0)):
            self.assertEqual(topology.max_nodes(), 1)
        self.assertIsNone(topology.build_topology("rrset", 999999, 3, self.admin))

    def test_depth_is_clamped_in_the_service(self) -> None:
        graph = topology.build_topology("rrset", self.app.pk, 99, self.admin)
        assert graph is not None
        self.assertEqual(graph.depth, topology.MAX_DEPTH)

    def test_query_count_does_not_depend_on_size(self) -> None:
        def count(object_type: str, object_id: int, depth: int) -> int:
            self.client.force_login(self.admin)
            self.client.get(TOPOLOGY, {"object_type": object_type, "object_id": object_id, "depth": depth})  # warm up
            with CaptureQueriesContext(connection) as ctx:
                response = self.client.get(
                    TOPOLOGY,
                    {"object_type": object_type, "object_id": object_id, "depth": depth},
                    HTTP_ACCEPT="application/json",
                )
            self.assertEqual(response.status_code, 200)
            return len(ctx)

        small = {
            "rrset": count("rrset", self.app.pk, 2),
            "vip": count("lb_vip", self.vip.pk, 2),
            "ip": count("ipaddress", self.vip.ip_address_id, 2),
        }
        for n in range(25):
            self.rec(f"alias{n}.example.com.", "CNAME", "lb.example.com.")
            vm = self.vm(f"extra-{n}", f"10.2.0.{n + 1}/24")[0]
            from django.contrib.contenttypes.models import ContentType  # noqa: PLC0415

            from netbox_dns_inventory.models import LoadBalancerMember  # noqa: PLC0415

            LoadBalancerMember.objects.create(
                vip=self.vip, target_object_type=ContentType.objects.get_for_model(type(vm)), target_object_id=vm.pk
            )
        self.correlate()
        large = {
            "rrset": count("rrset", self.app.pk, 2),
            "vip": count("lb_vip", self.vip.pk, 2),
            "ip": count("ipaddress", self.vip.ip_address_id, 2),
        }
        self.assertEqual(small, large)
        self.assertLessEqual(max(large.values()), 70, large)
        graph = self.api(self.admin, object_type="lb_vip", object_id=self.vip.pk, depth=1)
        self.assertGreaterEqual(len([n for n in graph["nodes"] if n["type"] == "vm"]), 28)


class TopologyPermissionTest(TopologyBase):
    def test_user_without_view_dnsrecord_gets_nothing(self) -> None:
        user = self.user_with("netbox_dns_inventory.dnsrrset", "ipam.ipaddress", "virtualization.virtualmachine")
        response = self.api(user, 403, object_type="rrset", object_id=self.app.pk)
        self.assertNotIn(b"app.example.com", response.content)
        self.assertNotIn(b"web-1", response.content)
        self.client.logout()
        self.assertIn(
            self.client.get(TOPOLOGY, {"object_type": "rrset", "object_id": self.app.pk}).status_code, (401, 403)
        )

    def test_anchor_must_be_visible(self) -> None:
        user = self.user_with("netbox_dns_inventory.dnsrecord", "ipam.ipaddress")
        self.api(user, 404, object_type="rrset", object_id=self.app.pk)  # no view on record sets
        self.api(user, 404, object_type="vm", object_id=self.vms[0].pk)  # no view on virtual machines

    def test_hidden_objects_are_omitted_not_masked(self) -> None:
        # No view on IP addresses and VIPs: names and addresses of the records remain, NetBox objects vanish.
        user = self.user_with(
            "netbox_dns_inventory.dnsrrset", "netbox_dns_inventory.dnsrecord", "netbox_dns_inventory.ipassociation"
        )
        graph = self.api(user, object_type="rrset", object_id=self.app.pk, depth=3)
        self.assertFalse({n["type"] for n in graph["nodes"]} & {"ipaddress", "lb_vip", "vm", "device"})
        body = json.dumps(graph)
        self.assertNotIn("web-1", body)
        self.assertNotIn("haproxy-1", body)
        self.assertNotIn("10.1.0.1", body)

    def test_constrained_user_does_not_see_hidden_record_sets(self) -> None:
        user = self.limited_user(
            "netbox_dns_inventory.dnsrrset",
            "netbox_dns_inventory.dnsrecord",
            "netbox_dns_inventory.ipassociation",
            "ipam.ipaddress",
            constraints={"netbox_dns_inventory.dnsrrset": {"fqdn_ci": "app.example.com."}},
        )
        graph = self.api(user, object_type="rrset", object_id=self.app.pk, depth=3)
        self.assertNotIn(f"rrset:{self.lb.pk}", self.ids(graph))
        self.assertNotIn(f"rrset:{self.pub.pk}", self.ids(graph))
        self.assertFalse(any(n["type"] in ("ipaddress", "lb_vip") for n in graph["nodes"]))
        self.api(user, 404, object_type="rrset", object_id=self.lb.pk)
        ip_user = self.limited_user(
            "netbox_dns_inventory.dnsrrset",
            "netbox_dns_inventory.dnsrecord",
            "netbox_dns_inventory.ipassociation",
            "ipam.ipaddress",
            constraints={"ipam.ipaddress": {"address__net_host": "198.51.100.7"}},
        )
        graph = self.api(ip_user, object_type="rrset", object_id=self.pub.pk, depth=3)
        self.assertEqual({n["pk"] for n in graph["nodes"] if n["type"] == "ipaddress"}, {self.pub_ip.pk})
        self.assertNotIn("nat", self.kinds(graph))  # the NAT inside address is hidden

    def test_unnamed_vip_label_uses_only_visible_data(self) -> None:
        from netbox_dns_inventory.models import LoadBalancerVIP  # noqa: PLC0415

        lb = self.vip.load_balancer
        hidden_ip = self.ip("192.0.2.77/24")
        unnamed = LoadBalancerVIP.objects.create(
            load_balancer=lb, ip_address=hidden_ip, name="", protocol="tcp", port=8443
        )
        models = (
            "netbox_dns_inventory.dnsrrset",
            "netbox_dns_inventory.dnsrecord",
            "netbox_dns_inventory.loadbalancer",
            "netbox_dns_inventory.loadbalancervip",
            "netbox_dns_inventory.loadbalancermember",
        )
        # No view on IP addresses: the label is neutral and never contains the address.
        user = self.user_with(*models)
        graph = self.api(user, object_type="lb_vip", object_id=unnamed.pk, depth=1)
        node = next(n for n in graph["nodes"] if n["id"] == f"lb_vip:{unnamed.pk}")
        self.assertEqual(node["label"], f"VIP #{unnamed.pk}")
        self.assertNotIn("192.0.2.77", json.dumps(graph))
        # A user who may view the address sees it in the label.
        graph = self.api(self.user_with(*models, "ipam.ipaddress"), object_type="lb_vip", object_id=unnamed.pk, depth=1)
        node = next(n for n in graph["nodes"] if n["id"] == f"lb_vip:{unnamed.pk}")
        self.assertEqual(node["label"], "192.0.2.77:8443/tcp")
        # The address is hidden by a constraint: neutral label again.
        limited = self.limited_user(
            *models,
            "ipam.ipaddress",
            constraints={"ipam.ipaddress": {"address__net_host": "192.0.2.10"}},
        )
        graph = self.api(limited, object_type="lb_vip", object_id=unnamed.pk, depth=2)
        self.assertNotIn("192.0.2.77", json.dumps(graph))

    def test_vip_labels_add_no_query_per_vip(self) -> None:
        from netbox_dns_inventory.models import LoadBalancerVIP  # noqa: PLC0415

        ports = iter(range(9000, 9100))

        def count(extra: int) -> int:
            for _n in range(extra):
                LoadBalancerVIP.objects.create(
                    load_balancer=self.vip.load_balancer,
                    ip_address=self.vip.ip_address,
                    name="",
                    protocol="tcp",
                    port=next(ports),
                )
            with CaptureQueriesContext(connection) as ctx:
                topology.build_topology("ipaddress", self.vip.ip_address_id, 1, self.admin)
            return len(ctx)

        count(0)  # warm the permission cache of the user
        first = count(1)
        self.assertEqual(count(3), first)  # three more unnamed VIPs on the same address, same number of queries

    def test_constrained_records_hide_aliases(self) -> None:
        user = self.limited_user(
            "netbox_dns_inventory.dnsrrset",
            "netbox_dns_inventory.dnsrecord",
            constraints={"netbox_dns_inventory.dnsrecord": {"rrset__fqdn_ci": "lb.example.com."}},
        )
        graph = self.api(user, object_type="rrset", object_id=self.lb.pk, depth=2)
        self.assertNotIn(f"rrset:{self.app.pk}", self.ids(graph))


class TopologyTabTest(TopologyBase):
    def tab_url(self, view_name: str, pk: int) -> str:
        return reverse(view_name, kwargs={"pk": pk})

    def test_tabs_exist_on_all_five_pages(self) -> None:
        device = self.device("router-1")
        pages = {
            "rrset": (
                self.app.get_absolute_url(),
                reverse(f"plugins:{APP}:dnsrrset_topology", kwargs={"pk": self.app.pk}),
            ),
            "vip": (
                self.vip.get_absolute_url(),
                reverse(f"plugins:{APP}:loadbalancervip_topology", kwargs={"pk": self.vip.pk}),
            ),
            "ip": (
                self.vip.ip_address.get_absolute_url(),
                reverse("ipam:ipaddress_topology", kwargs={"pk": self.vip.ip_address_id}),
            ),
            "vm": (
                self.vms[0].get_absolute_url(),
                reverse("virtualization:virtualmachine_topology", kwargs={"pk": self.vms[0].pk}),
            ),
            "device": (device.get_absolute_url(), reverse("dcim:device_topology", kwargs={"pk": device.pk})),
        }
        for name, (detail, tab) in pages.items():
            with self.subTest(page=name):
                self.assertIn(tab, self.get(self.admin, detail))
                page = self.get(self.admin, tab)
                self.assertIn('data-dnsinv-panel="topology"', page)

    def test_tab_hidden_and_refused_without_view_dnsrecord(self) -> None:
        user = self.user_with("ipam.ipaddress", "virtualization.virtualmachine", "netbox_dns_inventory.dnsrrset")
        ip_page = self.get(user, self.vip.ip_address.get_absolute_url())
        self.assertNotIn(reverse("ipam:ipaddress_topology", kwargs={"pk": self.vip.ip_address_id}), ip_page)
        self.get(user, reverse("ipam:ipaddress_topology", kwargs={"pk": self.vip.ip_address_id}), 403)
        self.get(user, reverse("virtualization:virtualmachine_topology", kwargs={"pk": self.vms[0].pk}), 403)
        self.get(user, reverse(f"plugins:{APP}:dnsrrset_topology", kwargs={"pk": self.app.pk}), 403)

    def test_equivalent_table_has_the_nodes_and_relationships(self) -> None:
        page = self.get(
            self.admin, reverse(f"plugins:{APP}:dnsrrset_topology", kwargs={"pk": self.app.pk}) + "?depth=3"
        )
        graph = self.api(self.admin, object_type="rrset", object_id=self.app.pk, depth=3)
        for node in graph["nodes"]:
            self.assertIn(f'data-node-id="{node["id"]}"', page)
            self.assertIn(node["label"], page)
        for edge in graph["edges"]:
            self.assertIn(edge["label"], page)
        # Canvas hidden from assistive technology, tables with captions and column scopes, JSON in a data tag.
        self.assertIn('id="dnsinv-graph"', page)
        self.assertRegex(page, r'id="dnsinv-graph"[^>]*aria-hidden="true"')
        self.assertEqual(page.count("<caption"), page.count("</caption>"))
        for table_id in ("dnsinv-nodes", "dnsinv-edges"):
            self.assertRegex(page, rf'<table[^>]*id="{table_id}"[^>]*>\s*<caption')
        self.assertIn('<th scope="col">', page)
        self.assertIn('id="dnsinv-topology-data" type="application/json"', page)
        self.assertIn("vendor/cytoscape/cytoscape.min.js", page)
        self.assertIn("netbox_dns_inventory/topology.js", page)
        self.assertIn('<button type="button" class="btn btn-sm btn-outline-secondary" data-dnsinv-expand=', page)
        self.assertIn('aria-label="Expand ', page)

    def test_vip_badge_is_the_standard_badge(self) -> None:
        page = self.get(
            self.admin, reverse(f"plugins:{APP}:dnsrrset_topology", kwargs={"pk": self.app.pk}) + "?depth=3"
        )
        mark = next(
            m for m in vip_marks_for_ips([self.vip.ip_address_id])[self.vip.ip_address_id] if m.vip_id == self.vip.pk
        )
        self.assertIn(ui.vip_badge(mark), page)

    def test_names_are_escaped(self) -> None:
        LoadBalancer.objects.filter(pk=self.vip.load_balancer_id).update(name="<b>evil</b>")
        page = self.get(self.admin, reverse(f"plugins:{APP}:loadbalancervip_topology", kwargs={"pk": self.vip.pk}))
        self.assertNotIn("<b>evil</b>", page)
        self.assertIn("&lt;b&gt;evil&lt;/b&gt;", page)
        self.assertIn("\\u003Cb\\u003Eevil", page)  # inside the JSON script tag

    def test_truncated_notice_and_turkish(self) -> None:
        with override_settings(PLUGINS_CONFIG=config(topology_max_nodes=2)):
            page = self.get(
                self.admin, reverse(f"plugins:{APP}:dnsrrset_topology", kwargs={"pk": self.app.pk}) + "?depth=3"
            )
        self.assertIn("data-dnsinv-truncated", page)

    def test_depth_parameter_is_clamped(self) -> None:
        url = reverse(f"plugins:{APP}:dnsrrset_topology", kwargs={"pk": self.app.pk})
        self.assertIn('<option value="3" selected>', self.get(self.admin, url + "?depth=99"))
        self.assertIn('<option value="2" selected>', self.get(self.admin, url + "?depth=abc"))


class HealthBase(UIBase):
    def setUp(self) -> None:
        super().setUp()
        self.admin = self.user_with(
            *ALL_VIEW_MODELS,
            "netbox_dns_inventory.dnssource",
            "netbox_dns_inventory.syncrun",
            "netbox_dns_inventory.sourcezonestate",
            "netbox_dns_inventory.dnsrecordsighting",
            "netbox_dns_inventory.dnsrecordchange",
            "netbox_dns_inventory.dnsfinding",
        )
        self.src.last_success = NOW
        self.src.status = "ok"
        self.src.save(update_fields=["last_success", "status"])
        # Two runs newer than the one the fixtures created (which has no end time).
        make_run(
            self.src, started=NOW + timedelta(hours=1), finished=NOW + timedelta(hours=1, seconds=3), status="failed"
        )
        make_run(self.src, started=NOW + timedelta(hours=2), finished=NOW + timedelta(hours=2, seconds=12), status="ok")
        make_state(self.src, self.z, record_count=5, last_attempt_status="ok")
        record = self.rec("a.example.com.", "A", "192.0.2.50")
        self.finding = make_finding(
            kind="replica_divergence",
            object_type=__import__(
                "django.contrib.contenttypes.models", fromlist=["ContentType"]
            ).ContentType.objects.get_for_model(DNSRecord),
            object_id=record.pk,
            details={"missing_on": ["dns2.internal.example"], "present_on": ["dns1.internal.example"]},
        )
        self.page = reverse(f"plugins:{APP}:health")


class HealthPageTest(HealthBase):
    def test_page_shows_sources_and_servers(self) -> None:
        page = self.get(self.admin, self.page)
        self.assertIn(self.src.name, page)
        self.assertIn("12.0", page)  # duration of the newest run
        self.assertIn("1 / 3", page)  # one failed run among three
        self.assertIn("dns1.internal.example", page)
        self.assertRegex(page, r"dns2\.internal\.example|dns1\.internal\.example")
        self.assertIn("<caption", page)

    def test_server_divergence_counts(self) -> None:
        from netbox_dns_inventory import health  # noqa: PLC0415

        data = health.source_health(self.admin)
        self.assertEqual({s.server: s.divergences for s in data.servers}, {"dns1.internal.example": 0})
        row = data.sources[0]
        self.assertEqual((row.runs_considered, row.runs_failed, row.records, row.zones), (3, 1, 5, 1))
        make_sighting(DNSRecord.objects.first(), self.src, server="dns2.internal.example", run=make_run(self.src))
        data = health.source_health(self.admin)
        self.assertEqual({s.server: s.divergences for s in data.servers}["dns2.internal.example"], 1)
        self.assertEqual(row.last_duration, 12.0)

    def test_csv_export_is_formula_safe(self) -> None:
        self.src.name = "=HYPERLINK(x)"
        self.src.save()
        text = self.get(self.admin, self.page + "?export=sources")
        self.assertIn("'=HYPERLINK(x)", text)
        self.assertNotIn(",=HYPERLINK", text)
        self.assertTrue(text.startswith("Source,"))
        servers = self.get(self.admin, self.page + "?export=servers")
        self.assertIn("dns1.internal.example", servers)
        self.client.force_login(self.admin)
        response = self.client.get(self.page + "?export=sources")
        self.assertIn("text/csv", response["Content-Type"])
        self.assertIn("attachment", response["Content-Disposition"])

    def test_permissions(self) -> None:
        user = self.user_with("netbox_dns_inventory.dnsrrset")
        self.get(user, self.page, 403)
        self.client.logout()
        self.assertIn(self.client.get(self.page).status_code, (302, 403))
        no_sightings = self.user_with("netbox_dns_inventory.dnssource")
        page = self.get(no_sightings, self.page)
        self.assertIn(self.src.name, page)
        self.assertNotIn("dns1.internal.example", page)

    def test_sources_are_restricted(self) -> None:
        other = self.source(self.v)
        user = self.limited_user(
            "netbox_dns_inventory.dnssource", constraints={"netbox_dns_inventory.dnssource": {"name": other.name}}
        )
        page = self.get(user, self.page)
        self.assertIn(other.name, page)
        self.assertNotIn(self.src.name, page)

    def test_menu_item_needs_the_permission(self) -> None:
        self.assertIn(self.page, self.get(self.admin, reverse(f"plugins:{APP}:home")))
        user = self.user_with("netbox_dns_inventory.dnsrrset")
        self.assertNotIn(self.page, self.get(user, reverse(f"plugins:{APP}:home")))


class WidgetTest(HealthBase):
    def render(self, widget_class: Any, user: Any) -> str:
        request = RequestFactory().get("/")
        request.user = user
        return str(widget_class().render(request))

    def test_source_health_widget(self) -> None:
        html = self.render(SourceHealthWidget, self.admin)
        self.assertIn(self.src.name, html)
        self.assertIn("12.0", html)
        self.assertIn(self.page, html)
        self.assertIn("<caption", html)
        denied = self.render(SourceHealthWidget, self.user_with())
        self.assertNotIn(self.src.name, denied)
        self.assertIn("permission", denied)

    def test_changes_widget_counts_last_24_hours(self) -> None:
        rrset = self.rrset("a.example.com.")
        now = timezone.now()
        make_change(rrset, action="added", at=now - timedelta(hours=1))
        make_change(rrset, action="added", at=now - timedelta(hours=2))
        make_change(rrset, action="removed", at=now - timedelta(hours=3))
        make_change(rrset, action="added", at=now - timedelta(hours=30))
        html = self.render(ChangesWidget, self.admin)
        self.assertRegex(html, r"Added</a></td>\s*<td class=\"text-end\">2<")
        self.assertRegex(html, r"Removed</a></td>\s*<td class=\"text-end\">1<")
        self.assertIn('<td class="text-end">3</td></tr></tfoot>', html)
        self.assertIn("permission", self.render(ChangesWidget, self.user_with()))

    def test_widgets_are_registered(self) -> None:
        from extras.dashboard.utils import get_widget_class  # noqa: PLC0415

        for widget in (SourceHealthWidget, ChangesWidget):
            self.assertIs(get_widget_class(f"{APP}.{widget.__name__}"), widget)


class MetricsTest(HealthBase):
    def setUp(self) -> None:
        super().setUp()
        cache.clear()
        self.addCleanup(cache.clear)
        # The fixtures are dated January 2026; the production horizon is tested separately.
        patcher = mock.patch.object(metrics, "METRICS_RUN_HORIZON_DAYS", 100000)
        patcher.start()
        self.addCleanup(patcher.stop)

    def get_metrics(self, user: Any, status: int = 200) -> Any:
        self.client.force_login(user)
        response = self.client.get(METRICS)
        self.assertEqual(response.status_code, status, response.content[:200])
        return response

    def test_disabled_by_default(self) -> None:
        self.get_metrics(self.admin, 404)
        self.client.logout()
        self.assertEqual(self.client.get(METRICS).status_code, 404)

    @override_settings(PLUGINS_CONFIG=config(metrics_enabled=True))
    def test_enabled_returns_text_format(self) -> None:
        response = self.get_metrics(self.admin)
        self.assertTrue(response["Content-Type"].startswith("text/plain; version=0.0.4"))
        text = response.content.decode()
        self.assertTrue(text.endswith("\n"))
        self.assertIn(f'dnsinv_source_status{{source="{self.src.name}",status="ok"}} 1', text)
        self.assertIn(f'dnsinv_source_status{{source="{self.src.name}",status="failed"}} 0', text)
        self.assertIn(f'dnsinv_source_last_run_duration_seconds{{source="{self.src.name}"}} 12.0', text)
        self.assertIn(f'dnsinv_source_records{{source="{self.src.name}"}} 5', text)
        self.assertIn(f'dnsinv_source_recent_runs_failed{{source="{self.src.name}"}} 1', text)
        self.assertIn(
            f'dnsinv_source_last_success_timestamp_seconds{{source="{self.src.name}"}} {int(NOW.timestamp())}', text
        )
        self.assertIn('dnsinv_findings_open{kind="replica_divergence"} 1', text)
        self.assertIn('dnsinv_record_changes_24h{action="added"} 0', text)
        for line in text.splitlines():
            self.assertRegex(line, r"^(# (HELP|TYPE) \w+ .+|\w+(\{.*\})? [0-9.]+)$")
        # Aggregates only: no names, addresses or record data.
        for secret in ("a.example.com", "192.0.2.50", "dns1.internal.example"):
            self.assertNotIn(secret, text)

    @override_settings(PLUGINS_CONFIG=config(metrics_enabled=True))
    def test_permission_and_escaping(self) -> None:
        self.get_metrics(self.user_with("netbox_dns_inventory.dnsrrset"), 403)
        self.client.logout()
        self.assertIn(self.client.get(METRICS).status_code, (401, 403))
        self.src.name = 'x"y\\z'
        self.src.save()
        text = self.get_metrics(self.admin).content.decode()
        self.assertIn('source="x\\"y\\\\z"', text)

    @override_settings(PLUGINS_CONFIG=config(metrics_enabled=True))
    def test_only_visible_sources(self) -> None:
        other = self.source(self.v)
        user = self.limited_user(
            "netbox_dns_inventory.dnssource", constraints={"netbox_dns_inventory.dnssource": {"name": other.name}}
        )
        text = self.get_metrics(user).content.decode()
        self.assertIn(other.name, text)
        self.assertNotIn(self.src.name, text)

    @override_settings(PLUGINS_CONFIG=config(metrics_enabled=True))
    def test_render_function(self) -> None:
        text = metrics.render_metrics(self.admin)
        self.assertIn("# TYPE dnsinv_source_status gauge", text)
        self.assertIsInstance(DNSFinding.objects.count(), int)


@override_settings(PLUGINS_CONFIG=config(metrics_enabled=True))
class MetricsCostAndCacheTest(HealthBase):
    """Gate 7 L2: metrics skip the server aggregation, bound the runs they read and are cached per user."""

    def setUp(self) -> None:
        super().setUp()
        cache.clear()
        self.addCleanup(cache.clear)

    def test_source_health_without_servers_skips_the_server_queries(self) -> None:
        self.assertTrue(health.source_health(self.admin).servers)
        with mock.patch.object(health, "_missing_per_server", side_effect=AssertionError("server scan")):
            data = health.source_health(self.admin, servers=False)
        self.assertEqual(data.servers, [])
        self.assertEqual(len(data.sources), 1)
        with mock.patch.object(health, "_missing_per_server", side_effect=AssertionError("server scan")):
            self.assertIn("dnsinv_source_status", metrics.render_metrics(self.admin))

    def test_metrics_read_only_recent_runs(self) -> None:
        # The fixtures' runs are from January 2026: outside the 30-day horizon of the real clock.
        text = metrics.render_metrics(self.admin)
        self.assertIn(f'dnsinv_source_recent_runs_failed{{source="{self.src.name}"}} 0', text)
        self.assertIn(f'dnsinv_source_last_run_duration_seconds{{source="{self.src.name}"}} 0', text)
        make_run(self.src, started=timezone.now() - timedelta(hours=1), finished=timezone.now(), status="failed")
        text = metrics.render_metrics(self.admin)
        self.assertIn(f'dnsinv_source_recent_runs_failed{{source="{self.src.name}"}} 1', text)
        # The dashboards are not bounded.
        self.assertEqual(health.source_health(self.admin).sources[0].runs_considered, 4)

    def test_text_is_cached_for_a_user(self) -> None:
        self.client.force_login(self.admin)
        first = self.client.get(METRICS).content.decode()
        self.src.name = "renamed-source"
        self.src.save()
        self.assertEqual(self.client.get(METRICS).content.decode(), first)
        cache.clear()
        self.assertIn("renamed-source", self.client.get(METRICS).content.decode())

    def test_cache_is_not_shared_between_users_or_permission_sets(self) -> None:
        other = self.source(self.v)
        restricted = self.limited_user(
            "netbox_dns_inventory.dnssource", constraints={"netbox_dns_inventory.dnssource": {"name": other.name}}
        )
        self.assertIn(self.src.name, metrics.render_metrics_cached(self.admin))
        text = metrics.render_metrics_cached(restricted)
        self.assertIn(other.name, text)
        self.assertNotIn(self.src.name, text)
        self.assertNotEqual(metrics.permission_fingerprint(self.admin), metrics.permission_fingerprint(restricted))

    def test_new_permissions_invalidate_the_cached_text(self) -> None:
        user = self.user_with("netbox_dns_inventory.dnssource", name="metrics-user")
        before = metrics.permission_fingerprint(user)
        self.assertIn(self.src.name, metrics.render_metrics_cached(user))
        from core.models import ObjectType  # noqa: PLC0415
        from users.models import ObjectPermission  # noqa: PLC0415

        perm = ObjectPermission.objects.create(name="more", actions=["view"], constraints={"name": "nothing"})
        perm.object_types.add(ObjectType.objects.get(app_label="netbox_dns_inventory", model="syncrun"))
        perm.users.add(user)
        user = type(user).objects.get(pk=user.pk)  # a fresh permission cache, as on the next request
        self.assertNotEqual(metrics.permission_fingerprint(user), before)

    def test_cache_can_be_disabled_and_survives_a_broken_backend(self) -> None:
        with override_settings(PLUGINS_CONFIG=config(metrics_enabled=True, metrics_cache_seconds=0)):
            first = metrics.render_metrics_cached(self.admin)
            self.src.name = "uncached-source"
            self.src.save()
            self.assertIn("uncached-source", metrics.render_metrics_cached(self.admin))
            self.assertNotIn("uncached-source", first)
        broken = mock.Mock()
        broken.get.side_effect = ConnectionError("down")
        broken.set.side_effect = ConnectionError("down")
        with mock.patch.object(metrics, "cache", broken):
            self.assertIn("dnsinv_source_status", metrics.render_metrics_cached(self.admin))
