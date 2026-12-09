"""Load balancer, VIP and member models: validation, UI views, bulk import, REST, GraphQL and permissions."""

from __future__ import annotations

import json
from typing import Any

from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import ValidationError
from django.test import override_settings
from django.urls import reverse
from extras.models import Tag
from ipam.models import IPAddress
from tenancy.models import Tenant
from users.models import ObjectPermission
from utilities.testing import APITestCase, APIViewTestCases, TestCase, ViewTestCases
from virtualization.models import Cluster, ClusterType, VirtualMachine

from netbox_dns_inventory.models import LoadBalancer, LoadBalancerMember, LoadBalancerVIP
from netbox_dns_inventory.models.loadbalancing import normalize_hostnames

APP = "netbox_dns_inventory"


def _vm(name: str) -> VirtualMachine:
    cluster_type = ClusterType.objects.get_or_create(name="Lab", slug="lab")[0]
    cluster = Cluster.objects.get_or_create(name="lab-cluster", defaults={"type": cluster_type})[0]
    return VirtualMachine.objects.create(name=name, cluster=cluster)


def _fixture() -> dict[str, Any]:
    lb = LoadBalancer.objects.create(name="haproxy-1", kind="haproxy")
    LoadBalancer.objects.create(name="nginx-1", kind="nginx")
    LoadBalancer.objects.create(name="f5-dmz", kind="f5")
    ips = [IPAddress.objects.create(address=f"192.0.2.{n}/24") for n in (10, 11, 12, 13, 14, 15)]
    vips = [
        LoadBalancerVIP.objects.create(load_balancer=lb, ip_address=ips[0], name="web", port=443, protocol="tcp"),
        LoadBalancerVIP.objects.create(load_balancer=lb, ip_address=ips[1], name="api", port=443, protocol="tcp"),
        LoadBalancerVIP.objects.create(load_balancer=lb, ip_address=ips[2], name="mail"),
    ]
    ip_ct = ContentType.objects.get_for_model(IPAddress)
    for n, ip in enumerate(ips[3:], 1):
        LoadBalancerMember.objects.create(vip=vips[0], target_object_type=ip_ct, target_object_id=ip.pk, port=8080 + n)
    return {"lb": lb, "ips": ips, "vips": vips}


class PluginViewMixin:
    model: Any

    def _get_base_url(self) -> str:
        return f"plugins:{APP}:{self.model._meta.model_name}_{{}}"


class PluginAPIMixin:
    model: Any

    def _get_view_namespace(self) -> str:
        return f"plugins-api:{APP}-api"


class ModelValidationTest(TestCase):
    def test_hostnames_are_normalized(self) -> None:
        self.assertEqual(
            normalize_hostnames("App.Example.com, www.example.com app.example.com."),
            ["app.example.com.", "www.example.com."],
        )
        with self.assertRaises(ValidationError):
            normalize_hostnames(["not a name!"])
        self.assertEqual(normalize_hostnames(["not a name!"], strict=False), ["not a name!"])
        self.assertEqual(normalize_hostnames(None), [])

    def test_vip_save_normalizes_hostnames_and_str(self) -> None:
        lb = LoadBalancer.objects.create(name="lb")
        ip = IPAddress.objects.create(address="198.51.100.5/24")
        vip = LoadBalancerVIP.objects.create(load_balancer=lb, ip_address=ip, port=80, hostnames=["WWW.Example.org"])
        self.assertEqual(vip.hostnames, ["www.example.org."])
        self.assertEqual(str(vip), "198.51.100.5:80/any")
        vip.name = "front"
        self.assertEqual(str(vip), "front")
        self.assertTrue(vip.get_absolute_url().endswith(f"/lb-vips/{vip.pk}/"))

    def test_member_needs_target_or_address(self) -> None:
        lb = LoadBalancer.objects.create(name="lb")
        vip = LoadBalancerVIP.objects.create(
            load_balancer=lb, ip_address=IPAddress.objects.create(address="192.0.2.1/24")
        )
        member = LoadBalancerMember(vip=vip)
        with self.assertRaises(ValidationError):
            member.full_clean()
        member.address = "10.1.0.5"
        member.full_clean()
        member.save()
        self.assertEqual(str(member), "10.1.0.5")

    def test_member_target_type_and_address_must_match(self) -> None:
        lb = LoadBalancer.objects.create(
            name="lb", host_object_type=ContentType.objects.get_for_model(Tenant), host_object_id=1
        )
        with self.assertRaises(ValidationError):
            lb.full_clean()
        lb.host_object_type = None
        lb.host_object_id = None
        lb.full_clean()
        ip = IPAddress.objects.create(address="192.0.2.2/24")
        vip = LoadBalancerVIP.objects.create(load_balancer=lb, ip_address=ip)
        ip_ct = ContentType.objects.get_for_model(IPAddress)
        member = LoadBalancerMember(vip=vip, target_object_type=ip_ct, target_object_id=ip.pk, address="192.0.2.3")
        with self.assertRaises(ValidationError):
            member.full_clean()
        member.address = "192.0.2.2"
        member.full_clean()
        member.target_object_id = 999999
        with self.assertRaises(ValidationError):
            member.full_clean()
        member.target_object_id = None
        with self.assertRaises(ValidationError):
            member.full_clean()

    def test_host_must_exist_and_str(self) -> None:
        vm = _vm("lb-vm-1")
        lb = LoadBalancer(
            name="lb-on-vm",
            host_object_type=ContentType.objects.get_for_model(VirtualMachine),
            host_object_id=vm.pk,
        )
        lb.full_clean()
        lb.save()
        self.assertEqual(lb.host, vm)
        self.assertEqual(lb.get_kind_color(), "gray")
        member = LoadBalancerMember.objects.create(
            vip=LoadBalancerVIP.objects.create(
                load_balancer=lb, ip_address=IPAddress.objects.create(address="192.0.2.9/24")
            ),
            target_object_type=ContentType.objects.get_for_model(VirtualMachine),
            target_object_id=vm.pk,
            port=8443,
        )
        self.assertEqual(str(member), "lb-vm-1:8443")
        self.assertEqual(member.get_state_color(), "green")


class LoadBalancerViewTestCase(PluginViewMixin, ViewTestCases.PrimaryObjectViewTestCase):
    model = LoadBalancer

    @classmethod
    def setUpTestData(cls) -> None:
        _fixture()
        vm = _vm("haproxy-vm")
        cls.env = Tag.objects.create(name="dmz", slug="dmz")
        tags = (Tag.objects.create(name="Tag 1", slug="tag-1"), Tag.objects.create(name="Tag 2", slug="tag-2"))
        cls.form_data = {
            "name": "haproxy-2",
            "kind": "haproxy",
            "host_content_type": ContentType.objects.get_for_model(VirtualMachine).pk,
            "host_object_id": vm.pk,
            "environment_tag": cls.env.pk,
            "origin": "manual",
            "description": "Second HAProxy",
            "tags": [t.pk for t in tags],
        }
        cls.csv_data = (
            "name,kind,host_type,host,environment_tag",
            "import-1,haproxy,virtual_machine,haproxy-vm,dmz",
            "import-2,nginx,,,",
            "import-3,,,,",
        )
        cls.csv_update_data = (
            "id,description",
            f"{LoadBalancer.objects.get(name='haproxy-1').pk},Updated 1",
            f"{LoadBalancer.objects.get(name='nginx-1').pk},Updated 2",
        )
        cls.bulk_edit_data = {"kind": "other", "description": "Bulk edited"}

    def test_import_sets_origin_and_host(self) -> None:
        self.add_permissions(
            f"{APP}.add_loadbalancer", f"{APP}.view_loadbalancer", "virtualization.view_virtualmachine"
        )
        data = {"data": "name,kind,host_type,host\nimp,haproxy,vm,haproxy-vm", "format": "csv", "csv_delimiter": ","}
        self.client.post(reverse(f"plugins:{APP}:loadbalancer_bulk_import"), data)
        lb = LoadBalancer.objects.get(name="imp")
        self.assertEqual((lb.origin, lb.kind, lb.host.name), ("import", "haproxy", "haproxy-vm"))

    def test_import_rejects_half_host(self) -> None:
        self.add_permissions(
            f"{APP}.add_loadbalancer", f"{APP}.view_loadbalancer", "virtualization.view_virtualmachine"
        )
        data = {"data": "name,host_type\nimp,device", "format": "csv", "csv_delimiter": ","}
        response = self.client.post(reverse(f"plugins:{APP}:loadbalancer_bulk_import"), data)
        self.assertEqual(response.status_code, 200)
        self.assertFalse(LoadBalancer.objects.filter(name="imp").exists())


class LoadBalancerVIPViewTestCase(PluginViewMixin, ViewTestCases.PrimaryObjectViewTestCase):
    model = LoadBalancerVIP

    @classmethod
    def setUpTestData(cls) -> None:
        data = _fixture()
        for n in (20, 21, 22, 23):
            IPAddress.objects.create(address=f"198.51.100.{n}/24")
        cls.form_data = {
            "load_balancer": data["lb"].pk,
            "name": "new",
            "ip_address": IPAddress.objects.get(address="198.51.100.20/24").pk,
            "protocol": "tcp",
            "port": 8443,
            "hostnames": "app.example.com.,www.example.com.",
            "origin": "manual",
            "tags": [],
        }
        cls.csv_data = (
            "load_balancer,name,ip_address,protocol,port,hostnames",
            "haproxy-1,imp-1,198.51.100.21,tcp,443,app.example.com www.example.com",
            "nginx-1,imp-2,198.51.100.22/24,,,",
            "f5-dmz,imp-3,198.51.100.23,udp,53,",
        )
        cls.csv_update_data = (
            "id,description",
            f"{data['vips'][0].pk},Updated 1",
            f"{data['vips'][1].pk},Updated 2",
        )
        cls.bulk_edit_data = {"protocol": "udp", "description": "Bulk edited"}

    def test_form_normalizes_hostnames(self) -> None:
        self.add_permissions(
            f"{APP}.add_loadbalancervip",
            f"{APP}.view_loadbalancervip",
            f"{APP}.view_loadbalancer",
            "ipam.view_ipaddress",
        )
        data = dict(self.form_data, hostnames="App.Example.com\nwww.example.com")
        self.client.post(reverse(f"plugins:{APP}:loadbalancervip_add"), data)
        self.assertEqual(LoadBalancerVIP.objects.get(name="new").hostnames, ["app.example.com.", "www.example.com."])

    def test_import_unknown_address_is_rejected(self) -> None:
        self.add_permissions(
            f"{APP}.add_loadbalancervip",
            f"{APP}.view_loadbalancervip",
            f"{APP}.view_loadbalancer",
            "ipam.view_ipaddress",
        )
        data = {
            "data": "load_balancer,name,ip_address\nhaproxy-1,bad,203.0.113.99",
            "format": "csv",
            "csv_delimiter": ",",
        }
        response = self.client.post(reverse(f"plugins:{APP}:loadbalancervip_bulk_import"), data)
        self.assertEqual(response.status_code, 200)
        self.assertFalse(LoadBalancerVIP.objects.filter(name="bad").exists())

    def test_yaml_import(self) -> None:
        self.add_permissions(
            f"{APP}.add_loadbalancervip",
            f"{APP}.view_loadbalancervip",
            f"{APP}.view_loadbalancer",
            "ipam.view_ipaddress",
        )
        data = {
            "data": "- load_balancer: haproxy-1\n  name: yaml-vip\n  ip_address: 198.51.100.21\n  port: 80\n",
            "format": "yaml",
        }
        self.client.post(reverse(f"plugins:{APP}:loadbalancervip_bulk_import"), data)
        vip = LoadBalancerVIP.objects.get(name="yaml-vip")
        self.assertEqual((vip.origin, vip.protocol, vip.port), ("import", "any", 80))


class LoadBalancerMemberViewTestCase(PluginViewMixin, ViewTestCases.PrimaryObjectViewTestCase):
    model = LoadBalancerMember

    @classmethod
    def setUpTestData(cls) -> None:
        data = _fixture()
        _vm("backend-vm")
        IPAddress.objects.create(address="10.9.0.1/24")
        cls.form_data = {
            "vip": data["vips"][1].pk,
            "target_content_type": ContentType.objects.get_for_model(IPAddress).pk,
            "target_object_id": data["ips"][3].pk,
            "port": 9000,
            "weight": 5,
            "state": "drain",
            "match": "host:api.example.com",
            "origin": "manual",
            "tags": [],
        }
        cls.csv_data = (
            "load_balancer,vip,target_type,target,port,weight,state,match",
            "haproxy-1,api,ip_address,10.9.0.1,7080,10,enabled,",
            "haproxy-1,192.0.2.11,virtual_machine,backend-vm,7081,,drain,path:/api",
            ",mail,,203.0.113.77,25,,,",
        )
        members = list(LoadBalancerMember.objects.order_by("pk"))
        cls.csv_update_data = (
            "id,description",
            f"{members[0].pk},Updated 1",
            f"{members[1].pk},Updated 2",
        )
        cls.bulk_edit_data = {"state": "disabled", "weight": 3}

    def test_import_resolves_targets(self) -> None:
        self.add_permissions(
            f"{APP}.add_loadbalancermember",
            f"{APP}.view_loadbalancermember",
            f"{APP}.view_loadbalancer",
            f"{APP}.view_loadbalancervip",
            "ipam.view_ipaddress",
            "virtualization.view_virtualmachine",
        )
        data = {"data": "\n".join(self.csv_data), "format": "csv", "csv_delimiter": ","}
        self.client.post(reverse(f"plugins:{APP}:loadbalancermember_bulk_import"), data)
        by_ip = LoadBalancerMember.objects.get(port=7080)
        self.assertEqual((by_ip.target.address.ip.format(), by_ip.origin, by_ip.weight), ("10.9.0.1", "import", 10))
        by_vm = LoadBalancerMember.objects.get(port=7081)
        self.assertEqual((by_vm.target.name, by_vm.vip.name, by_vm.state), ("backend-vm", "api", "drain"))
        address_only = LoadBalancerMember.objects.get(port=25)
        self.assertEqual((address_only.target, address_only.address), (None, "203.0.113.77"))

    def test_import_ambiguous_vip_is_rejected(self) -> None:
        self.add_permissions(
            f"{APP}.add_loadbalancermember",
            f"{APP}.view_loadbalancermember",
            f"{APP}.view_loadbalancer",
            f"{APP}.view_loadbalancervip",
            "ipam.view_ipaddress",
            "virtualization.view_virtualmachine",
        )
        lb2 = LoadBalancer.objects.get(name="nginx-1")
        LoadBalancerVIP.objects.create(
            load_balancer=lb2, ip_address=IPAddress.objects.get(address="192.0.2.13/24"), name="api"
        )
        data = {"data": "vip,target\napi,10.9.0.1", "format": "csv", "csv_delimiter": ","}
        before = LoadBalancerMember.objects.count()
        response = self.client.post(reverse(f"plugins:{APP}:loadbalancermember_bulk_import"), data)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(LoadBalancerMember.objects.count(), before)


class LoadBalancerAPITest(PluginAPIMixin, APIViewTestCases.APIViewTestCase):
    model = LoadBalancer
    graphql_base_name = "dns_load_balancer"
    brief_fields = ["description", "display", "id", "kind", "name", "url"]

    @classmethod
    def setUpTestData(cls) -> None:
        _fixture()
        vm = _vm("api-vm")
        vm_ct = ContentType.objects.get_for_model(VirtualMachine)
        cls.create_data = [
            {"name": "api-1", "kind": "f5"},
            {
                "name": "api-2",
                "kind": "nginx",
                "host_object_type": "virtualization.virtualmachine",
                "host_object_id": vm.pk,
            },
            {"name": "api-3"},
        ]
        cls.bulk_update_data = {"description": "Bulk updated"}
        # One invalid object makes the whole bulk PATCH fail atomically (NetBox's validation-error test).
        cls.bulk_update_invalid_data = {"kind": "no-such-kind"}
        cls.vm, cls.vm_ct = vm, vm_ct

    def test_host_is_hidden_without_view_permission(self) -> None:
        self.add_permissions(f"{APP}.view_loadbalancer")
        lb = LoadBalancer.objects.create(name="hosted", host_object_type=self.vm_ct, host_object_id=self.vm.pk)
        response = self.client.get(self._get_detail_url(lb), **self.header)
        self.assertIsNone(response.data["host"])
        self.add_permissions("virtualization.view_virtualmachine")
        response = self.client.get(self._get_detail_url(lb), **self.header)
        self.assertEqual(response.data["host"]["id"], self.vm.pk)


class LoadBalancerVIPAPITest(PluginAPIMixin, APIViewTestCases.APIViewTestCase):
    model = LoadBalancerVIP
    graphql_base_name = "dns_lb_vip"
    brief_fields = ["description", "display", "id", "ip_address", "load_balancer", "name", "port", "url"]
    validation_excluded_fields = ["load_balancer", "ip_address"]

    @classmethod
    def setUpTestData(cls) -> None:
        data = _fixture()
        ips = [IPAddress.objects.create(address=f"203.0.113.{n}/24") for n in (1, 2, 3)]
        cls.create_data = [
            {"load_balancer": data["lb"].pk, "ip_address": ips[0].pk, "name": "c1", "port": 80, "protocol": "tcp"},
            {"load_balancer": data["lb"].pk, "ip_address": ips[1].pk, "hostnames": ["app.example.net."]},
            {"load_balancer": data["lb"].pk, "ip_address": ips[2].pk, "protocol": "udp", "port": 53},
        ]
        cls.bulk_update_data = {"description": "Bulk updated"}
        # One invalid object makes the whole bulk PATCH fail atomically (NetBox's validation-error test).
        cls.bulk_update_invalid_data = {"protocol": "no-such-protocol"}

    def test_invalid_hostname_is_rejected(self) -> None:
        self.add_permissions(f"{APP}.add_loadbalancervip")
        data = dict(self.create_data[0], hostnames=["bad name!"])
        response = self.client.post(self._get_list_url(), data, format="json", **self.header)
        self.assertHttpStatus(response, 400)

    def test_duplicate_vip_is_rejected(self) -> None:
        self.add_permissions(f"{APP}.add_loadbalancervip")
        vip = LoadBalancerVIP.objects.first()
        data = {
            "load_balancer": vip.load_balancer_id,
            "ip_address": vip.ip_address_id,
            "protocol": vip.protocol,
            "port": vip.port,
        }
        response = self.client.post(self._get_list_url(), data, format="json", **self.header)
        self.assertHttpStatus(response, 400)


class LoadBalancerMemberAPITest(PluginAPIMixin, APIViewTestCases.APIViewTestCase):
    model = LoadBalancerMember
    graphql_base_name = "dns_lb_member"
    brief_fields = ["address", "description", "display", "id", "port", "state", "url", "vip"]
    validation_excluded_fields = ["vip"]

    @classmethod
    def setUpTestData(cls) -> None:
        data = _fixture()
        vip = data["vips"][1]
        vm = _vm("member-vm")
        cls.create_data = [
            {"vip": vip.pk, "target_object_type": "ipam.ipaddress", "target_object_id": data["ips"][4].pk},
            {
                "vip": vip.pk,
                "target_object_type": "virtualization.virtualmachine",
                "target_object_id": vm.pk,
                "port": 8443,
                "state": "drain",
            },
            {"vip": vip.pk, "address": "10.9.9.9", "match": "host:api.example.com"},
        ]
        cls.bulk_update_data = {"weight": 7}
        # One invalid object makes the whole bulk PATCH fail atomically (NetBox's validation-error test).
        cls.bulk_update_invalid_data = {"weight": -1}

    def test_member_without_target_or_address_is_rejected(self) -> None:
        self.add_permissions(f"{APP}.add_loadbalancermember")
        response = self.client.post(
            self._get_list_url(), {"vip": LoadBalancerVIP.objects.first().pk}, format="json", **self.header
        )
        self.assertHttpStatus(response, 400)


class LoadBalancerPermissionTest(APITestCase):
    """Object permissions apply to the new models in UI, REST and GraphQL."""

    @classmethod
    def setUpTestData(cls) -> None:
        _fixture()

    def test_rest_and_ui_denied_without_permission(self) -> None:
        url = reverse(f"plugins-api:{APP}-api:loadbalancer-list")
        response = self.client.get(url, **self.header)
        self.assertEqual(response.status_code, 403)

    @override_settings(LOGIN_REQUIRED=True)
    def test_graphql_constrained_permission(self) -> None:
        permission = ObjectPermission.objects.create(name="lb-view", actions=["view"], constraints={"kind": "nginx"})
        from core.models import ObjectType  # noqa: PLC0415

        permission.object_types.add(ObjectType.objects.get_for_model(LoadBalancer))
        permission.users.add(self.user)
        query = "{ dns_load_balancer_list { name kind } }"
        response = self.client.post(reverse("graphql"), data={"query": query}, format="json", **self.header)
        data = json.loads(response.content)
        self.assertEqual([lb["name"] for lb in data["data"]["dns_load_balancer_list"]], ["nginx-1"])

    def test_ui_list_filters(self) -> None:
        self.user.is_superuser = True
        self.user.save()
        self.client.force_login(self.user)
        for name, params in (
            ("loadbalancer_list", "?kind=haproxy&q=hap"),
            ("loadbalancervip_list", "?hostname=app.example.com&address=192.0.2.10&q=web&kind=haproxy"),
            (
                "loadbalancermember_list",
                f"?ip_address_id={IPAddress.objects.get(address='192.0.2.13/24').pk}&q=x&address=192.0.2.13",
            ),
        ):
            response = self.client.get(reverse(f"plugins:{APP}:{name}") + params)
            self.assertEqual(response.status_code, 200, name)
