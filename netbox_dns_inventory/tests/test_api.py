"""REST API tests: full CRUD for configuration models, read-only for sync-owned inventory models."""

from typing import Any

from core.models import ObjectType
from django.urls import reverse
from rest_framework import status
from users.models import ObjectPermission
from utilities.testing import APITestCase, APIViewTestCases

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

APP = "netbox_dns_inventory"


class PluginAPIMixin:
    model: Any

    def _get_view_namespace(self) -> str:
        return f"plugins-api:{APP}-api"


class DNSViewAPITest(PluginAPIMixin, APIViewTestCases.APIViewTestCase):
    model = DNSView
    brief_fields = ["description", "display", "id", "kind", "name", "url"]

    @classmethod
    def setUpTestData(cls) -> None:
        for n in (1, 2, 3):
            make_view(f"view-{n}.internal.example")
        cls.create_data = [
            {"name": "new-1.internal.example", "kind": "internal"},
            {"name": "new-2.internal.example", "kind": "external"},
            {"name": "new-3.internal.example", "kind": "scope"},
        ]
        cls.bulk_update_data = {"description": "Bulk updated"}


class ZoneGroupAPITest(PluginAPIMixin, APIViewTestCases.APIViewTestCase):
    model = ZoneGroup
    brief_fields = ["description", "display", "id", "name", "slug", "url"]

    @classmethod
    def setUpTestData(cls) -> None:
        for n in (1, 2, 3):
            make_group(f"group-{n}")
        cls.create_data = [{"name": f"new-{n}", "slug": f"new-{n}"} for n in (1, 2, 3)]
        cls.bulk_update_data = {"description": "Bulk updated"}


class DNSSourceAPITest(PluginAPIMixin, APIViewTestCases.APIViewTestCase):
    model = DNSSource
    brief_fields = ["description", "display", "enabled", "id", "name", "provider", "url"]
    validation_excluded_fields = ["view"]

    @classmethod
    def setUpTestData(cls) -> None:
        cls.view = make_view("internal.example")
        for n in (1, 2, 3):
            make_source(cls.view, f"dns{n}")
        cls.create_data = [
            {"name": f"new-{n}", "provider": "windows", "view": cls.view.pk, "secret_ref": f"env:DNSINV_NEW_{n}"}
            for n in (1, 2, 3)
        ]
        cls.bulk_update_data = {"description": "Bulk updated"}

    def test_secret_ref_rejects_literal_secret(self) -> None:
        self.add_permissions(f"{APP}.add_dnssource")
        data = dict(self.create_data[0], secret_ref="hunter2")  # noqa: S106
        response = self.client.post(self._get_list_url(), data, format="json", **self.header)
        self.assertHttpStatus(response, status.HTTP_400_BAD_REQUEST)
        self.assertIn("secret_ref", response.data)

    def test_secret_like_config_is_rejected(self) -> None:
        self.add_permissions(f"{APP}.add_dnssource")
        data = dict(self.create_data[0], config={"api_token": "x"})
        response = self.client.post(self._get_list_url(), data, format="json", **self.header)
        self.assertHttpStatus(response, status.HTTP_400_BAD_REQUEST)

    def test_secret_ref_is_a_reference_only(self) -> None:
        self.add_permissions(f"{APP}.view_dnssource")
        source = DNSSource.objects.get(name="dns1")
        source.secret_ref = "file:/run/secrets/dns1"  # noqa: S105
        source.save()
        response = self.client.get(self._get_detail_url(source), **self.header)
        self.assertEqual(response.data["secret_ref"], "file:/run/secrets/dns1")

    def test_status_is_read_only(self) -> None:
        self.add_permissions(f"{APP}.change_dnssource", f"{APP}.view_dnssource")
        source = DNSSource.objects.get(name="dns1")
        before = source.status
        self.client.patch(self._get_detail_url(source), {"status": "error"}, format="json", **self.header)
        source.refresh_from_db()
        self.assertEqual(source.status, before)


class DNSZoneAPITest(PluginAPIMixin, APIViewTestCases.APIViewTestCase):
    model = DNSZone
    brief_fields = ["display", "id", "kind", "name", "url", "view"]
    validation_excluded_fields = ["view"]

    @classmethod
    def setUpTestData(cls) -> None:
        cls.view = make_view("internal.example")
        for name in ("example.com.", "example.net.", "example.org."):
            make_zone(cls.view, name)
        cls.create_data = [{"name": f"new{n}.example.com.", "view": cls.view.pk, "kind": "primary"} for n in (1, 2, 3)]
        cls.bulk_update_data = {"dnssec_signed": True}

    def test_duplicate_name_in_view_is_rejected(self) -> None:
        self.add_permissions(f"{APP}.add_dnszone")
        data = {"name": "EXAMPLE.com.", "view": self.view.pk}
        response = self.client.post(self._get_list_url(), data, format="json", **self.header)
        self.assertHttpStatus(response, status.HTTP_400_BAD_REQUEST)

    def test_name_ci_is_read_only(self) -> None:
        self.add_permissions(f"{APP}.add_dnszone", f"{APP}.view_dnszone")
        data = dict(self.create_data[0], name_ci="forged.")
        response = self.client.post(self._get_list_url(), data, format="json", **self.header)
        self.assertHttpStatus(response, status.HTTP_201_CREATED)
        self.assertEqual(response.data["name_ci"], self.create_data[0]["name"])


class DNSFindingAPITest(PluginAPIMixin, APIViewTestCases.APIViewTestCase):
    model = DNSFinding
    graphql_base_name = "dns_finding"
    brief_fields = ["display", "id", "kind", "severity", "status", "url"]
    validation_excluded_fields = ["first_seen", "last_seen", "view"]

    @classmethod
    def setUpTestData(cls) -> None:
        for n in (1, 2, 3):
            make_finding(kind="stale_record", fingerprint=f"fp-{n}")
        cls.create_data = [
            {
                "kind": "orphan_ptr",
                "fingerprint": f"new-{n}",
                "severity": "low",
                "first_seen": "2026-01-15T12:00:00Z",
                "last_seen": "2026-01-15T12:00:00Z",
            }
            for n in (1, 2, 3)
        ]
        cls.bulk_update_data = {"ack_comment": "Bulk updated"}


#
# Inventory models: GET only
#


class InventoryAPIMixin(PluginAPIMixin):
    @classmethod
    def setUpTestData(cls) -> None:
        source = make_source(name="inventory-source")
        run = make_run(source)
        zone = make_zone(name="inventory.example.com.")
        rrset = make_rrset(zone, "www.inventory.example.com.")
        records = [make_record(rrset, f"192.0.2.{n}", address=f"192.0.2.{n}") for n in (1, 2, 3)]
        make_rrset(zone, "a.inventory.example.com.")
        make_rrset(zone, "b.inventory.example.com.")
        for state_zone in ("a.example.org.", "b.example.org.", "c.example.org."):
            make_state(source, make_zone(name=state_zone))
        for record in records:
            make_sighting(record, source, run)
        for n, record in enumerate(records, 1):
            make_association(record, address=f"192.0.2.{n}")
        for _ in range(3):
            make_change(rrset)
        make_run(source)
        make_run(source)

    def test_write_methods_are_not_allowed(self) -> None:
        name = self.model._meta.model_name
        obj = self._get_queryset().first()
        for action in ("add", "change", "delete"):
            self.add_permissions(f"{APP}.{action}_{name}")
        for method, url, payload in (
            ("post", self._get_list_url(), {}),
            ("put", self._get_detail_url(obj), {}),
            ("patch", self._get_detail_url(obj), {}),
            ("delete", self._get_detail_url(obj), None),
        ):
            with self.subTest(method=method):
                response = getattr(self.client, method)(url, payload, format="json", **self.header)
                self.assertEqual(response.status_code, status.HTTP_405_METHOD_NOT_ALLOWED)
        self.assertTrue(self.model.objects.filter(pk=obj.pk).exists())


def _read_only(model: type, brief: list[str]) -> type:
    return type(
        f"{model.__name__}APITest",
        (InventoryAPIMixin, APIViewTestCases.GetObjectViewTestCase, APIViewTestCases.ListObjectsViewTestCase),
        {"model": model, "brief_fields": brief, "__module__": __name__},
    )


SyncRunAPITest = _read_only(SyncRun, ["display", "id", "source", "started", "status", "url"])
SourceZoneStateAPITest = _read_only(SourceZoneState, ["display", "id", "source", "url", "zone"])
DNSRRsetAPITest = _read_only(DNSRRset, ["display", "fqdn", "id", "rrtype", "rrtype_name", "url"])
DNSRecordAPITest = _read_only(DNSRecord, ["display", "id", "rdata_text", "rrset", "state", "url"])
DNSRecordSightingAPITest = _read_only(
    DNSRecordSighting, ["display", "id", "record", "scope", "server", "source", "url"]
)
IPAssociationAPITest = _read_only(IPAssociation, ["address", "display", "id", "state", "url"])
DNSRecordChangeAPITest = _read_only(DNSRecordChange, ["action", "at", "display", "fqdn", "id", "rrset", "url"])


class InventoryAPIContentTest(APITestCase):
    @classmethod
    def setUpTestData(cls) -> None:
        zone = make_zone(name="example.com.")
        cls.rrset = make_rrset(zone, "www.example.com.")
        cls.record = make_record(cls.rrset, "192.0.2.10", address="192.0.2.10")

    def test_digests_are_hex_strings(self) -> None:
        self.add_permissions(f"{APP}.view_dnsrecord", f"{APP}.view_dnsrrset")
        url = reverse(f"plugins-api:{APP}-api:dnsrecord-detail", kwargs={"pk": self.record.pk})
        data = self.client.get(url, **self.header).data
        self.assertRegex(data["rdata_digest"], r"^[0-9a-f]{64}$")
        url = reverse(f"plugins-api:{APP}-api:dnsrrset-detail", kwargs={"pk": self.rrset.pk})
        data = self.client.get(url, **self.header).data
        self.assertRegex(data["content_hash"], r"^[0-9a-f]{64}$")
        self.assertEqual(data["rrtype_name"], "A")

    def test_no_permission_no_records(self) -> None:
        url = reverse(f"plugins-api:{APP}-api:dnsrecord-list")
        self.assertEqual(self.client.get(url, **self.header).status_code, status.HTTP_403_FORBIDDEN)

    def test_constrained_permission_filters_records(self) -> None:
        perm = ObjectPermission(name="constrained", actions=["view"], constraints={"rdata_text": "none"})
        perm.save()
        perm.users.add(self.user)
        perm.object_types.add(ObjectType.objects.get_for_model(DNSRecord))
        url = reverse(f"plugins-api:{APP}-api:dnsrecord-list")
        self.assertEqual(self.client.get(url, **self.header).data["count"], 0)


class RootAPITest(APITestCase):
    def test_api_root_lists_all_endpoints(self) -> None:
        data = self.client.get(reverse(f"plugins-api:{APP}-api:api-root"), **self.header).data
        for name in (
            "sources",
            "sync-runs",
            "zone-states",
            "views",
            "zone-groups",
            "zones",
            "rrsets",
            "records",
            "sightings",
            "ip-associations",
            "record-changes",
            "findings",
        ):
            self.assertIn(name, data)
