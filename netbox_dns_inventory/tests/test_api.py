"""REST API tests: full CRUD for configuration models, read-only for sync-owned inventory models."""

import json
from typing import Any

from core.models import ObjectType
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import ValidationError
from django.test import TestCase
from django.urls import reverse
from rest_framework import status
from users.models import ObjectPermission, Token, User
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
    NOW,
    LinkedViewPermissionsMixin,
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
        # One invalid object makes the whole bulk PATCH fail atomically (NetBox's validation-error test).
        cls.bulk_update_invalid_data = {"name": ""}


class ZoneGroupAPITest(PluginAPIMixin, APIViewTestCases.APIViewTestCase):
    model = ZoneGroup
    graphql_base_name = "dns_zone_group"
    brief_fields = ["description", "display", "id", "name", "slug", "url"]

    @classmethod
    def setUpTestData(cls) -> None:
        for n in (1, 2, 3):
            make_group(f"group-{n}")
        cls.create_data = [{"name": f"new-{n}", "slug": f"new-{n}"} for n in (1, 2, 3)]
        cls.bulk_update_data = {"description": "Bulk updated"}
        # One invalid object makes the whole bulk PATCH fail atomically (NetBox's validation-error test).
        cls.bulk_update_invalid_data = {"name": ""}


class DNSSourceAPITest(PluginAPIMixin, APIViewTestCases.APIViewTestCase):
    model = DNSSource
    brief_fields = ["description", "display", "enabled", "id", "name", "provider", "url"]
    validation_excluded_fields = ["view"]

    @classmethod
    def setUpTestData(cls) -> None:
        cls.view = make_view("internal.example")
        for n in (1, 2, 3):
            make_source(cls.view, f"dns{n}", provider="file_import", config={"format": "json"})
        cls.create_data = [
            {
                "name": f"new-{n}",
                "provider": "file_import",
                "config": {"format": "json"},
                "view": cls.view.pk,
                "secret_ref": f"env:DNSINV_NEW_{n}",
            }
            for n in (1, 2, 3)
        ]
        cls.bulk_update_data = {"description": "Bulk updated"}
        # One invalid object makes the whole bulk PATCH fail atomically (NetBox's validation-error test).
        cls.bulk_update_invalid_data = {"name": ""}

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
        # One invalid object makes the whole bulk PATCH fail atomically (NetBox's validation-error test).
        cls.bulk_update_invalid_data = {"name": ""}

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


class DNSFindingAPITest(
    PluginAPIMixin,
    APIViewTestCases.GetObjectViewTestCase,
    APIViewTestCases.ListObjectsViewTestCase,
    APIViewTestCases.UpdateObjectViewTestCase,
    APIViewTestCases.DeleteObjectViewTestCase,
    APIViewTestCases.GraphQLTestCase,
):
    """Findings are created by the sync engine: no POST; PATCH/PUT change the workflow fields only."""

    model = DNSFinding
    graphql_base_name = "dns_finding"
    brief_fields = ["display", "id", "kind", "severity", "status", "url"]
    validation_excluded_fields = ["first_seen", "last_seen", "view"]

    @classmethod
    def setUpTestData(cls) -> None:
        # A finding is visible together with its target, so every finding points at a zone (see setUp).
        zone = make_zone(name="findings.example.com.")
        for n in (1, 2, 3):
            make_finding(
                kind="stale_record",
                fingerprint=f"fp-{n}",
                object_type=ContentType.objects.get_for_model(DNSZone),
                object_id=zone.pk,
            )
        cls.update_data = {"status": "acknowledged", "ack_comment": "known"}
        cls.bulk_update_data = {"ack_comment": "Bulk updated"}
        # One invalid object makes the whole bulk PATCH fail atomically (NetBox's validation-error test).
        cls.bulk_update_invalid_data = {"disposition": "no-such-disposition"}

    def setUp(self) -> None:
        super().setUp()
        self.add_permissions(f"{APP}.view_dnszone")

    def test_post_is_not_allowed(self) -> None:
        self.add_permissions(f"{APP}.add_dnsfinding", f"{APP}.view_dnsfinding")
        data = {"kind": "forged", "fingerprint": "forged", "first_seen": "2026-01-15T12:00:00Z"}
        response = self.client.post(self._get_list_url(), data, format="json", **self.header)
        self.assertHttpStatus(response, status.HTTP_405_METHOD_NOT_ALLOWED)
        self.assertFalse(DNSFinding.objects.filter(kind="forged").exists())

    def test_detected_fields_are_read_only(self) -> None:
        self.add_permissions(f"{APP}.change_dnsfinding", f"{APP}.view_dnsfinding")
        finding = DNSFinding.objects.first()
        target = ObjectType.objects.get_for_model(User)
        data = {
            "kind": "forged",
            "fingerprint": "forged",
            "severity": "critical",
            "details": {"x": 1},
            "object_type": f"{target.app_label}.{target.model}",
            "object_id": self.user.pk,
            "status": "resolved",
        }
        response = self.client.patch(self._get_detail_url(finding), data, format="json", **self.header)
        self.assertHttpStatus(response, status.HTTP_200_OK)
        finding.refresh_from_db()
        self.assertEqual((finding.kind, finding.severity, finding.details), ("stale_record", "info", {}))
        self.assertNotEqual(finding.fingerprint, "forged")
        self.assertEqual(finding.object_type_id, ContentType.objects.get_for_model(DNSZone).pk)
        self.assertNotEqual(finding.object_id, self.user.pk)
        self.assertEqual(finding.status, "resolved")


class DNSFindingObjectVisibilityTest(APITestCase):
    """A finding is listed only to users who may view the object it is about (F5, Gate 7 H1)."""

    @classmethod
    def setUpTestData(cls) -> None:
        cls.record = make_record(make_rrset(make_zone(name="example.com."), "www.example.com."), "192.0.2.10")
        cls.finding = make_finding(object_type=ContentType.objects.get_for_model(DNSRecord), object_id=cls.record.pk)
        cls.url = reverse(f"plugins-api:{APP}-api:dnsfinding-detail", kwargs={"pk": cls.finding.pk})

    def test_finding_is_hidden_without_view_permission_on_the_object(self) -> None:
        self.add_permissions(f"{APP}.view_dnsfinding")
        response = self.client.get(self.url, **self.header)
        self.assertHttpStatus(response, status.HTTP_404_NOT_FOUND)
        self.assertNotIn("192.0.2.10", json.dumps(response.data, default=str))

    def test_object_is_shown_with_view_permission_on_it(self) -> None:
        self.add_permissions(f"{APP}.view_dnsfinding", f"{APP}.view_dnsrecord", f"{APP}.view_dnsrrset")
        response = self.client.get(self.url, **self.header)
        self.assertEqual(response.data["object"]["id"], self.record.pk)

    def test_finding_is_hidden_when_the_constraint_excludes_the_object(self) -> None:
        self.add_permissions(f"{APP}.view_dnsfinding", f"{APP}.view_dnsrrset")
        perm = ObjectPermission(name="other", actions=["view"], constraints={"rdata_text": "198.51.100.1"})
        perm.save()
        perm.users.add(self.user)
        perm.object_types.add(ObjectType.objects.get_for_model(DNSRecord))
        self.assertHttpStatus(self.client.get(self.url, **self.header), status.HTTP_404_NOT_FOUND)


class DNSFindingObjectUITest(APITestCase):
    """The UI list, detail page and export show a finding only to users who may view its target."""

    @classmethod
    def setUpTestData(cls) -> None:
        cls.record = make_record(make_rrset(make_zone(name="example.com."), "www.example.com."), "192.0.2.10")
        cls.finding = make_finding(object_type=ContentType.objects.get_for_model(DNSRecord), object_id=cls.record.pk)

    def _pages(self) -> dict[str, str]:
        self.client.force_login(self.user)
        list_url = reverse(f"plugins:{APP}:dnsfinding_list")
        export = self.client.get(list_url + "?export=table")
        return {
            "list": self.client.get(list_url).content.decode(),
            "detail": self.client.get(self.finding.get_absolute_url()).content.decode(),
            "export": export.content.decode(),
        }

    def test_hidden_without_view_permission_on_the_target(self) -> None:
        self.add_permissions(f"{APP}.view_dnsfinding")
        for name, content in self._pages().items():
            with self.subTest(page=name):
                self.assertNotIn("192.0.2.10", content)
                self.assertNotIn("www.example.com.", content)
        self.assertEqual(self.client.get(self.finding.get_absolute_url()).status_code, 404)

    def test_shown_with_view_permission_on_the_target(self) -> None:
        self.add_permissions(f"{APP}.view_dnsfinding", f"{APP}.view_dnsrecord", f"{APP}.view_dnsrrset")
        for name, content in self._pages().items():
            with self.subTest(page=name):
                self.assertIn("192.0.2.10", content)


class FindingObjectTypeValidationTest(TestCase):
    def test_model_accepts_plugin_and_ipam_targets_only(self) -> None:
        record = make_record()
        ok = DNSFinding(
            kind="k",
            fingerprint="a",
            first_seen=NOW,
            last_seen=NOW,
            object_type=ContentType.objects.get_for_model(DNSRecord),
            object_id=record.pk,
        )
        ok.full_clean()
        for model, object_id in ((User, 1), (Token, 1)):
            with self.subTest(model=model.__name__):
                bad = DNSFinding(
                    kind="k",
                    fingerprint="b",
                    first_seen=NOW,
                    last_seen=NOW,
                    object_type=ContentType.objects.get_for_model(model),
                    object_id=object_id,
                )
                with self.assertRaises(ValidationError) as ctx:
                    bad.full_clean()
                self.assertIn("object_type", ctx.exception.message_dict)

    def test_missing_object_is_rejected_for_a_new_finding(self) -> None:
        bad = DNSFinding(
            kind="k",
            fingerprint="c",
            first_seen=NOW,
            last_seen=NOW,
            object_type=ContentType.objects.get_for_model(DNSRecord),
            object_id=999999,
        )
        with self.assertRaises(ValidationError) as ctx:
            bad.full_clean()
        self.assertIn("object_id", ctx.exception.message_dict)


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


BOTH = ("dnsrecord", "dnsrrset")


def _read_only(model: type, brief: list[str], linked: tuple[str, ...] | None = None) -> type:
    return type(
        f"{model.__name__}APITest",
        ((LinkedViewPermissionsMixin,) if linked else ())
        + (InventoryAPIMixin, APIViewTestCases.GetObjectViewTestCase, APIViewTestCases.ListObjectsViewTestCase),
        {
            "model": model,
            "brief_fields": brief,
            "__module__": __name__,
            **({"linked_view_models": linked} if linked else {}),
        },
    )


SyncRunAPITest = _read_only(SyncRun, ["display", "id", "source", "started", "status", "url"])
SourceZoneStateAPITest = _read_only(SourceZoneState, ["display", "id", "source", "url", "zone"])
DNSRRsetAPITest = _read_only(DNSRRset, ["display", "fqdn", "id", "rrtype", "rrtype_name", "url"])
DNSRecordAPITest = _read_only(DNSRecord, ["display", "id", "rdata_text", "rrset", "state", "url"], linked=("dnsrrset",))
DNSRecordSightingAPITest = _read_only(
    DNSRecordSighting, ["display", "id", "record", "scope", "server", "source", "url"], linked=BOTH
)
IPAssociationAPITest = _read_only(IPAssociation, ["address", "display", "id", "state", "url"], linked=BOTH)
DNSRecordChangeAPITest = _read_only(
    DNSRecordChange, ["action", "at", "display", "fqdn", "id", "rrset", "url"], linked=BOTH
)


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
