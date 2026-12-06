"""UI view tests: the full NetBox view test cases for configuration models, read-only checks for inventory."""

from typing import Any

from django.test import override_settings
from django.urls import NoReverseMatch, reverse
from extras.models import Tag
from ipam.models import VRF
from tenancy.models import Tenant
from users.models import ObjectPermission
from utilities.testing import TestCase, ViewTestCases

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


class PluginViewMixin:
    """Plugin URL names are namespaced ``plugins:<app>:<model>_<action>``."""

    model: Any

    def _get_base_url(self) -> str:
        return f"plugins:{APP}:{self.model._meta.model_name}_{{}}"


#
# Configuration models: the full set of view tests
#


class DNSViewTestCase(PluginViewMixin, ViewTestCases.PrimaryObjectViewTestCase):
    model = DNSView

    @classmethod
    def setUpTestData(cls) -> None:
        cls.vrf = VRF.objects.create(name="dmz-test")
        cls.tenant = Tenant.objects.create(name="Tenant A", slug="tenant-a")
        cls.env_tag = Tag.objects.create(name="dmz", slug="dmz")
        tags = (Tag.objects.create(name="Tag 1", slug="tag-1"), Tag.objects.create(name="Tag 2", slug="tag-2"))
        for name in ("view-1.internal.example", "view-2.internal.example", "view-3.internal.example"):
            make_view(name)
        cls.form_data = {
            "name": "view-4.internal.example",
            "kind": "external",
            "vrf": cls.vrf.pk,
            "tenant": cls.tenant.pk,
            "environment_tag": cls.env_tag.pk,
            "description": "Public answers",
            "tags": [t.pk for t in tags],
        }
        cls.csv_data = (
            "name,kind,description",
            "import-1.internal.example,internal,First",
            "import-2.internal.example,scope,Second",
            "import-3.internal.example,instance,Third",
        )
        cls.csv_update_data = (
            "id,description",
            f"{DNSView.objects.get(name='view-1.internal.example').pk},Updated 1",
            f"{DNSView.objects.get(name='view-2.internal.example').pk},Updated 2",
        )
        cls.bulk_edit_data = {"kind": "scope", "description": "Bulk edited"}


class ZoneGroupTestCase(PluginViewMixin, ViewTestCases.OrganizationalObjectViewTestCase):
    model = ZoneGroup

    @classmethod
    def setUpTestData(cls) -> None:
        for name in ("group-1", "group-2", "group-3"):
            make_group(name)
        cls.form_data = {"name": "group-4", "slug": "group-4", "description": "Replicated copies"}
        cls.csv_data = (
            "name,slug,description",
            "import-1,import-1,First",
            "import-2,import-2,Second",
            "import-3,import-3,Third",
        )
        cls.csv_update_data = (
            "id,description",
            f"{ZoneGroup.objects.get(name='group-1').pk},Updated 1",
            f"{ZoneGroup.objects.get(name='group-2').pk},Updated 2",
        )
        cls.bulk_edit_data = {"description": "Bulk edited"}


class DNSSourceTestCase(PluginViewMixin, ViewTestCases.PrimaryObjectViewTestCase):
    model = DNSSource

    @classmethod
    def setUpTestData(cls) -> None:
        cls.view = make_view("internal.example")
        cls.other_view = make_view("external.example")
        cls.group = make_group("ad-forest")
        cls.vrf = VRF.objects.create(name="dmz-test")
        tags = (Tag.objects.create(name="Tag 1", slug="tag-1"), Tag.objects.create(name="Tag 2", slug="tag-2"))
        for name in ("dns1", "dns2", "dns3"):
            make_source(cls.view, name, provider="windows")
        cls.form_data = {
            "name": "dns4",
            "provider": "windows",
            "view": cls.view.pk,
            "zone_group": cls.group.pk,
            "config": '{"servers": ["dns4.internal.example"]}',
            "secret_ref": "env:DNSINV_DNS4_CREDENTIAL",
            "vrf": cls.vrf.pk,
            "enabled": True,
            "sync_interval": 60,
            "priority": 50,
            "stale_after": 12,
            "description": "Fourth source",
            "tags": [t.pk for t in tags],
        }
        cls.csv_data = (
            "name,provider,view,secret_ref,enabled",
            "import-1,windows,internal.example,env:DNSINV_IMPORT_ONE,true",
            "import-2,axfr,external.example,env:DNSINV_IMPORT_TWO,false",
            "import-3,windows,internal.example,,true",
        )
        cls.csv_update_data = (
            "id,description,priority",
            f"{DNSSource.objects.get(name='dns1').pk},Updated 1,11",
            f"{DNSSource.objects.get(name='dns2').pk},Updated 2,12",
        )
        cls.bulk_edit_data = {"description": "Bulk edited", "priority": 7, "enabled": False, "view": cls.other_view.pk}

    def test_secret_in_form_is_rejected(self) -> None:
        self.add_permissions(f"{APP}.add_dnssource", f"{APP}.view_dnssource")
        data = dict(self.form_data, name="leaky", secret_ref="hunter2")  # noqa: S106
        response = self.client.post(reverse(f"plugins:{APP}:dnssource_add"), data)
        self.assertEqual(response.status_code, 200)
        self.assertFalse(DNSSource.objects.filter(name="leaky").exists())

    def test_secret_in_config_is_rejected(self) -> None:
        self.add_permissions(f"{APP}.add_dnssource", f"{APP}.view_dnssource")
        data = dict(self.form_data, name="leaky", config='{"password": "x"}')
        response = self.client.post(reverse(f"plugins:{APP}:dnssource_add"), data)
        self.assertEqual(response.status_code, 200)
        self.assertFalse(DNSSource.objects.filter(name="leaky").exists())


class DNSZoneTestCase(PluginViewMixin, ViewTestCases.PrimaryObjectViewTestCase):
    model = DNSZone

    @classmethod
    def setUpTestData(cls) -> None:
        cls.view = make_view("internal.example")
        cls.other_view = make_view("external.example")
        cls.group = make_group("ad-forest")
        tags = (Tag.objects.create(name="Tag 1", slug="tag-1"), Tag.objects.create(name="Tag 2", slug="tag-2"))
        for name in ("example.com.", "example.net.", "example.org."):
            make_zone(cls.view, name)
        cls.form_data = {
            "view": cls.view.pk,
            "name": "zone4.example.com.",
            "kind": "secondary",
            "group": cls.group.pk,
            "is_reverse": False,
            "dnssec_signed": True,
            "tags": [t.pk for t in tags],
        }
        cls.csv_data = (
            "view,name,kind,is_reverse",
            "internal.example,import-1.example.com.,primary,false",
            "internal.example,2.0.192.in-addr.arpa.,primary,true",
            "external.example,import-3.example.com.,stub,false",
        )
        cls.csv_update_data = (
            "id,kind,dnssec_signed",
            f"{DNSZone.objects.get(name='example.com.').pk},secondary,true",
            f"{DNSZone.objects.get(name='example.net.').pk},forwarder,true",
        )
        cls.bulk_edit_data = {"kind": "stub", "dnssec_signed": True, "group": cls.group.pk}

    def test_duplicate_zone_name_in_view_is_rejected(self) -> None:
        self.add_permissions(f"{APP}.add_dnszone", f"{APP}.view_dnszone")
        data = dict(self.form_data, name="EXAMPLE.com.")
        response = self.client.post(reverse(f"plugins:{APP}:dnszone_add"), data)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(DNSZone.objects.filter(name_ci="example.com.").count(), 1)

    def test_relative_name_is_rejected(self) -> None:
        self.add_permissions(f"{APP}.add_dnszone", f"{APP}.view_dnszone")
        response = self.client.post(reverse(f"plugins:{APP}:dnszone_add"), dict(self.form_data, name="example.io"))
        self.assertEqual(response.status_code, 200)
        self.assertFalse(DNSZone.objects.filter(name_ci="example.io").exists())


class DNSFindingTestCase(PluginViewMixin, ViewTestCases.PrimaryObjectViewTestCase):
    model = DNSFinding
    validation_excluded_fields = ("first_seen", "last_seen", "suppressed_until")

    @classmethod
    def setUpTestData(cls) -> None:
        cls.view = make_view("internal.example")
        tags = (Tag.objects.create(name="Tag 1", slug="tag-1"), Tag.objects.create(name="Tag 2", slug="tag-2"))
        for index in range(3):
            make_finding(kind="stale_record", fingerprint=f"fp-{index}", view=cls.view)
        cls.form_data = {
            "kind": "dangling_cname",
            "reason_code": "target_missing",
            "severity": "high",
            "score": 80,
            "view": cls.view.pk,
            "fingerprint": "fp-new",
            "status": "open",
            "first_seen": "2026-01-15 12:00:00",
            "last_seen": "2026-01-15 12:00:00",
            "ack_comment": "",
            "tags": [t.pk for t in tags],
        }
        cls.csv_data = (
            "kind,fingerprint,severity,status,first_seen,last_seen",
            "orphan_ptr,csv-1,low,open,2026-01-15 12:00:00,2026-01-15 12:00:00",
            "orphan_ptr,csv-2,medium,open,2026-01-15 12:00:00,2026-01-15 12:00:00",
            "orphan_ptr,csv-3,info,resolved,2026-01-15 12:00:00,2026-01-15 12:00:00",
        )
        cls.csv_update_data = (
            "id,status,ack_comment",
            f"{DNSFinding.objects.get(fingerprint='fp-0').pk},acknowledged,known",
            f"{DNSFinding.objects.get(fingerprint='fp-1').pk},suppressed,planned",
        )
        cls.bulk_edit_data = {"status": "acknowledged", "severity": "low", "ack_comment": "Bulk edited"}


#
# Inventory models: list and detail only
#


def _inventory_instances() -> dict[type, list[Any]]:
    """Build three objects per inventory model."""
    source = make_source(name="inventory-source")
    run = make_run(source)
    zone = make_zone(name="inventory.example.com.")
    rrset = make_rrset(zone, "www.inventory.example.com.")
    records = [make_record(rrset, f"192.0.2.{n}", address=f"192.0.2.{n}") for n in (1, 2, 3)]
    return {
        SyncRun: [run, make_run(source), make_run(source)],
        SourceZoneState: [make_state(source, make_zone(name=f"state{n}.example.org.")) for n in range(3)],
        DNSRRset: [rrset, make_rrset(zone, "a.inventory.example.com."), make_rrset(zone, "b.inventory.example.com.")],
        DNSRecord: records,
        DNSRecordSighting: [make_sighting(record, source, run) for record in records],
        IPAssociation: [make_association(record, address=f"192.0.2.{n}") for n, record in enumerate(records, 1)],
        DNSRecordChange: [make_change(rrset) for _ in range(3)],
    }


class InventoryViewTestCaseMixin(PluginViewMixin):
    """Read-only views: list and detail work; there is no way to add, edit or delete."""

    @classmethod
    def setUpTestData(cls) -> None:
        _inventory_instances()

    def test_no_write_urls_exist(self) -> None:
        name = self.model._meta.model_name
        for action in ("add", "edit", "delete", "bulk_import", "bulk_edit", "bulk_delete"):
            with self.subTest(action=action), self.assertRaises(NoReverseMatch):
                reverse(f"plugins:{APP}:{name}_{action}", kwargs={"pk": 1} if action in ("edit", "delete") else None)

    def test_list_has_no_write_buttons(self) -> None:
        self.add_permissions(f"{APP}.view_{self.model._meta.model_name}")
        self.user.is_superuser = True
        self.user.save()
        response = self.client.get(self._get_url("list"))
        self.assertEqual(response.status_code, 200)
        list_url = self._get_url("list")
        for suffix in ("add/", "import/", "edit/", "delete/"):
            self.assertNotContains(response, f"{list_url}{suffix}")

    def test_detail_has_no_write_buttons(self) -> None:
        self.user.is_superuser = True
        self.user.save()
        instance = self._get_queryset().first()
        response = self.client.get(instance.get_absolute_url())
        self.assertEqual(response.status_code, 200)
        for suffix in ("edit/", "delete/"):
            self.assertNotContains(response, f"{instance.get_absolute_url()}{suffix}")

    def test_post_to_list_is_not_allowed(self) -> None:
        self.add_permissions(f"{APP}.view_{self.model._meta.model_name}")
        response = self.client.post(self._get_url("list"), {"pk": [1], "_confirm": True})
        self.assertIn(response.status_code, (403, 405))
        self.assertEqual(self.model.objects.count(), 3)


class SyncRunViewTestCase(
    InventoryViewTestCaseMixin, ViewTestCases.GetObjectViewTestCase, ViewTestCases.ListObjectsViewTestCase
):
    model = SyncRun


class SourceZoneStateViewTestCase(
    InventoryViewTestCaseMixin, ViewTestCases.GetObjectViewTestCase, ViewTestCases.ListObjectsViewTestCase
):
    model = SourceZoneState


class DNSRRsetViewTestCase(
    InventoryViewTestCaseMixin, ViewTestCases.GetObjectViewTestCase, ViewTestCases.ListObjectsViewTestCase
):
    model = DNSRRset


class DNSRecordViewTestCase(
    InventoryViewTestCaseMixin, ViewTestCases.GetObjectViewTestCase, ViewTestCases.ListObjectsViewTestCase
):
    model = DNSRecord


class DNSRecordSightingViewTestCase(
    InventoryViewTestCaseMixin, ViewTestCases.GetObjectViewTestCase, ViewTestCases.ListObjectsViewTestCase
):
    model = DNSRecordSighting


class IPAssociationViewTestCase(
    InventoryViewTestCaseMixin, ViewTestCases.GetObjectViewTestCase, ViewTestCases.ListObjectsViewTestCase
):
    model = IPAssociation


class DNSRecordChangeViewTestCase(
    InventoryViewTestCaseMixin, ViewTestCases.GetObjectViewTestCase, ViewTestCases.ListObjectsViewTestCase
):
    model = DNSRecordChange


#
# Rendering of DNS data and plugin pages
#


class RenderingTest(TestCase):
    user_permissions = (
        f"{APP}.view_dnsrecord",
        f"{APP}.view_dnsrrset",
        f"{APP}.view_dnsrecordsighting",
        f"{APP}.view_dnsrecordchange",
        f"{APP}.view_ipassociation",
        f"{APP}.view_dnszone",
        f"{APP}.view_dnsview",
        f"{APP}.view_dnssource",
        f"{APP}.view_syncrun",
    )
    PAYLOAD = '<script>alert("x")</script>'

    @classmethod
    def setUpTestData(cls) -> None:
        zone = make_zone(name="example.com.")
        cls.rrset = make_rrset(zone, "txt.example.com.", 16)
        cls.record = make_record(
            cls.rrset, cls.PAYLOAD, provider_meta={"note": cls.PAYLOAD}, target_ci=cls.PAYLOAD.lower()
        )
        make_sighting(cls.record, server=cls.PAYLOAD)
        make_change(cls.rrset, record=cls.record, before={"v": cls.PAYLOAD}, after={"v": "ok"}, server=cls.PAYLOAD)

    def assertEscaped(self, response: Any) -> None:
        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, "<script>alert")

    def test_record_pages_escape_dns_data(self) -> None:
        self.assertEscaped(self.client.get(self.record.get_absolute_url()))
        self.assertEscaped(self.client.get(reverse(f"plugins:{APP}:dnsrecord_list")))
        self.assertEscaped(self.client.get(f"{reverse(f'plugins:{APP}:dnsrecord_list')}?q=script"))

    def test_other_pages_escape_dns_data(self) -> None:
        self.assertEscaped(self.client.get(self.rrset.get_absolute_url()))
        self.assertEscaped(self.client.get(reverse(f"plugins:{APP}:dnsrecordsighting_list")))
        self.assertEscaped(self.client.get(reverse(f"plugins:{APP}:dnsrecordchange_list")))
        change = DNSRecordChange.objects.get()
        self.assertEscaped(self.client.get(change.get_absolute_url()))
        sighting = DNSRecordSighting.objects.get()
        self.assertEscaped(self.client.get(sighting.get_absolute_url()))

    def test_embedded_tables_render_on_detail_pages(self) -> None:
        # The record page embeds sightings, associations and changes through HTMX table requests.
        url = f"{reverse(f'plugins:{APP}:dnsrecordsighting_list')}?record_id={self.record.pk}"
        response = self.client.get(url, HTTP_HX_REQUEST="true")
        self.assertEqual(response.status_code, 200)

    def test_menu_entries_are_permission_gated(self) -> None:
        response = self.client.get(reverse(f"plugins:{APP}:home"))
        self.assertContains(response, reverse(f"plugins:{APP}:dnsrecord_list"))
        # No permission for findings: the entry is not offered.
        self.assertNotContains(response, reverse(f"plugins:{APP}:dnsfinding_list"))

    @override_settings(EXEMPT_VIEW_PERMISSIONS=[])
    def test_detail_of_every_inventory_model_renders(self) -> None:
        make_association(self.record)
        make_state()
        for obj in (
            self.rrset,
            self.record,
            DNSRecordSighting.objects.get(),
            DNSRecordChange.objects.get(),
            IPAssociation.objects.get(),
            SourceZoneState.objects.get(),
            SyncRun.objects.first(),
        ):
            if obj is None:
                continue
            with self.subTest(model=type(obj).__name__):
                self.user.is_superuser = True
                self.user.save()
                self.assertEqual(self.client.get(obj.get_absolute_url()).status_code, 200)

    def test_object_permission_on_unrelated_model_does_not_leak(self) -> None:
        ObjectPermission.objects.all().delete()
        self.assertEqual(self.client.get(self.record.get_absolute_url()).status_code, 403)
