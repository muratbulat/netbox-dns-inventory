"""Derived inventory rows follow the visibility of the records they expose (A15), exports are formula-safe (A14)
and GraphQL display names are built from a row's own columns (F16)."""

import csv
import io
import json
from typing import Any

from core.models import ObjectType
from django.test import override_settings
from django.urls import reverse
from users.models import ObjectPermission
from utilities.testing import APITestCase

from netbox_dns_inventory.exports import neutralize
from netbox_dns_inventory.models import (
    DNSRecord,
    DNSRecordChange,
    DNSRecordSighting,
    DNSRRset,
    DNSSource,
    DNSZone,
    IPAssociation,
    SourceZoneState,
    SyncRun,
)

from .helpers import (
    make_association,
    make_change,
    make_record,
    make_rrset,
    make_run,
    make_sighting,
    make_source,
    make_state,
    make_zone,
)

APP = "netbox_dns_inventory"
VISIBLE_DATA, HIDDEN_DATA = "192.0.2.10", "198.51.100.20"
VISIBLE_NAME, HIDDEN_NAME = "www.example.com.", "secret.example.net."
DERIVED = ("dnsrecordsighting", "ipassociation", "dnsrecordchange")


def grant(user: Any, model: type, constraints: dict[str, Any] | None = None, name: str = "grant") -> None:
    perm = ObjectPermission(name=f"{name} {model.__name__}", actions=["view"], constraints=constraints)
    perm.save()
    perm.users.add(user)
    perm.object_types.add(ObjectType.objects.get_for_model(model))


class DerivedVisibilityTest(APITestCase):
    """A user who may view sightings, associations and changes sees only those of records they may view."""

    @classmethod
    def setUpTestData(cls) -> None:
        source = make_source(name="visibility-source")
        run = make_run(source)
        cls.visible_rrset = make_rrset(make_zone(name="example.com."), VISIBLE_NAME)
        cls.hidden_rrset = make_rrset(make_zone(name="example.net."), HIDDEN_NAME)
        cls.visible = make_record(cls.visible_rrset, VISIBLE_DATA, address=VISIBLE_DATA)
        cls.hidden = make_record(cls.hidden_rrset, HIDDEN_DATA, address=HIDDEN_DATA)
        for record in (cls.visible, cls.hidden):
            make_sighting(record, source, run)
            make_association(record, address=str(record.address))
            make_change(
                record.rrset, record=record, before={"rdata": record.rdata_text}, after=None, fqdn=record.rrset.fqdn
            )
        # A change whose record and record set are gone has no link left to check.
        cls.orphan = make_change(None, fqdn="orphan.example.org.")
        DNSRecordChange.objects.filter(pk=cls.orphan.pk).update(rrset=None, record=None)

    def setUp(self) -> None:
        super().setUp()
        for model in (DNSRecordSighting, IPAssociation, DNSRecordChange):
            grant(self.user, model)
        grant(self.user, DNSRRset)

    def constrain_records(self) -> None:
        grant(self.user, DNSRecord, {"rdata_text": VISIBLE_DATA})

    def _rest(self, name: str) -> Any:
        return self.client.get(reverse(f"plugins-api:{APP}-api:{name}-list"), **self.header)

    def _rest_search(self, name: str, term: str) -> int:
        response = self.client.get(reverse(f"plugins-api:{APP}-api:{name}-list"), {"q": term}, **self.header)
        return int(response.data["count"])

    def _ui(self, name: str, query: str = "") -> Any:
        self.client.force_login(self.user)
        return self.client.get(reverse(f"plugins:{APP}:{name}_list") + query)

    def assertNothingHidden(self, content: str) -> None:
        for secret in (HIDDEN_DATA, HIDDEN_NAME, HIDDEN_NAME.rstrip(".")):
            self.assertNotIn(secret, content)

    def test_no_view_on_records_hides_every_derived_row(self) -> None:
        for name in DERIVED:
            with self.subTest(name=name):
                self.assertEqual(self._rest(name).data["count"], 0)
                self.assertEqual(self._ui(name).status_code, 200)
                self.assertNothingHidden(self._ui(name).content.decode())
                self.assertNotContains(self._ui(name), VISIBLE_DATA)

    def test_rest_list_and_detail(self) -> None:
        self.constrain_records()
        for name, expected in (("dnsrecordsighting", 1), ("ipassociation", 1), ("dnsrecordchange", 1)):
            with self.subTest(name=name):
                response = self._rest(name)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.data["count"], expected)
                self.assertNothingHidden(json.dumps(response.data, default=str))
        hidden = DNSRecordSighting.objects.get(record=self.hidden)
        url = reverse(f"plugins-api:{APP}-api:dnsrecordsighting-detail", kwargs={"pk": hidden.pk})
        self.assertEqual(self.client.get(url, **self.header).status_code, 404)

    def test_ui_list_detail_and_search(self) -> None:
        self.constrain_records()
        for name in DERIVED:
            with self.subTest(name=name):
                response = self._ui(name)
                self.assertEqual(response.status_code, 200)
                self.assertNothingHidden(response.content.decode())
                # Searching for hidden data finds nothing, even through the record fields.
                self.client.force_login(self.user)
                probe = self.client.get(
                    reverse(f"plugins:{APP}:{name}_list") + "?q=secret", HTTP_HX_REQUEST="true"
                )  # the table only: the full page echoes the query in the search box
                self.assertNothingHidden(probe.content.decode())
                self.assertEqual(self._rest_search(name, HIDDEN_DATA), 0)
        sighting = DNSRecordSighting.objects.get(record=self.hidden)
        self.assertEqual(self.client.get(sighting.get_absolute_url()).status_code, 404)
        change = DNSRecordChange.objects.get(record=self.hidden)
        self.assertEqual(self.client.get(change.get_absolute_url()).status_code, 404)
        visible = DNSRecordSighting.objects.get(record=self.visible)
        self.assertEqual(self.client.get(visible.get_absolute_url()).status_code, 200)

    def test_export(self) -> None:
        self.constrain_records()
        for name in DERIVED:
            with self.subTest(name=name):
                response = self._ui(name, "?export=table")
                self.assertEqual(response.status_code, 200)
                content = (
                    b"".join(response.streaming_content).decode() if response.streaming else response.content.decode()
                )
                self.assertNothingHidden(content)
                self.assertTrue(VISIBLE_DATA in content or VISIBLE_NAME in content)

    @override_settings(LOGIN_REQUIRED=True)
    def test_graphql(self) -> None:
        self.constrain_records()
        query = """{
          dns_record_sighting_list { id record { rdata_text } }
          dns_ip_association_list { id address record { rdata_text } }
          dns_record_change_list { id fqdn before after rrset { fqdn } }
        }"""
        response = self.client.post(reverse("graphql"), data={"query": query}, format="json", **self.header)
        data = json.loads(response.content)
        self.assertNotIn("errors", data)
        self.assertEqual(len(data["data"]["dns_record_sighting_list"]), 1)
        self.assertEqual(len(data["data"]["dns_ip_association_list"]), 1)
        self.assertEqual(len(data["data"]["dns_record_change_list"]), 1)
        self.assertNothingHidden(json.dumps(data))

    def test_constraint_on_record_sets_hides_their_records_too(self) -> None:
        grant(self.user, DNSRecord)  # unconstrained on records, but the record sets are limited
        ObjectPermission.objects.filter(name__startswith="grant DNSRRset").delete()
        grant(self.user, DNSRRset, {"fqdn": VISIBLE_NAME})
        self.assertEqual(self._rest("dnsrecordsighting").data["count"], 1)
        self.assertEqual(self._rest("dnsrecord").data["count"], 1)
        self.assertNothingHidden(json.dumps(self._rest("dnsrecordchange").data, default=str))

    def test_unlinked_rows_are_visible_with_an_unconstrained_view_on_records(self) -> None:
        grant(self.user, DNSRecord)
        response = self._rest("dnsrecordchange")
        self.assertEqual(response.data["count"], 3)  # nothing to check against: the orphan stays visible

    def test_unlinked_rows_are_hidden_from_a_constrained_view_on_records(self) -> None:
        self.constrain_records()
        response = self._rest("dnsrecordchange")
        self.assertEqual(response.data["count"], 1)
        self.assertNotIn("orphan.example.org.", json.dumps(response.data, default=str))


class ExportFormulaTest(APITestCase):
    """A TXT or WINS value that starts like a formula is neutralized in table exports (A14)."""

    PAYLOAD = "=cmd|' /C calc'!A0"

    @classmethod
    def setUpTestData(cls) -> None:
        zone = make_zone(name="example.com.")
        txt = make_rrset(zone, "txt.example.com.", 16)
        wins = make_rrset(zone, "wins.example.com.", 65282)
        cls.txt = make_record(txt, cls.PAYLOAD)
        cls.wins = make_record(wins, "+" + cls.PAYLOAD)
        make_source(name="@evil", provider="axfr")
        make_source(name="-1+1", provider="axfr")

    def setUp(self) -> None:
        super().setUp()
        for model in (DNSRecord, DNSRRset, DNSSource):
            grant(self.user, model)
        self.client.force_login(self.user)

    def _cells(self, name: str, streaming: bool) -> list[str]:
        with override_settings(STREAMING_EXPORTS=streaming):
            response = self.client.get(reverse(f"plugins:{APP}:{name}_list") + "?export=table")
        self.assertEqual(response.status_code, 200)
        content = b"".join(response.streaming_content).decode() if response.streaming else response.content.decode()
        return [cell for row in csv.reader(io.StringIO(content)) for cell in row]

    def test_records_export_is_neutralized(self) -> None:
        for streaming in (False, True):
            with self.subTest(streaming=streaming):
                cells = self._cells("dnsrecord", streaming)
                self.assertIn("'" + self.PAYLOAD, cells)
                self.assertIn("'+" + self.PAYLOAD, cells)
                self.assertFalse([cell for cell in cells if cell.startswith(("=", "+", "-", "@", "\t", "\r"))])

    def test_configuration_export_is_neutralized(self) -> None:
        for streaming in (False, True):
            with self.subTest(streaming=streaming):
                cells = self._cells("dnssource", streaming)
                self.assertIn("'@evil", cells)
                self.assertIn("'-1+1", cells)

    def test_neutralize(self) -> None:
        for value in ("=1", "+1", "-1", "@a", "\tx", "\rx"):
            self.assertEqual(neutralize(value), f"'{value}")
        untouched: list[Any] = ["a=1", "", "'=1", None, 5]
        for value in untouched:
            self.assertEqual(neutralize(value), value)


@override_settings(LOGIN_REQUIRED=True)
class GraphQLDisplayTest(APITestCase):
    """``display`` does not name a related object that the user may not view (F16)."""

    @classmethod
    def setUpTestData(cls) -> None:
        cls.source = make_source(name="private-source-name", provider="axfr")
        cls.zone = make_zone(name="private-zone-name.example.com.")
        cls.sync_run = make_run(cls.source)
        cls.state = make_state(cls.source, cls.zone)

    def _query(self, query: str) -> dict[str, Any]:
        response = self.client.post(reverse("graphql"), data={"query": query}, format="json", **self.header)
        data: dict[str, Any] = json.loads(response.content)
        return data

    def test_display_of_run_and_state_does_not_leak_parents(self) -> None:
        grant(self.user, SyncRun)
        grant(self.user, SourceZoneState)
        data = self._query("{ dns_sync_run_list { display } dns_source_zone_state_list { display } }")
        self.assertNotIn("errors", data)
        self.assertEqual(len(data["data"]["dns_sync_run_list"]), 1)
        self.assertEqual(len(data["data"]["dns_source_zone_state_list"]), 1)
        text = json.dumps(data)
        self.assertNotIn("private-source-name", text)
        self.assertNotIn("private-zone-name", text)

    def test_parents_are_not_reachable_without_permission(self) -> None:
        grant(self.user, SyncRun)
        data = self._query("{ dns_sync_run_list { source { name } } }")
        self.assertNotIn("private-source-name", json.dumps(data))
        grant(self.user, DNSSource)
        grant(self.user, DNSZone)
        data = self._query("{ dns_sync_run_list { source { name } } }")
        self.assertIn("private-source-name", json.dumps(data))
