"""GraphQL tests for the inventory models; configuration models are covered by the REST test cases."""

import json
from typing import Any

from core.models import ObjectType
from django.test import override_settings
from django.urls import reverse
from users.models import ObjectPermission
from utilities.testing import APITestCase, APIViewTestCases

from netbox_dns_inventory.graphql import types
from netbox_dns_inventory.models import (
    DNSRecord,
    DNSRecordChange,
    DNSRecordSighting,
    DNSRRset,
    IPAssociation,
    SourceZoneState,
    SyncRun,
)

from .helpers import (
    LinkedViewPermissionsMixin,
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


class InventoryGraphQLMixin:
    @classmethod
    def setUpTestData(cls) -> None:
        source = make_source(name="inventory-source")
        run = make_run(source)
        zone = make_zone(name="inventory.example.com.")
        rrset = make_rrset(zone, "www.inventory.example.com.")
        make_rrset(zone, "a.inventory.example.com.")
        records = [make_record(rrset, f"192.0.2.{n}", address=f"192.0.2.{n}") for n in (1, 2, 3)]
        for name in ("a.example.org.", "b.example.org.", "c.example.org."):
            make_state(source, make_zone(name=name))
        for record in records:
            make_sighting(record, source, run)
        for n, record in enumerate(records, 1):
            make_association(record, address=f"192.0.2.{n}")
        for _ in range(3):
            make_change(rrset)
        make_run(source)
        make_run(source)


def _case(model: type, type_class: type, base_name: str, linked: tuple[str, ...] | None = None) -> type:
    return type(
        f"{model.__name__}GraphQLTest",
        ((LinkedViewPermissionsMixin,) if linked else ()) + (InventoryGraphQLMixin, APIViewTestCases.GraphQLTestCase),
        {
            "model": model,
            "type_class": type_class,
            "graphql_base_name": base_name,
            "graphql_auto_filter_required": False,
            **({"linked_view_models": linked} if linked else {}),
            "__module__": __name__,
        },
    )


BOTH = ("dnsrecord", "dnsrrset")

SyncRunGraphQLTest = _case(SyncRun, types.SyncRunType, "dns_sync_run")
SourceZoneStateGraphQLTest = _case(SourceZoneState, types.SourceZoneStateType, "dns_source_zone_state")
DNSRRsetGraphQLTest = _case(DNSRRset, types.DNSRRsetType, "dns_rrset")
DNSRecordGraphQLTest = _case(DNSRecord, types.DNSRecordType, "dns_record", linked=("dnsrrset",))
DNSRecordSightingGraphQLTest = _case(DNSRecordSighting, types.DNSRecordSightingType, "dns_record_sighting", linked=BOTH)
IPAssociationGraphQLTest = _case(IPAssociation, types.IPAssociationType, "dns_ip_association", linked=BOTH)
DNSRecordChangeGraphQLTest = _case(DNSRecordChange, types.DNSRecordChangeType, "dns_record_change", linked=BOTH)


@override_settings(LOGIN_REQUIRED=True)
class GraphQLContentTest(APITestCase):
    @classmethod
    def setUpTestData(cls) -> None:
        zone = make_zone(name="example.com.")
        cls.rrset = make_rrset(zone, "www.example.com.")
        cls.record = make_record(cls.rrset, "192.0.2.10", address="192.0.2.10")

    def _grant_view_records(self) -> None:
        perm = ObjectPermission(name="view records", actions=["view"])
        perm.save()
        perm.users.add(self.user)
        perm.object_types.add(ObjectType.objects.get_for_model(DNSRecord), ObjectType.objects.get_for_model(DNSRRset))

    def _query(self, query: str) -> dict[str, Any]:
        response = self.client.post(reverse("graphql"), data={"query": query}, format="json", **self.header)
        self.assertEqual(response.status_code, 200)
        result: dict[str, Any] = json.loads(response.content)
        return result

    def test_digest_is_hex(self) -> None:
        self._grant_view_records()
        data = self._query("{ dns_record_list { rdata_digest rdata_text address } }")
        self.assertNotIn("errors", data)
        row = data["data"]["dns_record_list"][0]
        self.assertRegex(row["rdata_digest"], r"^[0-9a-f]{64}$")
        self.assertEqual(row["address"], "192.0.2.10")

    def test_filter_by_text(self) -> None:
        self._grant_view_records()
        data = self._query('{ dns_record_list(filters: {rdata_text: {contains: "192.0.2"}}) { id } }')
        self.assertEqual(len(data["data"]["dns_record_list"]), 1)
        data = self._query('{ dns_record_list(filters: {rdata_text: {contains: "198.51"}}) { id } }')
        self.assertEqual(data["data"]["dns_record_list"], [])
