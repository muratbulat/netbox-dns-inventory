"""Object permissions: a user without view_dnsrecord sees no records through any interface."""

import json
from typing import Any

from core.models import ObjectType
from django.test import override_settings
from django.urls import reverse
from users.models import ObjectPermission
from utilities.testing import TestCase

from netbox_dns_inventory.models import DNSRecord

from .helpers import make_record, make_rrset, make_zone

APP = "netbox_dns_inventory"
INVENTORY_MODELS = (
    "syncrun",
    "sourcezonestate",
    "dnsrrset",
    "dnsrecord",
    "dnsrecordsighting",
    "ipassociation",
    "dnsrecordchange",
)
CONFIG_MODELS = ("dnssource", "dnsview", "zonegroup", "dnszone", "dnsfinding")


class RecordVisibilityTest(TestCase):
    @classmethod
    def setUpTestData(cls) -> None:
        zone = make_zone(name="example.com.")
        cls.rrset = make_rrset(zone, "www.example.com.")
        cls.record = make_record(cls.rrset, "192.0.2.10", address="192.0.2.10")

    def _grant(self, name: str, **kwargs: Any) -> None:
        perm = ObjectPermission(name=name, actions=["view"], **kwargs)
        perm.save()
        perm.users.add(self.user)
        perm.object_types.add(ObjectType.objects.get_for_model(DNSRecord))
        # A record exposes its record set (FQDN), so a record is visible together with it.
        self.add_permissions("netbox_dns_inventory.view_dnsrrset")

    def test_list_denied_without_permission(self) -> None:
        self.assertEqual(self.client.get(reverse(f"plugins:{APP}:dnsrecord_list")).status_code, 403)

    def test_detail_denied_without_permission(self) -> None:
        self.assertEqual(self.client.get(self.record.get_absolute_url()).status_code, 403)

    def test_rest_denied_without_permission(self) -> None:
        response = self.client.get(reverse(f"plugins-api:{APP}-api:dnsrecord-list"), HTTP_ACCEPT="application/json")
        self.assertEqual(response.status_code, 403)

    def _graphql(self, query: str) -> dict[str, Any]:
        response = self.client.post(reverse("graphql"), data={"query": query}, content_type="application/json")
        self.assertEqual(response.status_code, 200)
        result: dict[str, Any] = json.loads(response.content)
        return result

    @override_settings(LOGIN_REQUIRED=True)
    def test_graphql_returns_no_records_without_permission(self) -> None:
        data = self._graphql("{ dns_record_list { id rdata_text } }")
        self.assertNotIn("errors", data)
        self.assertEqual(data["data"]["dns_record_list"], [])

    @override_settings(LOGIN_REQUIRED=True)
    def test_graphql_returns_records_with_permission(self) -> None:
        """Positive control for the test above: the same query returns the record once it may be viewed."""
        self._grant("all records")
        data = self._graphql("{ dns_record_list { id rdata_text } }")
        self.assertNotIn("errors", data)
        self.assertEqual([row["rdata_text"] for row in data["data"]["dns_record_list"]], ["192.0.2.10"])

    def test_constrained_permission_hides_other_records(self) -> None:
        self._grant("other only", constraints={"rdata_text": "198.51.100.1"})
        self.assertEqual(self.client.get(self.record.get_absolute_url()).status_code, 404)
        response = self.client.get(reverse(f"plugins:{APP}:dnsrecord_list"))
        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, "192.0.2.10")

    def test_permission_allows_list_and_detail(self) -> None:
        self._grant("all records")
        self.assertEqual(self.client.get(self.record.get_absolute_url()).status_code, 200)
        self.assertContains(self.client.get(reverse(f"plugins:{APP}:dnsrecord_list")), "192.0.2.10")


class ObjectPermissionTypesTest(TestCase):
    def _offered(self) -> set[str]:
        return set(ObjectType.objects.public().filter(app_label=APP).values_list("model", flat=True))

    def test_inventory_models_are_offered_as_object_types(self) -> None:
        offered = self._offered()
        for model in INVENTORY_MODELS:
            with self.subTest(model=model):
                self.assertIn(model, offered)

    def test_config_models_are_offered_as_object_types(self) -> None:
        offered = self._offered()
        for model in CONFIG_MODELS:
            with self.subTest(model=model):
                self.assertIn(model, offered)
