"""Findings copy the data of their target into ``details``; they are visible only with the target (A15, G7 H1)."""

import json
from typing import Any

from core.models import ObjectChange, ObjectType
from django.contrib.contenttypes.models import ContentType
from django.test import override_settings
from django.urls import reverse
from users.models import ObjectPermission
from utilities.testing import APITestCase

from netbox_dns_inventory.models import DNSFinding, DNSRecord, DNSRRset, DNSZone
from netbox_dns_inventory.reports.visibility import visible_findings

from .helpers import make_finding, make_record, make_rrset, make_zone

APP = "netbox_dns_inventory"
VISIBLE_DATA, HIDDEN_DATA = "192.0.2.10", "198.51.100.20"
VISIBLE_NAME, HIDDEN_NAME = "www.example.com.", "secret.example.net."
HIDDEN_ZONE = "example.net."
HIDDEN = (HIDDEN_DATA, HIDDEN_NAME, HIDDEN_NAME.rstrip("."), HIDDEN_ZONE.rstrip("."))


def grant(user: Any, model: type, actions: tuple[str, ...] = ("view",), constraints: Any = None) -> None:
    name = f"g {model.__name__} {'-'.join(actions)}"
    perm = ObjectPermission(name=name, actions=list(actions), constraints=constraints)
    perm.save()
    perm.users.add(user)
    perm.object_types.add(ObjectType.objects.get_for_model(model))


def make_target_finding(record: DNSRecord, fqdn: str, data: str, zone: str) -> DNSFinding:
    return make_finding(
        kind="unused_candidate",
        object_type=ContentType.objects.get_for_model(DNSRecord),
        object_id=record.pk,
        details={"fqdn": fqdn, "rdata": data, "addresses": [data], "zone": zone},
    )


class FindingVisibilityTest(APITestCase):
    @classmethod
    def setUpTestData(cls) -> None:
        cls.visible_record = make_record(make_rrset(make_zone(name="example.com."), VISIBLE_NAME), VISIBLE_DATA)
        cls.hidden_record = make_record(make_rrset(make_zone(name=HIDDEN_ZONE), HIDDEN_NAME), HIDDEN_DATA)
        cls.visible = make_target_finding(cls.visible_record, VISIBLE_NAME, VISIBLE_DATA, "example.com.")
        cls.hidden = make_target_finding(cls.hidden_record, HIDDEN_NAME, HIDDEN_DATA, HIDDEN_ZONE)

    def setUp(self) -> None:
        super().setUp()
        grant(self.user, DNSFinding, ("view", "change"))

    def constrain_to_zone(self) -> None:
        grant(self.user, DNSZone, constraints={"name": "example.com."})
        grant(self.user, DNSRRset, constraints={"zone__name": "example.com."})
        grant(self.user, DNSRecord, constraints={"rrset__zone__name": "example.com."})

    def grant_records(self) -> None:
        for model in (DNSZone, DNSRRset, DNSRecord):
            grant(self.user, model)

    def assertNothingHidden(self, content: str) -> None:
        for secret in HIDDEN:
            self.assertNotIn(secret, content)

    def _url(self, name: str, **kwargs: Any) -> str:
        return reverse(f"plugins-api:{APP}-api:dnsfinding-{name}", kwargs=kwargs or None)

    def _list(self, params: dict[str, Any] | None = None) -> Any:
        return self.client.get(self._url("list"), params or {}, **self.header)

    def _detail(self, finding: DNSFinding) -> Any:
        return self.client.get(self._url("detail", pk=finding.pk), **self.header)

    def _ui_list(self, query: str = "") -> Any:
        self.client.force_login(self.user)
        return self.client.get(reverse(f"plugins:{APP}:dnsfinding_list") + query)

    def _graphql(self, query: str, *, missing: bool = False) -> Any:
        response = self.client.post(reverse("graphql"), data={"query": query}, format="json", **self.header)
        data = json.loads(response.content)
        if missing:  # a detail query for a row the user may not view fails like a missing row, with no data
            self.assertIsNone(data["data"])
            self.assertNothingHidden(json.dumps(data))
        else:
            self.assertNotIn("errors", data)
        return data

    def test_queryset_restrict_is_the_single_gate(self) -> None:
        self.constrain_to_zone()
        self.assertEqual(list(DNSFinding.objects.restrict(self.user, "view")), [self.visible])
        self.assertEqual(list(DNSFinding.objects.restrict(self.user, "change")), [self.visible])
        self.assertEqual(list(visible_findings(DNSFinding.objects.all(), self.user)), [self.visible])

    def test_zone_constrained_rest(self) -> None:
        self.constrain_to_zone()
        response = self._list()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["count"], 1)
        self.assertNothingHidden(json.dumps(response.data, default=str))
        self.assertEqual(self._detail(self.visible).status_code, 200)
        self.assertEqual(self._detail(self.hidden).status_code, 404)

    def test_no_record_permission_rest(self) -> None:
        self.assertEqual(self._list().data["count"], 0)
        self.assertEqual(self._detail(self.visible).status_code, 404)
        self.assertEqual(self._detail(self.hidden).status_code, 404)

    def test_zone_constrained_ui(self) -> None:
        self.constrain_to_zone()
        response = self._ui_list()
        self.assertEqual(response.status_code, 200)
        self.assertNothingHidden(response.content.decode())
        self.assertEqual(self.client.get(self.hidden.get_absolute_url()).status_code, 404)
        detail = self.client.get(self.visible.get_absolute_url())
        self.assertEqual(detail.status_code, 200)
        self.assertNothingHidden(detail.content.decode())
        self.assertContains(detail, VISIBLE_NAME)

    def test_no_record_permission_ui(self) -> None:
        self.assertEqual(self._ui_list().status_code, 200)
        self.assertEqual(self.client.get(self.visible.get_absolute_url()).status_code, 404)
        self.assertEqual(self.client.get(self.hidden.get_absolute_url()).status_code, 404)

    def test_csv_export(self) -> None:
        self.constrain_to_zone()
        for query in ("?export", "?export=table"):
            with self.subTest(query=query):
                response = self._ui_list(query)
                self.assertEqual(response.status_code, 200)
                content = (
                    b"".join(response.streaming_content).decode() if response.streaming else response.content.decode()
                )
                self.assertNothingHidden(content)
                self.assertIn(VISIBLE_NAME, content)

    def test_search_and_filter(self) -> None:
        self.constrain_to_zone()
        for term in (HIDDEN_NAME, HIDDEN_DATA, self.hidden.fingerprint):
            self.assertEqual(self._list({"q": term}).data["count"], 0, term)
        self.assertEqual(self._list({"id": self.hidden.pk}).data["count"], 0)

    @override_settings(LOGIN_REQUIRED=True)
    def test_zone_constrained_graphql(self) -> None:
        self.constrain_to_zone()
        data = self._graphql("{ dns_finding_list { id details fingerprint } }")
        self.assertEqual([row["id"] for row in data["data"]["dns_finding_list"]], [str(self.visible.pk)])
        self.assertNothingHidden(json.dumps(data))
        self._graphql(f"{{ dns_finding(id: {self.hidden.pk}) {{ id details }} }}", missing=True)
        shown = self._graphql(
            f"{{ dns_finding(id: {self.visible.pk}) {{ id details object_type {{ app_label model }} }} }}"
        )
        self.assertEqual(shown["data"]["dns_finding"]["object_type"], {"app_label": APP, "model": "dnsrecord"})

    @override_settings(LOGIN_REQUIRED=True)
    def test_no_record_permission_graphql(self) -> None:
        data = self._graphql("{ dns_finding_list { id details } }")
        self.assertEqual(data["data"]["dns_finding_list"], [])
        self._graphql(f"{{ dns_finding(id: {self.visible.pk}) {{ id details }} }}", missing=True)

    def test_patch(self) -> None:
        self.constrain_to_zone()
        response = self.client.patch(
            self._url("detail", pk=self.hidden.pk), {"ack_comment": "x"}, format="json", **self.header
        )
        self.assertEqual(response.status_code, 404)
        self.assertNothingHidden(json.dumps(response.data, default=str))
        self.hidden.refresh_from_db()
        self.assertEqual(self.hidden.ack_comment, "")

    def test_no_record_permission_patch(self) -> None:
        response = self.client.patch(
            self._url("detail", pk=self.visible.pk), {"ack_comment": "x"}, format="json", **self.header
        )
        self.assertEqual(response.status_code, 404)

    def test_changelog_keeps_the_entry_without_details(self) -> None:
        self.constrain_to_zone()
        response = self.client.patch(
            self._url("detail", pk=self.visible.pk), {"ack_comment": "checked"}, format="json", **self.header
        )
        self.assertEqual(response.status_code, 200)
        change = ObjectChange.objects.get(
            changed_object_type=ObjectType.objects.get_for_model(DNSFinding), changed_object_id=self.visible.pk
        )
        for snapshot in (change.prechange_data, change.postchange_data):
            self.assertIsNotNone(snapshot)
            self.assertNotIn("details", snapshot)
            for value in (VISIBLE_NAME, VISIBLE_DATA, "example.com."):
                self.assertNotIn(value, json.dumps(snapshot))
        self.assertEqual(change.postchange_data["ack_comment"], "checked")
        self.assertEqual(change.prechange_data["ack_comment"], "")

    def test_fully_permitted_user_sees_everything(self) -> None:
        self.grant_records()
        response = self._list()
        self.assertEqual(response.data["count"], 2)
        content = json.dumps(response.data, default=str)
        for secret in (HIDDEN_DATA, HIDDEN_NAME):
            self.assertIn(secret, content)
        self.assertEqual(self._detail(self.hidden).status_code, 200)
        self.assertEqual(self._detail(self.hidden).data["details"]["fqdn"], HIDDEN_NAME)
        self.assertEqual(self._ui_list().status_code, 200)
        self.assertEqual(self.client.get(self.hidden.get_absolute_url()).status_code, 200)
        self.assertEqual(DNSFinding.objects.restrict(self.user, "view").count(), 2)
