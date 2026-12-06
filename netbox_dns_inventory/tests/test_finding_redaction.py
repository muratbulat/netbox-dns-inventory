"""Findings name other objects than their target in ``details``; they are redacted per user (Gate 7 N1, N2, N4)."""

import json
from typing import Any

from core.models import ObjectChange, ObjectType
from dcim.models import Device
from django.contrib.contenttypes.models import ContentType
from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from ipam.models import IPAddress, Prefix
from utilities.testing import APITestCase

from netbox_dns_inventory.models import (
    DNSFinding,
    DNSRecord,
    DNSRRset,
    DNSSource,
    DNSView,
    DNSZone,
    LoadBalancer,
    LoadBalancerVIP,
)
from netbox_dns_inventory.reports import codes
from netbox_dns_inventory.reports.export import finding_rows, why_lines
from netbox_dns_inventory.reports.visibility import HIDDEN_COUNT, details_for_user, visible_findings

from .correlation.base import CorrelationFixtures
from .helpers import make_finding, make_record, make_rrset, make_source, make_view, make_zone
from .test_finding_visibility import grant

APP = "netbox_dns_inventory"
HIDDEN_NAME = "secret.example.net."
HIDDEN_PTR = "ptr-hidden.example.com."
HIDDEN_HOST = "hidden-host.example.org"
SECRETS = (HIDDEN_NAME, HIDDEN_PTR, HIDDEN_HOST)


class RedactionFixture(CorrelationFixtures, APITestCase):
    @classmethod
    def setUpTestData(cls) -> None:
        cls.dns_view = make_view("view.internal.example")
        fwd = make_zone(cls.dns_view, "example.com.")
        other = make_zone(cls.dns_view, "example.net.")
        rev = make_zone(cls.dns_view, "2.0.192.in-addr.arpa.")
        rev2 = make_zone(cls.dns_view, "3.0.192.in-addr.arpa.")
        cls.www = make_record(make_rrset(fwd, "www.example.com."), "192.0.2.10", address="192.0.2.10")
        make_record(make_rrset(fwd, "db.example.com."), "192.0.2.10", address="192.0.2.10")
        make_record(make_rrset(other, HIDDEN_NAME), "192.0.2.10", address="192.0.2.10")
        make_record(
            make_rrset(rev, "10.2.0.192.in-addr.arpa.", 12), "ptr-visible.example.com.",
            address="192.0.2.10", target_ci="ptr-visible.example.com.",
        )  # fmt: skip
        make_record(
            make_rrset(rev2, "10.3.0.192.in-addr.arpa.", 12), HIDDEN_PTR,
            address="192.0.2.10", target_ci=HIDDEN_PTR,
        )  # fmt: skip
        cls.ipa = IPAddress.objects.create(address="192.0.2.10/24")
        cls.host = cls.device(HIDDEN_HOST)
        ct = ContentType.objects.get_for_model(DNSRecord)
        base = {"fqdn": "www.example.com.", "rrtype": 1, "rdata": "192.0.2.10", "address": "192.0.2.10"}
        cls.multi = make_finding(
            kind=codes.KIND_IP_MULTI_NAME, object_type=ct, object_id=cls.www.pk, view=cls.dns_view,
            details={**base, "other_names": ["db.example.com.", HIDDEN_NAME], "other_count": 2},
        )  # fmt: skip
        cls.mismatch = make_finding(
            kind=codes.KIND_FWD_REV_MISMATCH, object_type=ct, object_id=cls.www.pk, view=cls.dns_view,
            details={**base, "ptr_names": ["ptr-visible.example.com.", HIDDEN_PTR]},
        )  # fmt: skip
        facts = {"ip": "192.0.2.10", "ip_status": "deprecated", "host": HIDDEN_HOST, "host_status": "offline"}
        keyed = {**facts, "ip_id": cls.ipa.pk, "host_id": cls.host.pk, "host_model": "device", "score": 50}
        cls.unused = make_finding(
            kind=codes.KIND_UNUSED, object_type=ct, object_id=cls.www.pk, view=cls.dns_view,
            details={**base, "zone": "example.com.", "reasons": {codes.IP_DEPRECATED: keyed}},
        )  # fmt: skip
        cls.unused_old = make_finding(
            kind=codes.KIND_UNUSED, object_type=ct, object_id=cls.www.pk, view=cls.dns_view,
            details={**base, "zone": "example.com.", "reasons": {codes.IP_DEPRECATED: {**facts, "score": 50}}},
        )  # fmt: skip

    def setUp(self) -> None:
        super().setUp()
        grant(self.user, DNSFinding, ("view", "change"))

    def constrain(self, *zones: str) -> None:
        grant(self.user, DNSZone, constraints={"name__in": list(zones)})
        grant(self.user, DNSRRset, constraints={"zone__name__in": list(zones)})
        grant(self.user, DNSRecord, constraints={"rrset__zone__name__in": list(zones)})

    def assertClean(self, content: Any) -> None:
        text = content if isinstance(content, str) else json.dumps(content, default=str)
        for secret in SECRETS:
            self.assertNotIn(secret, text)

    def details(self, finding: DNSFinding) -> dict[str, Any]:
        row = DNSFinding.objects.restrict(self.user, "view").get(pk=finding.pk)
        return dict(row.details)

    def _url(self, name: str, **kwargs: Any) -> str:
        return reverse(f"plugins-api:{APP}-api:dnsfinding-{name}", kwargs=kwargs or None)


class RedactionTest(RedactionFixture):
    def test_ip_multi_name_hides_names_of_zones_the_user_cannot_view(self) -> None:
        self.constrain("example.com.")
        details = self.details(self.multi)
        self.assertEqual(details["other_names"], ["db.example.com."])
        self.assertEqual(details[HIDDEN_COUNT], 1)
        self.assertEqual(details["fqdn"], "www.example.com.")  # target data is untouched
        self.assertEqual(details["other_count"], 2)

    def test_fwd_rev_mismatch_reverse_zones_hidden(self) -> None:
        self.constrain("example.com.")
        details = self.details(self.mismatch)
        self.assertEqual(details["ptr_names"], [])
        self.assertEqual(details[HIDDEN_COUNT], 2)

    def test_fwd_rev_mismatch_one_reverse_zone_visible(self) -> None:
        self.constrain("example.com.", "2.0.192.in-addr.arpa.")
        details = self.details(self.mismatch)
        self.assertEqual(details["ptr_names"], ["ptr-visible.example.com."])
        self.assertEqual(details[HIDDEN_COUNT], 1)

    def test_ip_multi_name_forward_zone_visible_in_both_directions(self) -> None:
        self.constrain("example.com.", "example.net.")
        self.assertEqual(self.details(self.multi)["other_names"], ["db.example.com.", HIDDEN_NAME])
        self.assertNotIn(HIDDEN_COUNT, self.details(self.multi))

    def test_unused_hides_host_without_device_permission(self) -> None:
        self.constrain("example.com.")
        for finding in (self.unused, self.unused_old):
            facts = self.details(finding)["reasons"][codes.IP_DEPRECATED]
            self.assertNotIn("host", facts)
            self.assertNotIn("host_status", facts)
            self.assertNotIn("ip_status", facts)  # no view_ipaddress either
            self.assertNotIn("host_id", facts)
            self.assertEqual(facts["ip"], "192.0.2.10")
            self.assertEqual(self.details(finding)[HIDDEN_COUNT], 3)

    def test_unused_shows_what_the_user_may_view(self) -> None:
        self.constrain("example.com.")
        grant(self.user, IPAddress, constraints={"id": self.ipa.pk})
        grant(self.user, Device, constraints={"name": HIDDEN_HOST})
        for finding in (self.unused, self.unused_old):  # by key and, for old rows, by name
            facts = self.details(finding)["reasons"][codes.IP_DEPRECATED]
            self.assertEqual(facts["host"], HIDDEN_HOST)
            self.assertEqual(facts["host_status"], "offline")
        keyed = self.details(self.unused)["reasons"][codes.IP_DEPRECATED]
        self.assertEqual(keyed["ip_status"], "deprecated")
        self.assertNotIn("ip_status", self.details(self.unused_old)["reasons"][codes.IP_DEPRECATED])  # old: no key

    def test_unused_device_constraint_excludes_the_host(self) -> None:
        self.constrain("example.com.")
        grant(self.user, Device, constraints={"name": "another-host"})
        facts = self.details(self.unused)["reasons"][codes.IP_DEPRECATED]
        self.assertNotIn("host", facts)
        facts = self.details(self.unused_old)["reasons"][codes.IP_DEPRECATED]
        self.assertNotIn("host", facts)

    def test_rest_graphql_ui_and_exports(self) -> None:
        self.constrain("example.com.")
        response = self.client.get(self._url("list"), **self.header)
        self.assertEqual(response.data["count"], 4)
        self.assertClean(response.data)
        self.assertClean(self.client.get(self._url("detail", pk=self.unused.pk), **self.header).data)
        with override_settings(LOGIN_REQUIRED=True):
            reply = self.client.post(
                reverse("graphql"), data={"query": "{ dns_finding_list { id details } }"}, format="json", **self.header
            )
        self.assertNotIn("errors", json.loads(reply.content))
        self.assertClean(reply.content.decode())
        self.client.force_login(self.user)
        for finding in (self.multi, self.mismatch, self.unused, self.unused_old):
            self.assertClean(self.client.get(finding.get_absolute_url()).content.decode())
        listing = self.client.get(reverse(f"plugins:{APP}:dnsfinding_list") + "?export=table")
        body = b"".join(listing.streaming_content).decode() if listing.streaming else listing.content.decode()
        self.assertClean(body)
        for kind in (codes.KIND_IP_MULTI_NAME, codes.KIND_FWD_REV_MISMATCH):
            url = reverse(f"plugins:{APP}:report_kind", kwargs={"kind": kind})
            self.assertClean(self.client.get(url).content.decode())
            csv = self.client.get(url + "?download=csv")
            self.assertEqual(csv.status_code, 200)
            self.assertClean(csv.content.decode())
        unused = self.client.get(reverse(f"plugins:{APP}:report_unused"))
        self.assertClean(unused.content.decode())
        csv = self.client.get(reverse(f"plugins:{APP}:report_unused") + "?download=csv")
        self.assertEqual(csv.status_code, 200)
        self.assertClean(csv.content.decode())

    def test_why_text_and_rows(self) -> None:
        self.constrain("example.com.")
        rows = DNSFinding.objects.restrict(self.user, "view")
        text = " ".join(" ".join(why_lines(f)) for f in rows)
        self.assertClean(text)
        self.assertClean(json.dumps(list(finding_rows(rows))))
        multi = next(f for f in rows if f.pk == self.multi.pk)
        self.assertIn("db.example.com.", " ".join(why_lines(multi)))
        self.assertIn("1 more not shown", " ".join(why_lines(multi)))

    def test_fully_permitted_user_sees_everything(self) -> None:
        for model in (DNSZone, DNSRRset, DNSRecord, Device, IPAddress):
            grant(self.user, model)
        self.assertEqual(self.details(self.multi), self.multi.details)
        self.assertEqual(self.details(self.mismatch), self.mismatch.details)
        self.assertEqual(self.details(self.unused), self.unused.details)
        self.assertEqual(self.details(self.unused_old), self.unused_old.details)

    def test_superuser_pays_no_extra_query(self) -> None:
        self.user.is_superuser = True
        self.user.save()
        with CaptureQueriesContext(connection) as queries:
            rows = list(DNSFinding.objects.restrict(self.user, "view"))
        self.assertEqual(len(queries), 1)
        self.assertEqual({r.pk: r.details for r in rows}[self.multi.pk], self.multi.details)

    def test_no_request_user_gets_target_only_data(self) -> None:
        details = details_for_user(DNSFinding.objects.get(pk=self.multi.pk), None)
        self.assertEqual(details["other_names"], [])
        self.assertEqual(details[HIDDEN_COUNT], 2)
        self.assertEqual(details["fqdn"], "www.example.com.")
        facts = details_for_user(DNSFinding.objects.get(pk=self.unused.pk), None)["reasons"][codes.IP_DEPRECATED]
        self.assertNotIn("host", facts)
        # an event rule payload is serialized without a request
        from netbox_dns_inventory.api.serializers import DNSFindingSerializer  # noqa: PLC0415

        data = DNSFindingSerializer(DNSFinding.objects.get(pk=self.multi.pk), context={"request": None}).data
        self.assertClean(dict(data))
        self.assertEqual(data["details"]["other_names"], [])

    def test_saving_a_redacted_finding_keeps_the_stored_details(self) -> None:
        self.constrain("example.com.")
        response = self.client.patch(
            self._url("detail", pk=self.multi.pk), {"ack_comment": "checked"}, format="json", **self.header
        )
        self.assertEqual(response.status_code, 200)
        self.assertClean(response.data)
        stored = DNSFinding.objects.get(pk=self.multi.pk)
        self.assertEqual(stored.ack_comment, "checked")
        self.assertEqual(stored.details, self.multi.details)

    def test_query_count_does_not_grow_with_the_list(self) -> None:
        self.constrain("example.com.")
        ct = ContentType.objects.get_for_model(DNSRecord)

        def count() -> int:
            with CaptureQueriesContext(connection) as queries:
                rows = list(DNSFinding.objects.restrict(self.user, "view"))
            self.assertGreater(len(rows), 0)
            return len(queries)

        def more(n: int) -> None:
            common = {"object_type": ct, "object_id": self.www.pk, "view": self.dns_view}
            make_finding(
                kind=codes.KIND_IP_MULTI_NAME, details={"other_names": [f"h{n}.example.com.", HIDDEN_NAME]}, **common
            )
            make_finding(
                kind=codes.KIND_FWD_REV_MISMATCH,
                details={"address": "192.0.2.10", "ptr_names": [f"p{n}.example.com.", HIDDEN_PTR]},
                **common,
            )
            reasons = {
                codes.IP_DEPRECATED: {"host": f"h{n}", "ip_id": self.ipa.pk + n, "host_id": n, "host_model": "vm"}
            }
            make_finding(kind=codes.KIND_UNUSED, details={"reasons": reasons}, **common)
            old = {codes.NAME_MISMATCH: {"host": f"h{n}"}, codes.DANGLING_CNAME: {"target_zone": "example.org."}}
            make_finding(kind=codes.KIND_UNUSED, details={"reasons": old}, **common)

        for n in range(2):  # one finding of each shape first: the queries are bounded by the number of object types
            more(n)
        count()  # warms the permission cache of the user
        small = count()
        for n in range(2, 32):
            more(n)
        self.assertEqual(count(), small)
        self.assertLessEqual(small, 12)


class ChangeLogTest(RedactionFixture):
    def test_change_log_has_neither_fingerprint_nor_repr_with_data(self) -> None:
        self.user.is_superuser = True
        self.user.save()
        finding = make_finding(
            kind="member_ip_not_in_netbox", fingerprint="mnn:5:198.51.100.7",
            details={"vip": "web", "address": "198.51.100.7"},
        )  # fmt: skip
        self.assertNotIn("198.51.100", str(finding))
        response = self.client.patch(
            self._url("detail", pk=finding.pk), {"ack_comment": "x"}, format="json", **self.header
        )
        self.assertEqual(response.status_code, 200)
        change = ObjectChange.objects.get(
            changed_object_type=ObjectType.objects.get_for_model(DNSFinding), changed_object_id=finding.pk
        )
        self.assertNotIn("198.51.100", change.object_repr)
        for snapshot in (change.prechange_data, change.postchange_data):
            self.assertNotIn("fingerprint", snapshot)
            self.assertNotIn("198.51.100", json.dumps(snapshot))
        self.assertEqual(finding.fingerprint, "mnn:5:198.51.100.7")  # values are unchanged

    def test_str_carries_no_record_data_for_any_kind(self) -> None:
        for kind in (*codes.CONSISTENCY_KINDS, codes.KIND_UNUSED, "member_ip_not_in_netbox"):
            finding = DNSFinding(kind=kind, fingerprint="z1:r2:198.51.100.7", pk=7)
            self.assertNotIn("198.51.100", str(finding))


class TargetTypeTest(RedactionFixture):
    """Findings without a report target are visible with the view permission of their own target type (N4)."""

    def test_source_view_and_lb_targets(self) -> None:
        source = make_source(self.dns_view, "src.internal.example")
        lb = LoadBalancer.objects.create(name="lb-1", kind="haproxy")
        vip = LoadBalancerVIP.objects.create(
            load_balancer=lb, ip_address=IPAddress.objects.create(address="192.0.2.77/24"), name="web"
        )
        prefix = Prefix.objects.create(prefix="198.51.100.0/24")
        by_type = {
            "source": (source, "source_unreachable"),
            "view": (self.dns_view, "unmapped_view"),
            "vip": (vip, "vip_without_dns"),
            "prefix": (prefix, "other"),
        }
        found = {}
        for label, (obj, kind) in by_type.items():
            found[label] = make_finding(
                kind=kind, object_type=ContentType.objects.get_for_model(obj), object_id=obj.pk,
                details={"load_balancer": "lb-1", "vip": "web", "source": source.name},
            )  # fmt: skip

        def seen() -> set[int]:
            user = type(self.user).objects.get(pk=self.user.pk)  # permissions are cached per user object
            return {f.pk for f in DNSFinding.objects.restrict(user, "view")}

        def details(finding: DNSFinding) -> dict[str, Any]:
            user = type(self.user).objects.get(pk=self.user.pk)
            return dict(DNSFinding.objects.restrict(user, "view").get(pk=finding.pk).details)

        self.assertEqual(seen(), set())
        grant(self.user, DNSSource)
        self.assertEqual(seen(), {found["source"].pk})
        grant(self.user, DNSView)
        grant(self.user, LoadBalancerVIP)
        self.assertEqual(seen(), {found["source"].pk, found["view"].pk, found["vip"].pk})
        grant(self.user, Prefix)  # an unknown target type stays hidden (fail closed)
        self.assertNotIn(found["prefix"].pk, seen())
        self.assertNotIn(
            "load_balancer", details(found["vip"])
        )  # LoadBalancer is another object: needs its own permission
        grant(self.user, LoadBalancer)
        self.assertEqual(details(found["vip"])["load_balancer"], "lb-1")

    def test_superuser_still_sees_every_target_type(self) -> None:
        prefix = Prefix.objects.create(prefix="198.51.100.0/24")
        finding = make_finding(kind="other", object_type=ContentType.objects.get_for_model(Prefix), object_id=prefix.pk)
        self.user.is_superuser = True
        self.user.save()
        self.assertIn(finding.pk, {f.pk for f in visible_findings(DNSFinding.objects.restrict(self.user), self.user)})
