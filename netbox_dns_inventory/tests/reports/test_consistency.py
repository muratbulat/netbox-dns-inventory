"""Consistency reports (prompt 5.5): one test per kind, settings, and the constant query count."""

from __future__ import annotations

import re

from django.db import connection
from django.test.utils import CaptureQueriesContext
from ipam.choices import IPAddressRoleChoices

from netbox_dns_inventory.models import DNSFinding, DNSRRset
from netbox_dns_inventory.reports import codes
from netbox_dns_inventory.reports.consistency import _relative
from netbox_dns_inventory.reports.run import run_zone_reports
from netbox_dns_inventory.reports.settings import ReportSettings
from netbox_dns_inventory.tests.helpers import NOW

from .base import ReportTestCase


class ConsistencyTest(ReportTestCase):
    def kinds(self, obj: object) -> set[str]:
        from django.contrib.contenttypes.models import ContentType  # noqa: PLC0415

        return set(
            DNSFinding.objects.filter(
                object_type=ContentType.objects.get_for_model(obj),
                object_id=obj.pk,
                status="open",
            )
            .exclude(kind=codes.KIND_UNUSED)
            .values_list("kind", flat=True)
        )

    def test_forward_reverse_mismatch(self) -> None:
        mismatch = self.rec(self.fwd, "www.example.com.", "A", "192.0.2.10")
        consistent = self.rec(self.fwd, "host.example.com.", "A", "192.0.2.10")
        no_ptr = self.rec(self.fwd, "other.example.com.", "A", "192.0.2.11")
        self.rec(self.rev, "10.2.0.192.in-addr.arpa.", "PTR", "host.example.com.")
        self.evaluate()
        self.assertIn(codes.KIND_FWD_REV_MISMATCH, self.kinds(mismatch))
        self.assertNotIn(codes.KIND_FWD_REV_MISMATCH, self.kinds(consistent))
        self.assertNotIn(codes.KIND_FWD_REV_MISMATCH, self.kinds(no_ptr))
        finding = self.finding(mismatch, codes.KIND_FWD_REV_MISMATCH)
        assert finding is not None
        self.assertEqual(finding.details["ptr_names"], ["host.example.com."])

    def test_ip_multi_name_skips_vips(self) -> None:
        first = self.rec(self.fwd, "a.example.com.", "A", "192.0.2.20")
        self.rec(self.fwd, "b.example.com.", "A", "192.0.2.20")
        vip_a = self.rec(self.fwd, "app1.example.com.", "A", "192.0.2.21")
        self.rec(self.fwd, "app2.example.com.", "A", "192.0.2.21")
        self.ip("192.0.2.21/24", role=IPAddressRoleChoices.ROLE_VIP)
        single = self.rec(self.fwd, "c.example.com.", "A", "192.0.2.22")
        self.evaluate()
        self.assertIn(codes.KIND_IP_MULTI_NAME, self.kinds(first))
        self.assertNotIn(codes.KIND_IP_MULTI_NAME, self.kinds(vip_a))
        self.assertNotIn(codes.KIND_IP_MULTI_NAME, self.kinds(single))
        finding = self.finding(first, codes.KIND_IP_MULTI_NAME)
        assert finding is not None
        self.assertEqual(finding.details["other_names"], ["b.example.com."])

    def test_name_in_several_environments(self) -> None:
        dmz, test = self.tag("dmz"), self.tag("test")
        self.view(name="env-dmz.internal.example", environment_tag=dmz)
        self.view(name="env-test.internal.example", environment_tag=test)
        self.prefix("192.0.2.0/25", dmz)
        self.prefix("192.0.2.128/25", test)
        self.ip("192.0.2.40/24")
        self.ip("192.0.2.140/24")
        split = self.rec(self.fwd, "split.example.com.", "A", "192.0.2.40")
        self.rec(self.fwd, "split.example.com.", "A", "192.0.2.140")
        same = self.rec(self.fwd, "same.example.com.", "A", "192.0.2.40")
        self.rec(self.fwd, "same.example.com.", "A", "192.0.2.41")
        self.ip("192.0.2.41/24")
        self.evaluate()
        self.assertIn(codes.KIND_NAME_MULTI_ENV, self.kinds(split.rrset))
        self.assertNotIn(codes.KIND_NAME_MULTI_ENV, self.kinds(same.rrset))
        finding = self.finding(split.rrset, codes.KIND_NAME_MULTI_ENV)
        assert finding is not None
        self.assertEqual(finding.details["environments"], ["dmz", "test"])

    def test_ttl_anomalies(self) -> None:
        low = self.rec(self.fwd, "low.example.com.", "A", "192.0.2.50").rrset
        high = self.rec(self.fwd, "high.example.com.", "A", "192.0.2.51").rrset
        mixed = self.rec(self.fwd, "mixed.example.com.", "A", "192.0.2.52").rrset
        normal = self.rec(self.fwd, "normal.example.com.", "A", "192.0.2.53").rrset
        DNSRRset.objects.filter(pk=low.pk).update(ttl_min=5, ttl_max=5)
        DNSRRset.objects.filter(pk=high.pk).update(ttl_min=2_000_000, ttl_max=2_000_000)
        DNSRRset.objects.filter(pk=mixed.pk).update(ttl_min=300, ttl_max=3600)
        DNSRRset.objects.filter(pk=normal.pk).update(ttl_min=3600, ttl_max=3600)
        self.evaluate()
        self.assertEqual(self.kinds(low), {codes.KIND_TTL_LOW})
        self.assertEqual(self.kinds(high), {codes.KIND_TTL_HIGH})
        self.assertEqual(self.kinds(mixed), {codes.KIND_TTL_INCONSISTENT})
        self.assertEqual(self.kinds(normal), set())
        self.evaluate(settings=ReportSettings(ttl_low=1, consistency_kinds=frozenset({codes.KIND_TTL_HIGH})))
        self.assertEqual(self.kinds(low), set())
        self.assertEqual(self.kinds(mixed), set())
        self.assertEqual(self.kinds(high), {codes.KIND_TTL_HIGH})

    def test_naming_policy(self) -> None:
        good = self.rec(self.fwd, "web-01.example.com.", "A", "192.0.2.60").rrset
        bad = self.rec(self.fwd, "Web_01.example.com.", "A", "192.0.2.61").rrset
        apex = self.rec(self.fwd, "example.com.", "A", "192.0.2.62").rrset
        self.evaluate()
        self.assertNotIn(codes.KIND_NAMING_POLICY, self.kinds(bad))  # disabled without a policy
        settings = ReportSettings(naming_policies={"example.com.": re.compile(r"[a-z0-9-]+")})
        self.evaluate(settings=settings)
        self.assertIn(codes.KIND_NAMING_POLICY, self.kinds(bad))
        self.assertNotIn(codes.KIND_NAMING_POLICY, self.kinds(good))
        self.assertNotIn(codes.KIND_NAMING_POLICY, self.kinds(apex))
        finding = self.finding(bad, codes.KIND_NAMING_POLICY)
        assert finding is not None
        self.assertEqual(finding.details["name"], "web_01")
        wildcard = ReportSettings(naming_policies={"*": re.compile(r"web-\d+")})
        self.assertIsNotNone(wildcard.policy_for("other.example.org."))

    def test_relative_names(self) -> None:
        self.assertEqual(_relative("example.com.", "example.com."), "@")
        self.assertEqual(_relative("a.b.example.com.", "example.com."), "a.b")
        self.assertEqual(_relative("elsewhere.example.net.", "example.com."), "elsewhere.example.net")


class QueryCountTest(ReportTestCase):
    def _count(self, n: int) -> int:
        zone = self.zone(self.dns_view, f"q{n}.example.com.")
        self.complete(zone)
        for i in range(n):
            self.rec(zone, f"h{i}.q{n}.example.com.", "A", f"192.0.2.{i % 250 + 1}")
            if i % 3 == 0:
                self.rec(zone, f"c{i}.q{n}.example.com.", "CNAME", f"h{i}.q{n}.example.com.")
        settings = ReportSettings(naming_policies={"*": re.compile(r"[a-z0-9-]+")})
        self.evaluate(zone, settings=settings)  # warm caches and create the findings
        with CaptureQueriesContext(connection) as ctx:
            run_zone_reports(zone, now=NOW, settings=settings)
        self.assertGreaterEqual(DNSFinding.objects.filter(fingerprint__startswith=f"z{zone.pk}:").count(), n)
        return len(ctx)

    def test_constant_query_count_for_10_and_1000_records(self) -> None:
        self.assertEqual(self._count(10), self._count(1000))
