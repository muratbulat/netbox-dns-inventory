"""Units of the reports package: settings, explanations, exports, workflow, jobs and the report command."""

from __future__ import annotations

import io
import zipfile
from datetime import timedelta
from io import StringIO
from unittest import mock

from django.core.management import CommandError, call_command
from django.db import DatabaseError
from django.test import SimpleTestCase, TestCase, override_settings

from netbox_dns_inventory.exports import neutralize
from netbox_dns_inventory.models import DNSFinding
from netbox_dns_inventory.reports import codes, export
from netbox_dns_inventory.reports.filtersets import rrtype_codes
from netbox_dns_inventory.reports.jobs import ReportJob, enqueue_reports
from netbox_dns_inventory.reports.run import run_reports, safe_zone_reports
from netbox_dns_inventory.reports.settings import (
    ReportSettings,
    get_report_settings,
    get_retention_settings,
)
from netbox_dns_inventory.reports.workflow import WorkflowError, assign, mark_keep, mark_removal
from netbox_dns_inventory.tests.helpers import NOW

from .base import ReportTestCase

PLUGIN = "netbox_dns_inventory"


def _plugins_config(**values: object) -> dict[str, dict[str, object]]:
    from django.conf import settings  # noqa: PLC0415

    config = dict(settings.PLUGINS_CONFIG.get(PLUGIN, {}))
    config.update(values)
    return {**settings.PLUGINS_CONFIG, PLUGIN: config}


class SettingsTest(SimpleTestCase):
    def test_defaults(self) -> None:
        conf = get_report_settings()
        self.assertEqual(conf.enabled_reasons, frozenset(codes.UNUSED_REASONS))
        self.assertEqual(conf.stale_dynamic_days, 30)
        self.assertEqual(conf.not_seen_days, 14)
        self.assertEqual(conf.consistency_kinds, frozenset(codes.CONSISTENCY_KINDS))
        self.assertIsNone(conf.policy_for("example.com."))
        retention = get_retention_settings()
        self.assertEqual((retention.change_days, retention.finding_days, retention.syncrun_days), (365, 365, 90))

    def test_overrides_and_invalid_values(self) -> None:
        config = _plugins_config(
            unused_rules={
                "enabled": ["no_netbox_ip", "bogus"],
                "scores": {"no_netbox_ip": 500, "orphan_ptr": "x", "unknown": 3},
                "stale_dynamic_days": "7",
                "not_seen_days": -3,
            },
            consistency_rules=["ttl_low", "nope"],
            ttl_low="abc",
            naming_policies={"Example.COM": r"^[a-z0-9-]+$", "*": r"^.+$", "bad.example.": "("},
            change_retention_days=0,
        )
        with override_settings(PLUGINS_CONFIG=config):
            conf = get_report_settings()
            retention = get_retention_settings()
        self.assertEqual(conf.enabled_reasons, frozenset({"no_netbox_ip"}))
        self.assertEqual(conf.score("no_netbox_ip"), 100)
        self.assertEqual(conf.score("orphan_ptr"), codes.DEFAULT_SCORES["orphan_ptr"])
        self.assertEqual(conf.stale_dynamic_days, 7)
        self.assertEqual(conf.not_seen_days, 1)
        self.assertEqual(conf.consistency_kinds, frozenset({"ttl_low"}))
        self.assertEqual(conf.ttl_low, 60)
        self.assertIsNotNone(conf.policy_for("example.com."))
        self.assertEqual(conf.policy_for("other.example.").pattern, r"^.+$")  # type: ignore[union-attr]
        self.assertNotIn("bad.example.", conf.naming_policies)
        self.assertEqual(retention.change_days, 1)

    def test_rules_not_a_mapping(self) -> None:
        with override_settings(PLUGINS_CONFIG=_plugins_config(unused_rules=["x"], naming_policies="x")):
            conf = get_report_settings()
        self.assertEqual(conf.enabled_reasons, frozenset(codes.UNUSED_REASONS))
        self.assertEqual(dict(conf.naming_policies), {})


class CodesTest(SimpleTestCase):
    def test_every_reason_and_kind_has_a_label_and_explanation(self) -> None:
        for code in (*codes.UNUSED_REASONS, *codes.CONSISTENCY_KINDS):
            self.assertTrue(str(codes.explain(code, {})))
        for kind in codes.REPORT_KINDS:
            self.assertTrue(codes.kind_label(kind))
        for code in codes.UNUSED_REASONS:
            self.assertTrue(codes.reason_label(code))
        self.assertEqual(codes.reason_label("unknown"), "unknown")
        self.assertEqual(codes.kind_label("unknown"), "unknown")

    def test_explain_fills_facts_and_lists(self) -> None:
        text = codes.explain(codes.IP_DEPRECATED, {"ip": "192.0.2.1/24", "ip_status": "deprecated"})
        self.assertIn("192.0.2.1/24", text)
        text = codes.explain("fwd_rev_mismatch", {"ptr_names": ["a.example.com.", "b.example.com."]})
        self.assertIn("a.example.com., b.example.com.", text)

    def test_severity(self) -> None:
        self.assertEqual(
            [codes.severity_for_score(s) for s in (0, 20, 40, 70, 100)], ["info", "low", "medium", "high", "high"]
        )


class ExportTest(SimpleTestCase):
    rows = [{"id": 1, "fqdn": "=1+1", "type": "A", "score": 40, "comment": "@SUM(A1)\x01", "why": None}]

    def test_csv(self) -> None:
        text = export.to_csv(self.rows)
        self.assertIn("'=1+1", text)
        self.assertIn("'@SUM", text)

    def test_xlsx_is_a_valid_workbook(self) -> None:
        columns = [(f"c{i}", f"Column {i}") for i in range(30)]
        data = export.to_xlsx([{"c0": "=x", "c29": 5, "c1": True}], columns, sheet="un/used:[report]")
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            self.assertIsNone(archive.testzip())
            sheet = archive.read("xl/worksheets/sheet1.xml").decode()
            workbook = archive.read("xl/workbook.xml").decode()
        self.assertIn('r="AD1"', sheet)
        self.assertIn("<v>5</v>", sheet)
        self.assertIn("'=x", sheet)
        self.assertIn('name="unusedreport"', workbook)

    def test_xml_illegal_characters_are_dropped(self) -> None:
        data = export.to_xlsx([{"fqdn": "a\x00b\x1fc"}], (("fqdn", "FQDN"),))
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            self.assertIn(">abc<", archive.read("xl/worksheets/sheet1.xml").decode())

    def test_cells_never_start_with_a_formula_character(self) -> None:
        samples = ["", "a", "=1", "+1", "-1", "@x", "\t=1", "\r=1", " =1", "'=1", "\u00a0=1", "==", "-", "@"]
        for value in samples:
            cell = export._cell(value)
            self.assertEqual(cell, neutralize(value))
            self.assertFalse(str(cell).startswith(("=", "+", "-", "@", "\t", "\r")), repr(value))
        self.assertEqual(export._cell(None), "")
        self.assertEqual(export._cell(7), 7)

    def test_rrtype_codes(self) -> None:
        self.assertEqual(rrtype_codes(["A", "aaaa", "12", "", "NOPE"]), [1, 28, 12])


class WorkflowTest(ReportTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.record_obj = self.rec(self.fwd, "gone.example.com.", "A", "192.0.2.50")
        self.evaluate()
        finding = self.finding(self.record_obj)
        assert finding is not None
        self.f: DNSFinding = finding

    def test_keep_validation(self) -> None:
        with self.assertRaises(WorkflowError):
            mark_keep(self.f, comment="", until=NOW + timedelta(days=1), now=NOW)
        with self.assertRaises(WorkflowError):
            mark_keep(self.f, comment="x" * 3000, until=NOW + timedelta(days=1), now=NOW)
        with self.assertRaises(WorkflowError):
            mark_keep(self.f, comment="ok", until=None, now=NOW)
        with self.assertRaises(WorkflowError):
            mark_keep(self.f, comment="ok", until=NOW, now=NOW)
        naive = (NOW + timedelta(days=1)).replace(tzinfo=None)
        mark_keep(self.f, comment="ok", until=naive, now=NOW)
        self.f.refresh_from_db()
        self.assertEqual(self.f.status, "suppressed")

    def test_removal_keeps_resolved_status_and_comment(self) -> None:
        self.f.status = "resolved"
        self.f.ack_comment = "earlier"
        self.f.save()
        mark_removal(self.f)
        self.f.refresh_from_db()
        self.assertEqual((self.f.status, self.f.ack_comment, self.f.disposition), ("resolved", "earlier", "remove"))

    def test_assign_and_unassign(self) -> None:
        from users.models import User  # noqa: PLC0415

        user = User.objects.create_user(username="assignee")
        assign(self.f, user=user)
        self.assertEqual(DNSFinding.objects.get(pk=self.f.pk).assigned_to, user)
        assign(self.f, user=None)
        self.assertIsNone(DNSFinding.objects.get(pk=self.f.pk).assigned_to)

    def test_keep_survives_reevaluation_and_reopens_after_expiry(self) -> None:
        mark_keep(self.f, comment="ok", until=NOW + timedelta(days=2), now=NOW)
        self.evaluate(now=NOW + timedelta(days=1))
        self.assertEqual(DNSFinding.objects.get(pk=self.f.pk).status, "suppressed")
        self.evaluate(now=NOW + timedelta(days=3))
        self.assertEqual(DNSFinding.objects.get(pk=self.f.pk).status, "open")


class RunAndCommandTest(ReportTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.rec(self.fwd, "gone.example.com.", "A", "192.0.2.50")
        self.rec(self.fwd, "short.example.com.", "A", "192.0.2.51")

    def test_command_all_and_one_zone(self) -> None:
        out = StringIO()
        call_command("dnsinv_report", "all", stdout=out)
        self.assertIn("evaluated 2 zones", out.getvalue())
        self.assertIn("orphan_forward: 2", out.getvalue())  # not correlated yet: only the zone-level rules judge
        out = StringIO()
        call_command("dnsinv_report", "unused", "--zone", "Example.com", stdout=out)
        self.assertIn("evaluated 1 zones", out.getvalue())
        out = StringIO()
        call_command("dnsinv_report", "consistency", "--zone", str(self.rev.pk), stdout=out)
        self.assertIn("evaluated 1 zones", out.getvalue())
        self.assertNotIn("no_netbox_ip", out.getvalue())
        with self.assertRaises(CommandError):
            call_command("dnsinv_report", "all", "--zone", "missing.example.org", stdout=StringIO())

    def test_run_reports_counters(self) -> None:
        result = run_reports(now=NOW)
        self.assertEqual(result.zones, 2)
        self.assertGreaterEqual(result.counters["created"], 2)
        self.assertEqual(result.as_dict()["zones"], 2)
        again = run_reports(now=NOW)
        self.assertEqual(again.counters.get("created", 0), 0)

    def test_safe_zone_reports_never_raises(self) -> None:
        self.assertIsNone(safe_zone_reports(self.fwd, now=NOW, settings=ReportSettings(after_correlation=False)))
        with mock.patch("netbox_dns_inventory.reports.run.run_zone_reports", side_effect=DatabaseError("boom")):
            self.assertIsNone(safe_zone_reports(self.fwd, now=NOW, settings=ReportSettings()))
        self.assertIsNotNone(safe_zone_reports(self.fwd, now=NOW, settings=ReportSettings()))

    def test_report_job(self) -> None:
        from core.models import Job  # noqa: PLC0415

        job = Job.objects.get(pk=enqueue_reports(self.fwd, immediate=True).pk)
        self.assertEqual(job.data["zones"], 1)
        job = Job.objects.get(pk=ReportJob.enqueue(immediate=True).pk)
        self.assertEqual(job.data["zones"], 2)


class TestCaseImportGuard(TestCase):
    """The reports module imports cleanly at start-up (system jobs register with the configured intervals)."""

    def test_modules_import(self) -> None:
        from netbox_dns_inventory import retention  # noqa: PLC0415
        from netbox_dns_inventory.reports import jobs  # noqa: PLC0415

        self.assertTrue(hasattr(jobs, "ReportJob"))
        self.assertTrue(hasattr(retention, "PruneJob"))
