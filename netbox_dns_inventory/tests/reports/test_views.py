"""Report pages, exports, bulk workflow, change feed, history tabs, "why" panel, widget and report API (A14, A15)."""

from __future__ import annotations

import csv
import io
import zipfile
from datetime import timedelta
from typing import Any

from core.models import ObjectChange, ObjectType
from django.db import connection
from django.test import RequestFactory
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from users.models import ObjectPermission, User

from netbox_dns_inventory.models import DNSFinding, DNSRecord
from netbox_dns_inventory.reports import codes
from netbox_dns_inventory.reports.workflow import mark_keep
from netbox_dns_inventory.tests.helpers import make_change
from netbox_dns_inventory.widgets import UnusedRecordsWidget

from .base import ReportTestCase

APP = "netbox_dns_inventory"
API = f"plugins-api:{APP}-api"
FORMULA = '=HYPERLINK("https://example.com","x")'


class ViewTestCase(ReportTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.gone = self.rec(self.fwd, "gone.example.com.", "A", "192.0.2.50")
        self.dash = self.rec(self.fwd, "-dash.example.com.", "A", "192.0.2.51")
        self.used = self.rec(self.fwd, "used.example.com.", "A", "192.0.2.60")
        self.used_ip = self.ip("192.0.2.60/24")
        self.evaluate()
        self.admin = User.objects.create_user(username="report-admin", is_superuser=True)

    def unused(self, record: DNSRecord) -> DNSFinding:
        finding = self.finding(record)
        assert finding is not None
        return finding

    def user(self, actions: dict[str, list[str]], constraints: dict[str, Any] | None = None) -> User:
        """A user with the given actions per model (``model`` -> actions); ``constraints`` per model."""
        user = User.objects.create_user(username=f"u-{User.objects.count()}")
        for model, granted in actions.items():
            permission = ObjectPermission.objects.create(
                name=f"{user.username}-{model}", actions=granted, constraints=(constraints or {}).get(model)
            )
            app_label = APP if "." not in model else model.split(".")[0]
            name = model.split(".")[-1]
            permission.object_types.add(ObjectType.objects.get(app_label=app_label, model=name))
            permission.users.add(user)
        return user

    def get(self, user: User, url: str, status: int = 200) -> Any:
        self.client.force_login(user)
        response = self.client.get(url)
        self.assertEqual(response.status_code, status, url)
        return response


class UnusedPageTest(ViewTestCase):
    def test_page_lists_candidates_with_reasons(self) -> None:
        body = self.get(self.admin, reverse(f"plugins:{APP}:report_unused")).content.decode()
        self.assertIn("gone.example.com.", body)
        self.assertIn(str(codes.reason_label(codes.NO_NETBOX_IP)), body)
        self.assertIn("Export XLSX", body)

    def test_filters(self) -> None:
        url = reverse(f"plugins:{APP}:report_unused")
        body = self.get(self.admin, f"{url}?q=gone").content.decode()
        self.assertIn("gone.example.com.", body)
        self.assertNotIn("-dash.example.com.", body)
        for query in (
            f"reason={codes.NO_NETBOX_IP}",
            "score_min=1&score_max=100",
            f"zone_id={self.fwd.pk}",
            "rrtype=A",
            "age_min_days=0",
            "status=open",
            "disposition=",
            "environment_tag_id=",
        ):
            self.get(self.admin, f"{url}?{query}")
        body = self.get(self.admin, f"{url}?zone_id={self.rev.pk}").content.decode()
        self.assertNotIn("gone.example.com.", body)
        body = self.get(self.admin, f"{url}?rrtype=AAAA").content.decode()
        self.assertNotIn("gone.example.com.", body)

    def test_kept_findings_are_hidden_unless_filtered(self) -> None:
        mark_keep(self.unused(self.gone), comment="needed", until=timezone.now() + timedelta(days=5))
        url = reverse(f"plugins:{APP}:report_unused")
        self.assertNotIn("gone.example.com.", self.get(self.admin, url).content.decode())
        self.assertIn("gone.example.com.", self.get(self.admin, f"{url}?status=suppressed").content.decode())

    def test_constant_query_count(self) -> None:
        url = reverse(f"plugins:{APP}:report_unused")
        self.client.force_login(self.admin)
        self.client.get(url)
        with CaptureQueriesContext(connection) as few:
            self.client.get(url)
        for i in range(30):
            self.rec(self.fwd, f"more{i}.example.com.", "A", f"198.51.100.{i + 1}")
        self.evaluate(self.fwd)
        with CaptureQueriesContext(connection) as many:
            self.client.get(url)
        self.assertLessEqual(len(many.captured_queries), len(few.captured_queries) + 2)


class A14ExportTest(ViewTestCase):
    def test_a14_unused_export_neutralizes_formula(self) -> None:
        mark_keep(self.unused(self.gone), comment=FORMULA, until=timezone.now() + timedelta(days=5))
        url = reverse(f"plugins:{APP}:report_unused") + "?status=open&status=suppressed"

        response = self.get(self.admin, f"{url}&download=csv")
        self.assertIn("attachment", response["Content-Disposition"])
        rows = list(csv.DictReader(io.StringIO(response.content.decode())))
        by_name = {row["FQDN"]: row for row in rows}
        self.assertEqual(by_name["gone.example.com."]["Comment"], "'" + FORMULA)
        self.assertEqual(by_name["'-dash.example.com."]["Type"], "A")
        for row in rows:
            for value in row.values():
                self.assertFalse(value.startswith(("=", "+", "-", "@")), value)

        response = self.get(self.admin, f"{url}&download=xlsx")
        self.assertEqual(response["Content-Type"], "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
        with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
            self.assertIn("[Content_Types].xml", archive.namelist())
            sheet = archive.read("xl/worksheets/sheet1.xml").decode()
        self.assertNotIn("<f>", sheet)
        self.assertIn("&apos;=HYPERLINK" if "&apos;" in sheet else "'=HYPERLINK", sheet)
        self.assertIn("'-dash.example.com.", sheet)

    def test_table_export_is_neutralized_too(self) -> None:
        mark_keep(self.unused(self.gone), comment=FORMULA, until=timezone.now() + timedelta(days=5))
        url = reverse(f"plugins:{APP}:report_unused") + "?status=suppressed&export=table"
        body = self.get(self.admin, url).content.decode()
        self.assertNotIn("\n" + FORMULA, body)
        self.assertNotIn("," + FORMULA, body)


class WorkflowViewTest(ViewTestCase):
    def post(self, user: User, name: str, data: dict[str, Any]) -> Any:
        self.client.force_login(user)
        return self.client.post(reverse(f"plugins:{APP}:dnsfinding_{name}"), data)

    def test_mark_as_keep_creates_object_change(self) -> None:
        finding = self.unused(self.gone)
        before = ObjectChange.objects.filter(changed_object_id=finding.pk).count()
        response = self.post(self.admin, "bulk_keep", {"pk": [finding.pk]})
        self.assertEqual(response.status_code, 200)
        self.assertIn("gone.example.com.", response.content.decode())
        until = (timezone.now() + timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")
        response = self.post(
            self.admin,
            "bulk_keep",
            {"pk": [finding.pk], "_apply": "1", "comment": "migration", "suppressed_until": until},
        )
        self.assertEqual(response.status_code, 302)
        finding.refresh_from_db()
        self.assertEqual(
            (finding.status, finding.disposition, finding.ack_comment), ("suppressed", "keep", "migration")
        )
        changes = ObjectChange.objects.filter(
            changed_object_type=ObjectType.objects.get_for_model(DNSFinding), changed_object_id=finding.pk
        )
        self.assertEqual(changes.count(), before + 1)
        self.assertEqual(changes.latest("time").postchange_data["disposition"], "keep")

    def test_keep_requires_comment_and_future_expiry(self) -> None:
        finding = self.unused(self.gone)
        past = (timezone.now() - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
        response = self.post(self.admin, "bulk_keep", {"pk": [finding.pk], "_apply": "1", "suppressed_until": past})
        self.assertEqual(response.status_code, 200)
        finding.refresh_from_db()
        self.assertEqual(finding.status, "open")

    def test_removal_and_assign(self) -> None:
        finding = self.unused(self.gone)
        response = self.post(self.admin, "bulk_removal", {"pk": [finding.pk], "_apply": "1", "comment": "drop"})
        self.assertEqual(response.status_code, 302)
        response = self.post(
            self.admin, "bulk_assign", {"pk": [finding.pk], "_apply": "1", "assigned_to": self.admin.pk}
        )
        self.assertEqual(response.status_code, 302)
        finding.refresh_from_db()
        self.assertEqual((finding.status, finding.disposition), ("acknowledged", "remove"))
        self.assertEqual(finding.assigned_to, self.admin)

    def test_select_all_uses_the_filters(self) -> None:
        self.client.force_login(self.admin)
        url = reverse(f"plugins:{APP}:dnsfinding_bulk_removal") + "?q=gone"
        response = self.client.post(url, {"_all": "1", "_apply": "1", "pk": [self.unused(self.gone).pk]})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.unused(self.gone).disposition, "remove")
        self.assertEqual(self.unused(self.dash).disposition, "")

    def test_empty_selection_redirects(self) -> None:
        response = self.post(self.admin, "bulk_removal", {"pk": []})
        self.assertEqual(response.status_code, 302)

    def test_change_permission_is_required(self) -> None:
        viewer = self.user({"dnsfinding": ["view"], "dnsrecord": ["view"]})
        response = self.post(viewer, "bulk_removal", {"pk": [self.unused(self.gone).pk], "_apply": "1"})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.unused(self.gone).disposition, "")

    def test_foreign_return_url_is_ignored(self) -> None:
        finding = self.unused(self.gone)
        self.client.force_login(self.admin)
        response = self.client.post(
            reverse(f"plugins:{APP}:dnsfinding_bulk_removal"),
            {"pk": [finding.pk], "_apply": "1", "return_url": "https://example.net/phish"},
        )
        self.assertEqual(response.status_code, 302)
        self.assertNotIn("example.net", response["Location"])


class A15PermissionTest(ViewTestCase):
    def test_finding_permission_without_record_permission_shows_nothing(self) -> None:
        user = self.user({"dnsfinding": ["view"]})
        body = self.get(user, reverse(f"plugins:{APP}:report_unused")).content.decode()
        self.assertNotIn("gone.example.com.", body)
        response = self.get(user, reverse(f"plugins:{APP}:report_unused") + "?download=csv")
        self.assertNotIn("gone.example.com.", response.content.decode())
        self.client.force_login(user)
        data = self.client.get(reverse(f"{API}:report-unused-list")).json()
        self.assertEqual(data["count"], 0)

    def test_constrained_record_permission_limits_the_rows(self) -> None:
        user = self.user(
            {"dnsfinding": ["view"], "dnsrecord": ["view"], "dnsrrset": ["view"]},
            {"dnsrecord": {"pk": self.gone.pk}, "dnsrrset": {"pk": self.gone.rrset_id}},
        )
        body = self.get(user, reverse(f"plugins:{APP}:report_unused")).content.decode()
        self.assertIn("gone.example.com.", body)
        self.assertNotIn("-dash.example.com.", body)
        self.client.force_login(user)
        data = self.client.get(reverse(f"{API}:report-unused-list")).json()
        self.assertEqual([row["details"]["fqdn"] for row in data["results"]], ["gone.example.com."])

    def test_no_finding_permission(self) -> None:
        user = self.user({"dnsrecord": ["view"]})
        self.get(user, reverse(f"plugins:{APP}:report_unused"), status=403)
        body = self.get(user, reverse(f"plugins:{APP}:reports")).content.decode()
        self.assertIn("You do not have permission to view findings.", body)
        self.client.force_login(user)
        self.assertEqual(self.client.get(reverse(f"{API}:report-unused-list")).status_code, 403)

    def test_api_workflow_needs_change(self) -> None:
        viewer = self.user({"dnsfinding": ["view"], "dnsrecord": ["view"]})
        self.client.force_login(viewer)
        url = reverse(f"{API}:dnsfinding-removal-candidate", kwargs={"pk": self.unused(self.gone).pk})
        self.assertEqual(self.client.post(url, {}, content_type="application/json").status_code, 403)

    def test_api_workflow_hides_invisible_targets(self) -> None:
        editor = self.user({"dnsfinding": ["view", "change"]})
        self.client.force_login(editor)
        url = reverse(f"{API}:dnsfinding-removal-candidate", kwargs={"pk": self.unused(self.gone).pk})
        self.assertEqual(self.client.post(url, {}, content_type="application/json").status_code, 404)


class ReportApiTest(ViewTestCase):
    def test_unused_list_filters_and_why(self) -> None:
        self.client.force_login(self.admin)
        url = reverse(f"{API}:report-unused-list")
        data = self.client.get(url).json()
        names = {row["details"]["fqdn"] for row in data["results"]}
        self.assertTrue({"gone.example.com.", "-dash.example.com."} <= names)
        row = next(r for r in data["results"] if r["details"]["fqdn"] == "gone.example.com.")
        self.assertTrue(row["why"])
        self.assertIn("disposition", row)
        data = self.client.get(url, {"q": "gone", "reason": codes.NO_NETBOX_IP, "rrtype": "A"}).json()
        self.assertEqual([r["details"]["fqdn"] for r in data["results"]], ["gone.example.com."])
        self.assertEqual(self.client.get(url, {"score_min": "abc"}).status_code, 400)
        detail = reverse(f"{API}:report-unused-detail", kwargs={"pk": self.unused(self.gone).pk})
        self.assertEqual(self.client.get(detail).status_code, 200)

    def test_read_only(self) -> None:
        self.client.force_login(self.admin)
        url = reverse(f"{API}:report-unused-list")
        self.assertEqual(self.client.post(url, {}, content_type="application/json").status_code, 405)

    def test_keep_action_logs_object_change(self) -> None:
        finding = self.unused(self.gone)
        self.client.force_login(self.admin)
        url = reverse(f"{API}:dnsfinding-keep", kwargs={"pk": finding.pk})
        missing = self.client.post(url, {"comment": "x"}, content_type="application/json")
        self.assertEqual(missing.status_code, 400)
        past = self.client.post(
            url,
            {"comment": "x", "suppressed_until": (timezone.now() - timedelta(days=1)).isoformat()},
            content_type="application/json",
        )
        self.assertEqual(past.status_code, 400)
        until = (timezone.now() + timedelta(days=10)).isoformat()
        response = self.client.post(
            url, {"comment": "keep it", "suppressed_until": until}, content_type="application/json"
        )
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(response.json()["disposition"]["value"], "keep")
        self.assertTrue(
            ObjectChange.objects.filter(
                changed_object_type=ObjectType.objects.get_for_model(DNSFinding), changed_object_id=finding.pk
            ).exists()
        )

    def test_removal_and_assign_actions(self) -> None:
        finding = self.unused(self.gone)
        self.client.force_login(self.admin)
        url = reverse(f"{API}:dnsfinding-removal-candidate", kwargs={"pk": finding.pk})
        self.assertEqual(self.client.post(url, {"comment": "go"}, content_type="application/json").status_code, 200)
        url = reverse(f"{API}:dnsfinding-assign", kwargs={"pk": finding.pk})
        response = self.client.post(url, {"assigned_to": self.admin.pk}, content_type="application/json")
        self.assertEqual(response.status_code, 200)
        finding.refresh_from_db()
        self.assertEqual((finding.disposition, finding.assigned_to_id), ("remove", self.admin.pk))
        response = self.client.post(url, {"assigned_to": None}, content_type="application/json")
        finding.refresh_from_db()
        self.assertIsNone(finding.assigned_to_id)

    def test_finding_list_still_refuses_create(self) -> None:
        self.client.force_login(self.admin)
        response = self.client.post(reverse(f"{API}:dnsfinding-list"), {}, content_type="application/json")
        self.assertEqual(response.status_code, 405)

    def test_disposition_writable_by_patch(self) -> None:
        finding = self.unused(self.gone)
        self.client.force_login(self.admin)
        url = reverse(f"{API}:dnsfinding-detail", kwargs={"pk": finding.pk})
        response = self.client.patch(url, {"disposition": "remove"}, content_type="application/json")
        self.assertEqual(response.status_code, 200, response.content)
        finding.refresh_from_db()
        self.assertEqual(finding.disposition, "remove")
        data = self.client.get(reverse(f"{API}:dnsfinding-list"), {"disposition": "remove"}).json()
        self.assertEqual(data["count"], 1)


class OtherPagesTest(ViewTestCase):
    def test_index_and_kind_pages(self) -> None:
        body = self.get(self.admin, reverse(f"plugins:{APP}:reports")).content.decode()
        self.assertIn(str(codes.kind_label(codes.KIND_UNUSED)), body)
        self.assertIn("?kind=replica_divergence", body)
        for kind in codes.CONSISTENCY_KINDS:
            self.get(self.admin, reverse(f"plugins:{APP}:report_kind", kwargs={"kind": kind}))
        self.get(self.admin, reverse(f"plugins:{APP}:report_kind", kwargs={"kind": "nonsense"}), status=404)
        self.get(self.admin, reverse(f"plugins:{APP}:report_kind", kwargs={"kind": codes.KIND_UNUSED}), status=404)
        response = self.get(
            self.admin, reverse(f"plugins:{APP}:report_kind", kwargs={"kind": "ttl_low"}) + "?download=csv"
        )
        self.assertIn("text/csv", response["Content-Type"])

    def test_change_feed_filters(self) -> None:
        rrset = self.gone.rrset
        make_change(rrset, fqdn="gone.example.com.", rrtype=1, source=self.src, is_vip=True)
        make_change(self.used.rrset, fqdn="used.example.com.", rrtype=1, source=self.src)
        url = reverse(f"plugins:{APP}:change_feed")
        body = self.get(self.admin, url).content.decode()
        self.assertIn("gone.example.com.", body)
        self.assertIn("Windows DNS does not report who changed a record", body)
        body = self.get(self.admin, f"{url}?vip=true").content.decode()
        self.assertIn("gone.example.com.", body)
        self.assertNotIn("used.example.com.", body)
        for query in (
            f"zone_id={self.fwd.pk}",
            f"view_id={self.dns_view.pk}",
            f"source_id={self.src.pk}",
            "action=added",
            "type=A",
            "at_after=2020-01-01T00:00:00Z&at_before=2099-01-01T00:00:00Z",
        ):
            self.assertIn("gone.example.com.", self.get(self.admin, f"{url}?{query}").content.decode(), query)
        self.assertNotIn("gone.example.com.", self.get(self.admin, f"{url}?zone_id={self.rev.pk}").content.decode())

    def test_history_tabs(self) -> None:
        make_change(self.used.rrset, fqdn="used.example.com.", rrtype=1)
        make_change(self.gone.rrset, fqdn="gone.example.com.", rrtype=1)
        rrset_url = reverse(f"plugins:{APP}:dnsrrset_dns_changes", kwargs={"pk": self.used.rrset_id})
        body = self.get(self.admin, rrset_url).content.decode()
        self.assertIn("used.example.com.", body)
        self.assertNotIn("gone.example.com.", body)
        ip_url = reverse("ipam:ipaddress_dns_changes", kwargs={"pk": self.used_ip.pk})
        body = self.get(self.admin, ip_url).content.decode()
        self.assertIn("used.example.com.", body)
        self.assertNotIn("gone.example.com.", body)
        vm, _addresses = self.vm("vm-tab")
        self.get(self.admin, reverse("virtualization:virtualmachine_dns_changes", kwargs={"pk": vm.pk}))
        device = self.device("dev-tab")
        self.get(self.admin, reverse("dcim:device_dns_changes", kwargs={"pk": device.pk}))

    def test_history_tab_needs_change_and_record_permission(self) -> None:
        user = self.user({"ipam.ipaddress": ["view"], "dnsrecord": ["view"]})
        self.get(user, reverse("ipam:ipaddress_dns_changes", kwargs={"pk": self.used_ip.pk}), status=403)

    def test_why_panel(self) -> None:
        url = reverse(f"plugins:{APP}:dnsrecord", kwargs={"pk": self.gone.pk})
        body = self.get(self.admin, url).content.decode()
        self.assertIn("Report findings", body)
        self.assertIn(str(codes.reason_label(codes.NO_NETBOX_IP)), body)
        url = reverse(f"plugins:{APP}:dnsrrset", kwargs={"pk": self.gone.rrset_id})
        self.assertIn("Report findings", self.get(self.admin, url).content.decode())
        viewer = self.user({"dnsrecord": ["view"], "dnsrrset": ["view"]})
        url = reverse(f"plugins:{APP}:dnsrecord", kwargs={"pk": self.gone.pk})
        self.assertNotIn("Report findings", self.get(viewer, url).content.decode())

    def test_widget(self) -> None:
        request = RequestFactory().get("/")
        request.user = self.admin
        html = UnusedRecordsWidget().render(request)
        self.assertIn(str(codes.reason_label(codes.NO_NETBOX_IP)), html)
        self.assertIn("example.com.", html)
        request.user = self.user({"dnsrecord": ["view"]})
        self.assertIn("You do not have permission", UnusedRecordsWidget().render(request))
