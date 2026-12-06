"""Dashboard widgets (documented ``register_widget`` API): unused-record candidates, source health, 24 h changes."""

from __future__ import annotations

from typing import Any

from django.db.models import Count
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils.translation import gettext_lazy as _
from extras.dashboard.widgets import DashboardWidget, register_widget

from . import health
from .choices import DNSFindingStatusChoices as Status
from .choices import DNSRecordChangeActionChoices
from .models import DNSFinding
from .reports import codes
from .reports.visibility import visible_findings
from .views_topology import source_rows

__all__ = ("ChangesWidget", "SourceHealthWidget", "UnusedRecordsWidget")

TOP_ZONES = 10


@register_widget
class UnusedRecordsWidget(DashboardWidget):
    default_title = _("Unused DNS records")
    description = _("Open unused-record candidates per reason and per zone.")
    template_name = "netbox_dns_inventory/reports/widget.html"
    width = 6
    height = 4

    def render(self, request: Any) -> str:
        user = request.user
        allowed = user.has_perm("netbox_dns_inventory.view_dnsfinding")
        reasons: list[dict[str, Any]] = []
        zones: list[dict[str, Any]] = []
        if allowed:
            queryset = visible_findings(
                DNSFinding.objects.restrict(user, "view").filter(
                    kind=codes.KIND_UNUSED, status__in=(Status.STATUS_OPEN, Status.STATUS_ACKNOWLEDGED)
                ),
                user,
            )
            per_reason = dict(queryset.values_list("reason_code").annotate(n=Count("pk")).order_by())
            reasons = [
                {"code": code, "label": codes.reason_label(code), "count": per_reason[code]}
                for code in codes.UNUSED_REASONS
                if per_reason.get(code)
            ]
            zones = [
                {"zone_id": zone_id, "zone": zone, "count": n}
                for zone_id, zone, n in queryset.values_list("details__zone_id", "details__zone")
                .annotate(n=Count("pk"))
                .order_by("-n")[:TOP_ZONES]
            ]
        return str(
            render_to_string(
                self.template_name,
                {
                    "allowed": allowed,
                    "reasons": reasons,
                    "zones": zones,
                    "report_url": reverse("plugins:netbox_dns_inventory:report_unused"),
                },
            )
        )


@register_widget
class SourceHealthWidget(DashboardWidget):
    """Per source: status, last success, last run duration, records, failures among the newest runs."""

    default_title = _("DNS source health")
    description = _("Status, last success, duration, records and recent failures of every DNS source.")
    template_name = "netbox_dns_inventory/widgets/source_health.html"
    width = 6
    height = 4

    def render(self, request: Any) -> str:
        user = request.user
        allowed = user.has_perm("netbox_dns_inventory.view_dnssource")
        rows = source_rows(health.source_health(user)) if allowed else []
        return str(
            render_to_string(
                self.template_name,
                {
                    "allowed": allowed,
                    "rows": rows,
                    "window": health.recent_runs(),
                    "health_url": reverse("plugins:netbox_dns_inventory:health"),
                },
            )
        )


@register_widget
class ChangesWidget(DashboardWidget):
    """Record changes of the last 24 hours per action."""

    default_title = _("DNS changes (last 24 hours)")
    description = _("Number of DNS record changes per action in the last 24 hours.")
    template_name = "netbox_dns_inventory/widgets/changes.html"
    width = 4
    height = 3

    def render(self, request: Any) -> str:
        user = request.user
        allowed = user.has_perm("netbox_dns_inventory.view_dnsrecordchange")
        counts = health.changes_last_24h(user) if allowed else {}
        rows = [
            {"action": value, "label": label, "count": counts.get(value, 0)}
            for value, label, *_rest in DNSRecordChangeActionChoices.CHOICES
        ]
        return str(
            render_to_string(
                self.template_name,
                {
                    "allowed": allowed,
                    "rows": rows,
                    "total": sum(counts.values()),
                    "feed_url": reverse("plugins:netbox_dns_inventory:change_feed"),
                },
            )
        )
