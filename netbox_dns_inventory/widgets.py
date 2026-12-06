"""Dashboard widget: open unused-record candidates per reason and per zone (documented ``register_widget`` API)."""

from __future__ import annotations

from typing import Any

from django.db.models import Count
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils.translation import gettext_lazy as _
from extras.dashboard.widgets import DashboardWidget, register_widget

from .choices import DNSFindingStatusChoices as Status
from .models import DNSFinding
from .reports import codes
from .reports.visibility import visible_findings

__all__ = ("UnusedRecordsWidget",)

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
