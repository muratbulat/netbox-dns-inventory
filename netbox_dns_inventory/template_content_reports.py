"""The "why" panel of report findings on record and record set pages (documented ``PluginTemplateExtension`` API).

Nothing is rendered for users without ``view_dnsfinding``; the findings shown are restricted to the user (A15).
"""

from __future__ import annotations

from typing import Any

from netbox.plugins import PluginTemplateExtension

from .reports import codes
from .reports.export import why_lines

__all__ = ("FindingWhyPanel", "template_extensions")

FINDING_PERMISSION = "netbox_dns_inventory.view_dnsfinding"


class FindingWhyPanel(PluginTemplateExtension):
    models = ["netbox_dns_inventory.dnsrecord", "netbox_dns_inventory.dnsrrset"]

    def right_page(self) -> Any:
        from .views_reports import findings_for_record  # noqa: PLC0415  (views import the URL machinery)

        user = self.context["request"].user
        if not user.has_perm(FINDING_PERMISSION):
            return ""
        obj = self.context["object"]
        if obj._meta.model_name == "dnsrecord":
            record_ids, rrset_ids = [obj.pk], [obj.rrset_id]
        else:
            record_ids, rrset_ids = list(obj.records.values_list("pk", flat=True)), [obj.pk]
        findings = [
            {"finding": finding, "label": codes.kind_label(finding.kind), "lines": why_lines(finding)}
            for finding in findings_for_record(record_ids, rrset_ids, user)[:20]
        ]
        return self.render("netbox_dns_inventory/reports/why_panel.html", extra_context={"findings": findings})


template_extensions = [FindingWhyPanel]
