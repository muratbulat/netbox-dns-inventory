"""Buttons on plugin detail pages (documented ``PluginTemplateExtension`` API)."""

from typing import Any

from django.urls import reverse
from netbox.plugins import PluginTemplateExtension

from . import ui
from .choices import SyncRunStatusChoices
from .correlation import names_for_object
from .template_content_reports import template_extensions as report_extensions


class DNSSourceSyncButtons(PluginTemplateExtension):
    models = ["netbox_dns_inventory.dnssource"]

    def buttons(self) -> Any:
        obj = self.context["object"]
        user = self.context["request"].user
        if not user.has_perm("netbox_dns_inventory.run_sync_dnssource", obj):
            return ""
        return self.render("netbox_dns_inventory/buttons/sync.html", extra_context={"source": obj})


class SyncRunApproveButton(PluginTemplateExtension):
    models = ["netbox_dns_inventory.syncrun"]

    def buttons(self) -> Any:
        obj = self.context["object"]
        user = self.context["request"].user
        if obj.status != SyncRunStatusChoices.STATUS_HELD or not user.has_perm(
            "netbox_dns_inventory.approve_syncrun", obj
        ):
            return ""
        return self.render("netbox_dns_inventory/buttons/approve.html", extra_context={"run": obj})


SERVICE_PANEL_NAMES = 10


class ServiceDNSNames(PluginTemplateExtension):
    """Names that reach the IP addresses of a service (compact); nothing is rendered without ``view_dnsrecord``."""

    models = ["ipam.service"]

    def right_page(self) -> Any:
        user = self.context["request"].user
        if not ui.can_view_dns(user):
            return ""
        service = self.context["object"]
        result = names_for_object(service, user, limit=SERVICE_PANEL_NAMES * 5)
        names = [*result.direct, *result.via_nat, *(n for g in result.via_vip for n in g.names)]
        seen: set[tuple[str, int]] = set()
        unique = []
        for name in names:
            key = (name.fqdn, name.rrset.pk)
            if key not in seen:
                seen.add(key)
                unique.append(name)
        first_ip = next((ip for ip in result.ip_addresses if ip.pk), None)
        tab_url = None
        if first_ip is not None:
            tab_url = reverse("ipam:ipaddress_dns", kwargs={"pk": first_ip.pk})
        return self.render(
            "netbox_dns_inventory/panels/service_names.html",
            extra_context={
                "names": unique[:SERVICE_PANEL_NAMES],
                "total": len(unique),
                "more": max(len(unique) - SERVICE_PANEL_NAMES, 0) or result.truncated,
                "vips": result.vips,
                "tab_url": tab_url,
            },
        )


template_extensions = [DNSSourceSyncButtons, SyncRunApproveButton, ServiceDNSNames, *report_extensions]
