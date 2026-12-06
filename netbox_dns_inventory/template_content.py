"""Buttons on plugin detail pages (documented ``PluginTemplateExtension`` API)."""

from typing import Any

from netbox.plugins import PluginTemplateExtension

from .choices import SyncRunStatusChoices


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


template_extensions = [DNSSourceSyncButtons, SyncRunApproveButton]
