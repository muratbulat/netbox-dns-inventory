"""Navigation menu for NetBox DNS Inventory."""

from django.utils.translation import gettext_lazy as _
from netbox.plugins import PluginMenu, PluginMenuButton, PluginMenuItem

APP = "netbox_dns_inventory"


def _item(model: str, label: object, *, add: bool = False) -> PluginMenuItem:
    """Menu item for a model's list view; configuration models also get an add button."""
    buttons: tuple[PluginMenuButton, ...] = ()
    if add:
        buttons = (
            PluginMenuButton(
                link=f"plugins:{APP}:{model}_add",
                title=_("Add"),
                icon_class="mdi mdi-plus-thick",
                permissions=[f"{APP}.add_{model}"],
            ),
        )
    return PluginMenuItem(
        link=f"plugins:{APP}:{model}_list",
        link_text=label,
        permissions=[f"{APP}.view_{model}"],
        buttons=buttons,
    )


menu = PluginMenu(
    label=_("DNS Inventory"),
    groups=(
        (
            _("Overview"),
            (
                PluginMenuItem(
                    link=f"plugins:{APP}:home",
                    link_text=_("Overview"),
                    auth_required=True,
                ),
            ),
        ),
        (
            _("Sources"),
            (
                _item("dnssource", _("Sources"), add=True),
                _item("syncrun", _("Sync runs")),
                PluginMenuItem(
                    link=f"plugins:{APP}:health",
                    link_text=_("Source health"),
                    permissions=[f"{APP}.view_dnssource"],
                ),
            ),
        ),
        (
            _("DNS"),
            (
                _item("dnsview", _("Views"), add=True),
                _item("zonegroup", _("Zone groups"), add=True),
                _item("dnszone", _("Zones"), add=True),
                _item("dnsrrset", _("RRsets")),
                _item("dnsrecord", _("Records")),
                _item("dnsrecordsighting", _("Sightings")),
            ),
        ),
        (
            _("Correlation"),
            (_item("ipassociation", _("IP associations")),),
        ),
        (
            _("Load balancing"),
            (
                _item("loadbalancer", _("Load balancers"), add=True),
                _item("loadbalancervip", _("VIPs"), add=True),
                _item("loadbalancermember", _("Members"), add=True),
            ),
        ),
        (
            _("Reports"),
            (
                PluginMenuItem(
                    link=f"plugins:{APP}:reports",
                    link_text=_("All reports"),
                    permissions=[f"{APP}.view_dnsfinding"],
                ),
                PluginMenuItem(
                    link=f"plugins:{APP}:report_unused",
                    link_text=_("Unused DNS Records"),
                    permissions=[f"{APP}.view_dnsfinding"],
                ),
                PluginMenuItem(
                    link=f"plugins:{APP}:change_feed",
                    link_text=_("Change feed"),
                    permissions=[f"{APP}.view_dnsrecordchange"],
                ),
            ),
        ),
        (
            _("Activity"),
            (
                _item("dnsrecordchange", _("Record changes")),
                _item("dnsfinding", _("Findings")),
            ),
        ),
    ),
    icon_class="mdi mdi-dns",
)
