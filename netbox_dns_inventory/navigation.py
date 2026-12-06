"""Navigation menu for NetBox DNS Inventory."""

from django.utils.translation import gettext_lazy as _
from netbox.plugins import PluginMenu, PluginMenuItem

menu = PluginMenu(
    label=_("DNS Inventory"),
    groups=(
        (
            _("Overview"),
            (
                PluginMenuItem(
                    link="plugins:netbox_dns_inventory:home",
                    link_text=_("Overview"),
                    auth_required=True,
                ),
            ),
        ),
    ),
    icon_class="mdi mdi-dns",
)
