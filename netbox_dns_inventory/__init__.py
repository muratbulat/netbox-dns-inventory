"""NetBox DNS Inventory: read-only, vendor-independent DNS inventory for NetBox."""

from netbox.plugins import PluginConfig

__version__ = "0.1.0"


class DNSInventoryConfig(PluginConfig):
    name = "netbox_dns_inventory"
    verbose_name = "DNS Inventory"
    description = "Read-only, vendor-independent DNS inventory for NetBox."
    version = __version__
    base_url = "dns-inventory"
    min_version = "4.7.0"
    max_version = "4.7.99"
    default_settings: dict[str, object] = {}


config = DNSInventoryConfig
