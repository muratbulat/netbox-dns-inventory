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
    default_settings: dict[str, object] = {
        # Add DNS sources, views, zones, record sets and records to NetBox global search. Disable on very large
        # inventories to keep the search cache small.
        "global_search": True,
    }
    graphql_schema = "graphql.schema"


config = DNSInventoryConfig
