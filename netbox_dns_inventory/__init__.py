"""NetBox DNS Inventory: read-only, vendor-independent DNS inventory for NetBox."""

from netbox.plugins import PluginConfig

from .conf import DEFAULTS

__version__ = "1.0.0rc1"


class DNSInventoryConfig(PluginConfig):
    name = "netbox_dns_inventory"
    verbose_name = "DNS Inventory"
    description = "Read-only, vendor-independent DNS inventory for NetBox."
    version = __version__
    base_url = "dns-inventory"
    min_version = "4.7.0"
    max_version = "4.7.99"
    # Every setting and its default is documented in conf.py (deny-by-default values) and docs/configuration.md.
    default_settings: dict[str, object] = dict(DEFAULTS)
    graphql_schema = "graphql.schema"
    # Remembers the requesting user for the badge of the DNS tab (ViewTab badges receive only the object).
    middleware = ["netbox_dns_inventory.ui.UserCacheMiddleware"]

    def ready(self) -> None:
        super().ready()
        from . import retention, widgets  # noqa: PLC0415  (prune system job, dashboard widget)
        from .correlation import jobs as correlation_jobs  # noqa: PLC0415  (registers the system job)
        from .events import register_event_types  # noqa: PLC0415  (needs the app registry)
        from .reports import jobs as report_jobs  # noqa: PLC0415  (report and digest system jobs)
        from .sync import jobs  # noqa: PLC0415  (imports the job runner)

        register_event_types()


config = DNSInventoryConfig
