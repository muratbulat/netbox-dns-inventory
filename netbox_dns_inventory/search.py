"""Global search indexes.

Sources, views, zones, load balancers and VIPs are indexed when ``global_search`` is enabled (default). Record sets and records are written
with set-based SQL by the sync engine, which bypasses NetBox's search-cache signals, so their indexes are opt-in
through ``global_search_records`` (default off) and are only as fresh as the last save of each object.
"""

from netbox.plugins import get_plugin_config
from netbox.search import SearchIndex

from .models import DNSRecord, DNSRRset, DNSSource, DNSView, DNSZone, LoadBalancer, LoadBalancerVIP


class DNSSourceIndex(SearchIndex):
    model = DNSSource
    fields = (
        ("name", 100),
        ("provider", 300),
        ("description", 500),
        ("comments", 5000),
    )
    display_attrs = ("provider", "view", "status", "description")


class DNSViewIndex(SearchIndex):
    model = DNSView
    fields = (
        ("name", 100),
        ("description", 500),
        ("comments", 5000),
    )
    display_attrs = ("kind", "description")


class DNSZoneIndex(SearchIndex):
    model = DNSZone
    fields = (("name", 100),)
    display_attrs = ("view", "kind")


class DNSRRsetIndex(SearchIndex):
    model = DNSRRset
    fields = (("fqdn", 100),)
    display_attrs = ("zone", "rrtype")


class DNSRecordIndex(SearchIndex):
    model = DNSRecord
    fields = (
        ("rdata_text", 200),
        ("target_ci", 200),
    )
    display_attrs = ("rrset", "state", "ttl")


class LoadBalancerIndex(SearchIndex):
    model = LoadBalancer
    fields = (
        ("name", 100),
        ("description", 500),
        ("comments", 5000),
    )
    display_attrs = ("kind", "origin", "description")


class LoadBalancerVIPIndex(SearchIndex):
    model = LoadBalancerVIP
    fields = (
        ("name", 100),
        ("description", 500),
        ("comments", 5000),
    )
    display_attrs = ("load_balancer", "ip_address", "protocol", "port")


CONFIG_INDEXES = [DNSSourceIndex, DNSViewIndex, DNSZoneIndex, LoadBalancerIndex, LoadBalancerVIPIndex]
RECORD_INDEXES = [DNSRRsetIndex, DNSRecordIndex]
ALL_INDEXES = CONFIG_INDEXES + RECORD_INDEXES


def get_indexes(global_search: bool, global_search_records: bool = False) -> list[type[SearchIndex]]:
    """Return the search indexes to register: none when ``global_search`` is disabled; record indexes are opt-in."""
    if not global_search:
        return []
    return list(CONFIG_INDEXES) + (list(RECORD_INDEXES) if global_search_records else [])


indexes = get_indexes(
    bool(get_plugin_config("netbox_dns_inventory", "global_search", True)),
    bool(get_plugin_config("netbox_dns_inventory", "global_search_records", False)),
)
