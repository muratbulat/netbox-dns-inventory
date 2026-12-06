"""Global search indexes (behind the ``global_search`` plugin setting)."""

from netbox.plugins import get_plugin_config
from netbox.search import SearchIndex

from .models import DNSRecord, DNSRRset, DNSSource, DNSView, DNSZone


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


ALL_INDEXES = [DNSSourceIndex, DNSViewIndex, DNSZoneIndex, DNSRRsetIndex, DNSRecordIndex]


def get_indexes(global_search: bool) -> list[type[SearchIndex]]:
    """Return the search indexes to register: none when ``global_search`` is disabled."""
    return list(ALL_INDEXES) if global_search else []


indexes = get_indexes(bool(get_plugin_config("netbox_dns_inventory", "global_search", True)))
