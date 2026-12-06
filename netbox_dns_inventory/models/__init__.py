"""Models of NetBox DNS Inventory."""

from .changes import DNSRecordChange
from .correlation import IPAssociation
from .dns import DNSRecord, DNSRecordSighting, DNSRRset, DNSView, DNSZone, ZoneGroup
from .findings import DNSFinding
from .sources import DNSSource, SourceZoneState, SyncRun

__all__ = (
    "DNSFinding",
    "DNSRRset",
    "DNSRecord",
    "DNSRecordChange",
    "DNSRecordSighting",
    "DNSSource",
    "DNSView",
    "DNSZone",
    "IPAssociation",
    "SourceZoneState",
    "SyncRun",
    "ZoneGroup",
)
