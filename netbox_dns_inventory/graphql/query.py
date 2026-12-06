"""Top-level GraphQL query fields."""

import strawberry
import strawberry_django

from .types import (
    DNSFindingType,
    DNSRecordChangeType,
    DNSRecordSightingType,
    DNSRecordType,
    DNSRRsetType,
    DNSSourceType,
    DNSViewType,
    DNSZoneType,
    IPAssociationType,
    SourceZoneStateType,
    SyncRunType,
    ZoneGroupType,
)

__all__ = ("DNSInventoryQuery",)


@strawberry.type(name="Query")
class DNSInventoryQuery:
    dns_view: DNSViewType = strawberry_django.field()
    dns_view_list: list[DNSViewType] = strawberry_django.field()

    dns_source: DNSSourceType = strawberry_django.field()
    dns_source_list: list[DNSSourceType] = strawberry_django.field()

    dns_zone_group: ZoneGroupType = strawberry_django.field()
    dns_zone_group_list: list[ZoneGroupType] = strawberry_django.field()

    dns_zone: DNSZoneType = strawberry_django.field()
    dns_zone_list: list[DNSZoneType] = strawberry_django.field()

    dns_finding: DNSFindingType = strawberry_django.field()
    dns_finding_list: list[DNSFindingType] = strawberry_django.field()

    dns_sync_run: SyncRunType = strawberry_django.field()
    dns_sync_run_list: list[SyncRunType] = strawberry_django.field()

    dns_source_zone_state: SourceZoneStateType = strawberry_django.field()
    dns_source_zone_state_list: list[SourceZoneStateType] = strawberry_django.field()

    dns_rrset: DNSRRsetType = strawberry_django.field()
    dns_rrset_list: list[DNSRRsetType] = strawberry_django.field()

    dns_record: DNSRecordType = strawberry_django.field()
    dns_record_list: list[DNSRecordType] = strawberry_django.field()

    dns_record_sighting: DNSRecordSightingType = strawberry_django.field()
    dns_record_sighting_list: list[DNSRecordSightingType] = strawberry_django.field()

    dns_ip_association: IPAssociationType = strawberry_django.field()
    dns_ip_association_list: list[IPAssociationType] = strawberry_django.field()

    dns_record_change: DNSRecordChangeType = strawberry_django.field()
    dns_record_change_list: list[DNSRecordChangeType] = strawberry_django.field()
