"""GraphQL filters. Configuration models extend the NetBox model filters; inventory models use the plain base."""

from typing import TYPE_CHECKING, Annotated

import strawberry
import strawberry_django
from netbox.graphql.filters import (
    BaseModelFilter,
    NetBoxModelFilter,
    OrganizationalModelFilter,
    PrimaryModelFilter,
    register_filter,
)
from strawberry_django import FilterLookup, StrFilterLookup

from netbox_dns_inventory import models

if TYPE_CHECKING:
    from ipam.graphql.filters import IPAddressFilter, PrefixFilter, VRFFilter

__all__ = (
    "DNSFindingFilter",
    "DNSRRsetFilter",
    "DNSRecordChangeFilter",
    "DNSRecordFilter",
    "DNSRecordSightingFilter",
    "DNSSourceFilter",
    "DNSViewFilter",
    "DNSZoneFilter",
    "IPAssociationFilter",
    "LoadBalancerFilter",
    "LoadBalancerMemberFilter",
    "LoadBalancerVIPFilter",
    "SourceZoneStateFilter",
    "SyncRunFilter",
    "ZoneGroupFilter",
)

_SELF = "netbox_dns_inventory.graphql.filters"


@register_filter(models.DNSView, lookups=True)
class DNSViewFilter(PrimaryModelFilter):
    name: StrFilterLookup | None = strawberry_django.filter_field()
    kind: StrFilterLookup | None = strawberry_django.filter_field()


@register_filter(models.ZoneGroup, lookups=True)
class ZoneGroupFilter(OrganizationalModelFilter):
    pass


@register_filter(models.DNSSource, lookups=True)
class DNSSourceFilter(PrimaryModelFilter):
    name: StrFilterLookup | None = strawberry_django.filter_field()
    provider: StrFilterLookup | None = strawberry_django.filter_field()
    enabled: FilterLookup[bool] | None = strawberry_django.filter_field()
    status: StrFilterLookup | None = strawberry_django.filter_field()
    view: Annotated["DNSViewFilter", strawberry.lazy(_SELF)] | None = strawberry_django.filter_field()
    vrf: Annotated["VRFFilter", strawberry.lazy("ipam.graphql.filters")] | None = strawberry_django.filter_field()


@register_filter(models.DNSZone, lookups=True)
class DNSZoneFilter(NetBoxModelFilter):
    name: StrFilterLookup | None = strawberry_django.filter_field()
    name_ci: StrFilterLookup | None = strawberry_django.filter_field()
    kind: StrFilterLookup | None = strawberry_django.filter_field()
    is_reverse: FilterLookup[bool] | None = strawberry_django.filter_field()
    dnssec_signed: FilterLookup[bool] | None = strawberry_django.filter_field()
    view: Annotated["DNSViewFilter", strawberry.lazy(_SELF)] | None = strawberry_django.filter_field()


@register_filter(models.DNSFinding, lookups=True)
class DNSFindingFilter(NetBoxModelFilter):
    kind: StrFilterLookup | None = strawberry_django.filter_field()
    reason_code: StrFilterLookup | None = strawberry_django.filter_field()
    severity: StrFilterLookup | None = strawberry_django.filter_field()
    status: StrFilterLookup | None = strawberry_django.filter_field()
    disposition: StrFilterLookup | None = strawberry_django.filter_field()
    fingerprint: StrFilterLookup | None = strawberry_django.filter_field()


@register_filter(models.SyncRun, lookups=True)
class SyncRunFilter(BaseModelFilter):
    mode: StrFilterLookup | None = strawberry_django.filter_field()
    status: StrFilterLookup | None = strawberry_django.filter_field()
    source: Annotated["DNSSourceFilter", strawberry.lazy(_SELF)] | None = strawberry_django.filter_field()


@register_filter(models.SourceZoneState, lookups=True)
class SourceZoneStateFilter(BaseModelFilter):
    last_attempt_status: StrFilterLookup | None = strawberry_django.filter_field()
    source: Annotated["DNSSourceFilter", strawberry.lazy(_SELF)] | None = strawberry_django.filter_field()
    zone: Annotated["DNSZoneFilter", strawberry.lazy(_SELF)] | None = strawberry_django.filter_field()


@register_filter(models.DNSRRset, lookups=True)
class DNSRRsetFilter(BaseModelFilter):
    fqdn: StrFilterLookup | None = strawberry_django.filter_field()
    fqdn_ci: StrFilterLookup | None = strawberry_django.filter_field()
    is_wildcard: FilterLookup[bool] | None = strawberry_django.filter_field()
    zone: Annotated["DNSZoneFilter", strawberry.lazy(_SELF)] | None = strawberry_django.filter_field()


@register_filter(models.DNSRecord, lookups=True)
class DNSRecordFilter(BaseModelFilter):
    rdata_text: StrFilterLookup | None = strawberry_django.filter_field()
    target_ci: StrFilterLookup | None = strawberry_django.filter_field()
    state: StrFilterLookup | None = strawberry_django.filter_field()
    standard: FilterLookup[bool] | None = strawberry_django.filter_field()
    rrset: Annotated["DNSRRsetFilter", strawberry.lazy(_SELF)] | None = strawberry_django.filter_field()


@register_filter(models.DNSRecordSighting, lookups=True)
class DNSRecordSightingFilter(BaseModelFilter):
    server: StrFilterLookup | None = strawberry_django.filter_field()
    scope: StrFilterLookup | None = strawberry_django.filter_field()
    record: Annotated["DNSRecordFilter", strawberry.lazy(_SELF)] | None = strawberry_django.filter_field()
    source: Annotated["DNSSourceFilter", strawberry.lazy(_SELF)] | None = strawberry_django.filter_field()


@register_filter(models.IPAssociation, lookups=True)
class IPAssociationFilter(BaseModelFilter):
    state: StrFilterLookup | None = strawberry_django.filter_field()
    pinned: StrFilterLookup | None = strawberry_django.filter_field()
    reason: StrFilterLookup | None = strawberry_django.filter_field()
    record: Annotated["DNSRecordFilter", strawberry.lazy(_SELF)] | None = strawberry_django.filter_field()
    ip_address: Annotated["IPAddressFilter", strawberry.lazy("ipam.graphql.filters")] | None = (
        strawberry_django.filter_field()
    )
    prefix: Annotated["PrefixFilter", strawberry.lazy("ipam.graphql.filters")] | None = strawberry_django.filter_field()


@register_filter(models.DNSRecordChange, lookups=True)
class DNSRecordChangeFilter(BaseModelFilter):
    action: StrFilterLookup | None = strawberry_django.filter_field()
    server: StrFilterLookup | None = strawberry_django.filter_field()
    is_vip: FilterLookup[bool] | None = strawberry_django.filter_field()
    rrset: Annotated["DNSRRsetFilter", strawberry.lazy(_SELF)] | None = strawberry_django.filter_field()


@register_filter(models.LoadBalancer, lookups=True)
class LoadBalancerFilter(PrimaryModelFilter):
    name: StrFilterLookup | None = strawberry_django.filter_field()
    kind: StrFilterLookup | None = strawberry_django.filter_field()
    origin: StrFilterLookup | None = strawberry_django.filter_field()


@register_filter(models.LoadBalancerVIP, lookups=True)
class LoadBalancerVIPFilter(PrimaryModelFilter):
    name: StrFilterLookup | None = strawberry_django.filter_field()
    protocol: StrFilterLookup | None = strawberry_django.filter_field()
    port: FilterLookup[int] | None = strawberry_django.filter_field()
    origin: StrFilterLookup | None = strawberry_django.filter_field()
    load_balancer: Annotated["LoadBalancerFilter", strawberry.lazy(_SELF)] | None = strawberry_django.filter_field()
    ip_address: Annotated["IPAddressFilter", strawberry.lazy("ipam.graphql.filters")] | None = (
        strawberry_django.filter_field()
    )


@register_filter(models.LoadBalancerMember, lookups=True)
class LoadBalancerMemberFilter(PrimaryModelFilter):
    state: StrFilterLookup | None = strawberry_django.filter_field()
    origin: StrFilterLookup | None = strawberry_django.filter_field()
    match: StrFilterLookup | None = strawberry_django.filter_field()
    port: FilterLookup[int] | None = strawberry_django.filter_field()
    vip: Annotated["LoadBalancerVIPFilter", strawberry.lazy(_SELF)] | None = strawberry_django.filter_field()
