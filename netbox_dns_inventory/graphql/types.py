"""GraphQL output types. Every type restricts its queryset to the objects the requesting user may view.

Relations are annotated explicitly with lazy references, as NetBox core types do, so that strawberry-django does not
fall back to its generic model type.
"""

from typing import TYPE_CHECKING, Annotated, Any

import strawberry
import strawberry_django
from django.core.exceptions import ObjectDoesNotExist
from django.utils.translation import gettext_lazy as _
from netbox.graphql.types import (
    BaseObjectType,
    NetBoxObjectType,
    OrganizationalObjectType,
    PrimaryObjectType,
    register_type,
)

from netbox_dns_inventory import models
from netbox_dns_inventory.visibility import can_view_object

from .filters import (
    DNSFindingFilter,
    DNSRecordChangeFilter,
    DNSRecordFilter,
    DNSRecordSightingFilter,
    DNSRRsetFilter,
    DNSSourceFilter,
    DNSViewFilter,
    DNSZoneFilter,
    IPAssociationFilter,
    LoadBalancerFilter,
    LoadBalancerMemberFilter,
    LoadBalancerVIPFilter,
    SourceZoneStateFilter,
    SyncRunFilter,
    ZoneGroupFilter,
)

if TYPE_CHECKING:
    from dcim.graphql.types import DeviceType
    from extras.graphql.types import TagType
    from ipam.graphql.types import IPAddressType, PrefixType, VRFType
    from netbox.graphql.types import ContentTypeType, ObjectTypeType
    from tenancy.graphql.types import TenantType
    from users.graphql.types import UserType
    from virtualization.graphql.types import VirtualMachineType

__all__ = (
    "DNSFindingType",
    "DNSRRsetType",
    "DNSRecordChangeType",
    "DNSRecordSightingType",
    "DNSRecordType",
    "DNSSourceType",
    "DNSViewType",
    "DNSZoneType",
    "IPAssociationType",
    "LoadBalancerMemberType",
    "LoadBalancerType",
    "LoadBalancerVIPType",
    "SourceZoneStateType",
    "SyncRunType",
    "ZoneGroupType",
)

_HERE = "netbox_dns_inventory.graphql.types"


def _safe_display(obj: Any) -> str:
    """``str(obj)``, falling back to the primary key when the object's name needs a related object the requesting
    user may not view (related objects are restricted, so they can be absent from the result)."""
    try:
        return str(obj)
    except ObjectDoesNotExist:
        return f"{obj._meta.verbose_name} {obj.pk}"


@register_type(models.DNSView, fields="__all__", filters=DNSViewFilter, pagination=True)
class DNSViewType(PrimaryObjectType):
    vrf: Annotated["VRFType", strawberry.lazy("ipam.graphql.types")] | None
    tenant: Annotated["TenantType", strawberry.lazy("tenancy.graphql.types")] | None
    environment_tag: Annotated["TagType", strawberry.lazy("extras.graphql.types")] | None


@register_type(models.ZoneGroup, fields="__all__", filters=ZoneGroupFilter, pagination=True)
class ZoneGroupType(OrganizationalObjectType):
    pass


@register_type(models.DNSSource, fields="__all__", filters=DNSSourceFilter, pagination=True)
class DNSSourceType(PrimaryObjectType):
    view: Annotated["DNSViewType", strawberry.lazy(_HERE)] | None
    zone_group: Annotated["ZoneGroupType", strawberry.lazy(_HERE)] | None
    vrf: Annotated["VRFType", strawberry.lazy("ipam.graphql.types")] | None
    tenant: Annotated["TenantType", strawberry.lazy("tenancy.graphql.types")] | None
    environment_tag: Annotated["TagType", strawberry.lazy("extras.graphql.types")] | None


@register_type(models.DNSZone, fields="__all__", filters=DNSZoneFilter, pagination=True)
class DNSZoneType(NetBoxObjectType):
    view: Annotated["DNSViewType", strawberry.lazy(_HERE)] | None
    group: Annotated["ZoneGroupType", strawberry.lazy(_HERE)] | None


@register_type(models.DNSFinding, fields="__all__", filters=DNSFindingFilter, pagination=True)
class DNSFindingType(NetBoxObjectType):
    object_type: Annotated["ObjectTypeType", strawberry.lazy("netbox.graphql.types")] | None
    view: Annotated["DNSViewType", strawberry.lazy(_HERE)] | None
    assigned_to: Annotated["UserType", strawberry.lazy("users.graphql.types")] | None


@register_type(models.SyncRun, exclude=["job"], filters=SyncRunFilter, pagination=True)
class SyncRunType(BaseObjectType):
    source: Annotated["DNSSourceType", strawberry.lazy(_HERE)] | None
    approved_by: Annotated["UserType", strawberry.lazy("users.graphql.types")] | None

    @strawberry_django.field(only=["started"])
    def display(self) -> str:
        # Own columns only: str(run) names the source, which the user may not be allowed to view.
        return f"{_('sync run')} {self.pk} @ {self.started:%Y-%m-%d %H:%M:%S}"


@register_type(models.SourceZoneState, fields="__all__", filters=SourceZoneStateFilter, pagination=True)
class SourceZoneStateType(BaseObjectType):
    source: Annotated["DNSSourceType", strawberry.lazy(_HERE)] | None
    zone: Annotated["DNSZoneType", strawberry.lazy(_HERE)] | None
    last_complete_run: Annotated["SyncRunType", strawberry.lazy(_HERE)] | None

    @strawberry_django.field(only=["scope"])
    def display(self) -> str:
        # Own columns only: str(state) names the source and the zone, which the user may not be allowed to view.
        suffix = f" [{self.scope}]" if self.scope else ""
        return f"{_('source zone state')} {self.pk}{suffix}"


@register_type(models.DNSRRset, exclude=["content_hash"], filters=DNSRRsetFilter, pagination=True)
class DNSRRsetType(BaseObjectType):
    zone: Annotated["DNSZoneType", strawberry.lazy(_HERE)] | None

    @strawberry_django.field(only=["content_hash"])
    def content_hash(self) -> str | None:
        return str(self.content_hash_hex) if self.content_hash_hex else None

    @strawberry_django.field(only=["rrtype"])
    def rrtype_name(self) -> str:
        return str(self.rrtype_name)


@register_type(models.DNSRecord, exclude=["rdata_digest"], filters=DNSRecordFilter, pagination=True)
class DNSRecordType(BaseObjectType):
    rrset: Annotated["DNSRRsetType", strawberry.lazy(_HERE)] | None

    @strawberry_django.field
    def display(self) -> str:
        return _safe_display(self)

    @strawberry_django.field(only=["rdata_digest"])
    def rdata_digest(self) -> str | None:
        return str(self.rdata_digest_hex) if self.rdata_digest_hex else None


@register_type(models.DNSRecordSighting, fields="__all__", filters=DNSRecordSightingFilter, pagination=True)
class DNSRecordSightingType(BaseObjectType):
    record: Annotated["DNSRecordType", strawberry.lazy(_HERE)] | None
    source: Annotated["DNSSourceType", strawberry.lazy(_HERE)] | None
    last_run: Annotated["SyncRunType", strawberry.lazy(_HERE)] | None


@register_type(models.IPAssociation, fields="__all__", filters=IPAssociationFilter, pagination=True)
class IPAssociationType(BaseObjectType):
    record: Annotated["DNSRecordType", strawberry.lazy(_HERE)] | None
    vrf: Annotated["VRFType", strawberry.lazy("ipam.graphql.types")] | None
    ip_address: Annotated["IPAddressType", strawberry.lazy("ipam.graphql.types")] | None
    prefix: Annotated["PrefixType", strawberry.lazy("ipam.graphql.types")] | None


@register_type(models.DNSRecordChange, fields="__all__", filters=DNSRecordChangeFilter, pagination=True)
class DNSRecordChangeType(BaseObjectType):
    rrset: Annotated["DNSRRsetType", strawberry.lazy(_HERE)] | None
    record: Annotated["DNSRecordType", strawberry.lazy(_HERE)] | None
    run: Annotated["SyncRunType", strawberry.lazy(_HERE)] | None
    source: Annotated["DNSSourceType", strawberry.lazy(_HERE)] | None


def _visible_target(obj: Any, info: Any) -> Any:
    """A generic-relation target, or None when the requesting user may not view it."""
    if obj is None:
        return None
    return obj if can_view_object(info.context.request.user, obj) else None


@register_type(models.LoadBalancer, fields="__all__", filters=LoadBalancerFilter, pagination=True)
class LoadBalancerType(PrimaryObjectType):
    host_object_type: Annotated["ContentTypeType", strawberry.lazy("netbox.graphql.types")] | None
    tenant: Annotated["TenantType", strawberry.lazy("tenancy.graphql.types")] | None
    environment_tag: Annotated["TagType", strawberry.lazy("extras.graphql.types")] | None
    vips: list[Annotated["LoadBalancerVIPType", strawberry.lazy(_HERE)]]

    @strawberry_django.field(only=["host_object_type", "host_object_id"])
    def host(
        self, info: strawberry.Info
    ) -> (
        Annotated[
            Annotated["DeviceType", strawberry.lazy("dcim.graphql.types")]
            | Annotated["VirtualMachineType", strawberry.lazy("virtualization.graphql.types")],
            strawberry.union("DNSLoadBalancerHostType"),
        ]
        | None
    ):
        return _visible_target(self.host, info)


@register_type(models.LoadBalancerVIP, fields="__all__", filters=LoadBalancerVIPFilter, pagination=True)
class LoadBalancerVIPType(PrimaryObjectType):
    load_balancer: Annotated["LoadBalancerType", strawberry.lazy(_HERE)] | None
    ip_address: Annotated["IPAddressType", strawberry.lazy("ipam.graphql.types")] | None
    hostnames: list[str]
    members: list[Annotated["LoadBalancerMemberType", strawberry.lazy(_HERE)]]


@register_type(models.LoadBalancerMember, fields="__all__", filters=LoadBalancerMemberFilter, pagination=True)
class LoadBalancerMemberType(PrimaryObjectType):
    vip: Annotated["LoadBalancerVIPType", strawberry.lazy(_HERE)] | None
    target_object_type: Annotated["ContentTypeType", strawberry.lazy("netbox.graphql.types")] | None

    @strawberry_django.field(only=["target_object_type", "target_object_id"])
    def target(
        self, info: strawberry.Info
    ) -> (
        Annotated[
            Annotated["IPAddressType", strawberry.lazy("ipam.graphql.types")]
            | Annotated["VirtualMachineType", strawberry.lazy("virtualization.graphql.types")]
            | Annotated["DeviceType", strawberry.lazy("dcim.graphql.types")],
            strawberry.union("DNSLoadBalancerMemberTargetType"),
        ]
        | None
    ):
        return _visible_target(self.target, info)
