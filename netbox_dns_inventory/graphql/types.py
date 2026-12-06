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
    SourceZoneStateFilter,
    SyncRunFilter,
    ZoneGroupFilter,
)

if TYPE_CHECKING:
    from extras.graphql.types import TagType
    from ipam.graphql.types import IPAddressType, PrefixType, VRFType
    from netbox.graphql.types import ObjectTypeType
    from tenancy.graphql.types import TenantType
    from users.graphql.types import UserType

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
