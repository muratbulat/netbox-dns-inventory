"""Filter sets for NetBox DNS Inventory (used by the UI and the REST API)."""

import ipaddress
from typing import Any

import django_filters
from core.models import Job, ObjectType
from django.db.models import BooleanField, Func, Q, QuerySet
from django.db.models.expressions import Value
from django.db.models.fields import GenericIPAddressField
from django.db.models.functions import Cast
from django.utils.translation import gettext_lazy as _
from extras.models import Tag
from ipam.models import VRF, IPAddress, Prefix
from netbox.filtersets import (
    BaseFilterSet,
    NetBoxModelFilterSet,
    OrganizationalModelFilterSet,
    PrimaryModelFilterSet,
)
from tenancy.models import Tenant
from users.models import User
from utilities.filters import MultiValueCharFilter, MultiValueContentTypeFilter
from utilities.filtersets import register_filterset

from .choices import (
    DNSFindingSeverityChoices,
    DNSFindingStatusChoices,
    DNSRecordChangeActionChoices,
    DNSRecordStateChoices,
    DNSSourceStatusChoices,
    DNSViewKindChoices,
    DNSZoneKindChoices,
    IPAssociationPinChoices,
    IPAssociationStateChoices,
    SyncRunModeChoices,
    SyncRunStatusChoices,
)
from .models import (
    DNSFinding,
    DNSRecord,
    DNSRecordChange,
    DNSRecordSighting,
    DNSRRset,
    DNSSource,
    DNSView,
    DNSZone,
    IPAssociation,
    SourceZoneState,
    SyncRun,
    ZoneGroup,
)

__all__ = (
    "DNSFindingFilterSet",
    "DNSRRsetFilterSet",
    "DNSRecordChangeFilterSet",
    "DNSRecordFilterSet",
    "DNSRecordSightingFilterSet",
    "DNSSourceFilterSet",
    "DNSViewFilterSet",
    "DNSZoneFilterSet",
    "IPAssociationFilterSet",
    "SourceZoneStateFilterSet",
    "SyncRunFilterSet",
    "ZoneGroupFilterSet",
)


class _ContainedBy(Func):
    """SQL ``a <<= b``: the address ``a`` lies inside, or equals, the network ``b`` (served by the GiST index)."""

    arg_joiner = " <<= "
    template = "(%(expressions)s)"
    output_field = BooleanField()


def _parse_network(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return None


class AddressFilterMixin(django_filters.FilterSet):
    """``address`` (exact, repeatable) and ``within`` (CIDR containment) filters for ``inet`` columns."""

    address = MultiValueCharFilter(method="filter_address", label=_("Address"))
    within = django_filters.CharFilter(
        method="filter_within",
        label=_("Address within network (CIDR)"),
    )

    def filter_address(self, queryset: QuerySet[Any], name: str, value: list[str]) -> QuerySet[Any]:
        if not value:
            return queryset
        addresses = []
        for item in value:
            try:
                addresses.append(str(ipaddress.ip_address(item.strip())))
            except ValueError:
                continue
        return queryset.filter(address__in=addresses) if addresses else queryset.none()

    def filter_within(self, queryset: QuerySet[Any], name: str, value: str) -> QuerySet[Any]:
        if not value:
            return queryset
        network = _parse_network(value)
        if network is None:
            return queryset.none()
        cidr = Cast(Value(str(network)), output_field=GenericIPAddressField())
        return queryset.filter(_ContainedBy("address", cidr))


def _multi(model: Any, label: Any, field_name: str | None = None) -> django_filters.ModelMultipleChoiceFilter:
    kwargs: dict[str, Any] = {"queryset": model.objects.all(), "label": label}
    if field_name:
        kwargs["field_name"] = field_name
    return django_filters.ModelMultipleChoiceFilter(**kwargs)


#
# Configuration models
#


@register_filterset
class DNSViewFilterSet(PrimaryModelFilterSet):
    kind = django_filters.MultipleChoiceFilter(choices=DNSViewKindChoices)
    vrf_id = _multi(VRF, _("VRF (ID)"))
    tenant_id = _multi(Tenant, _("Tenant (ID)"))
    environment_tag_id = _multi(Tag, _("Environment tag (ID)"))

    class Meta:
        model = DNSView
        fields = ("id", "name", "kind", "description")

    def search(self, queryset: QuerySet[Any], name: str, value: str) -> QuerySet[Any]:
        if not value.strip():
            return queryset
        return queryset.filter(
            Q(name__icontains=value) | Q(description__icontains=value) | Q(comments__icontains=value)
        )


@register_filterset
class DNSSourceFilterSet(PrimaryModelFilterSet):
    status = django_filters.MultipleChoiceFilter(choices=DNSSourceStatusChoices)
    view_id = _multi(DNSView, _("View (ID)"))
    zone_group_id = _multi(ZoneGroup, _("Zone group (ID)"))
    vrf_id = _multi(VRF, _("VRF (ID)"))
    tenant_id = _multi(Tenant, _("Tenant (ID)"))
    environment_tag_id = _multi(Tag, _("Environment tag (ID)"))

    class Meta:
        model = DNSSource
        fields = (
            "id",
            "name",
            "provider",
            "enabled",
            "sync_interval",
            "priority",
            "stale_after",
            "status",
            "last_success",
            "description",
        )

    def search(self, queryset: QuerySet[Any], name: str, value: str) -> QuerySet[Any]:
        if not value.strip():
            return queryset
        return queryset.filter(
            Q(name__icontains=value)
            | Q(provider__icontains=value)
            | Q(description__icontains=value)
            | Q(comments__icontains=value)
        )


@register_filterset
class ZoneGroupFilterSet(OrganizationalModelFilterSet):
    class Meta:
        model = ZoneGroup
        fields = ("id", "name", "slug", "description")


@register_filterset
class DNSZoneFilterSet(NetBoxModelFilterSet):
    kind = django_filters.MultipleChoiceFilter(choices=DNSZoneKindChoices)
    view_id = _multi(DNSView, _("View (ID)"))
    group_id = _multi(ZoneGroup, _("Zone group (ID)"))

    class Meta:
        model = DNSZone
        fields = ("id", "name", "name_ci", "kind", "is_reverse", "dnssec_signed")

    def search(self, queryset: QuerySet[Any], name: str, value: str) -> QuerySet[Any]:
        if not value.strip():
            return queryset
        return queryset.filter(name_ci__icontains=value.strip().lower())


@register_filterset
class DNSFindingFilterSet(NetBoxModelFilterSet):
    severity = django_filters.MultipleChoiceFilter(choices=DNSFindingSeverityChoices)
    status = django_filters.MultipleChoiceFilter(choices=DNSFindingStatusChoices)
    view_id = _multi(DNSView, _("View (ID)"))
    assigned_to_id = django_filters.ModelMultipleChoiceFilter(queryset=User.objects.all(), label=_("Assigned to (ID)"))
    object_type = MultiValueContentTypeFilter()
    object_type_id = django_filters.ModelMultipleChoiceFilter(
        queryset=ObjectType.objects.all(), field_name="object_type_id", label=_("Object type (ID)")
    )

    class Meta:
        model = DNSFinding
        fields = (
            "id",
            "kind",
            "reason_code",
            "score",
            "object_id",
            "fingerprint",
            "first_seen",
            "last_seen",
            "suppressed_until",
            "ack_comment",
        )

    def search(self, queryset: QuerySet[Any], name: str, value: str) -> QuerySet[Any]:
        if not value.strip():
            return queryset
        return queryset.filter(
            Q(kind__icontains=value)
            | Q(reason_code__icontains=value)
            | Q(fingerprint__icontains=value)
            | Q(ack_comment__icontains=value)
        )


#
# Inventory models (read-only; plain filter sets)
#


class _InventoryFilterSet(BaseFilterSet):
    q = django_filters.CharFilter(method="search", label=_("Search"))

    def search(self, queryset: QuerySet[Any], name: str, value: str) -> QuerySet[Any]:
        return queryset


@register_filterset
class SyncRunFilterSet(_InventoryFilterSet):
    mode = django_filters.MultipleChoiceFilter(choices=SyncRunModeChoices)
    status = django_filters.MultipleChoiceFilter(choices=SyncRunStatusChoices)
    source_id = _multi(DNSSource, _("Source (ID)"))
    approved_by_id = django_filters.ModelMultipleChoiceFilter(queryset=User.objects.all(), label=_("Approved by (ID)"))
    job_id = django_filters.ModelMultipleChoiceFilter(queryset=Job.objects.all(), label=_("Job (ID)"))

    class Meta:
        model = SyncRun
        fields = ("id", "started", "finished", "snapshot_digest", "approved_at")

    def search(self, queryset: QuerySet[Any], name: str, value: str) -> QuerySet[Any]:
        if not value.strip():
            return queryset
        return queryset.filter(Q(source__name__icontains=value) | Q(snapshot_digest__icontains=value))


@register_filterset
class SourceZoneStateFilterSet(_InventoryFilterSet):
    last_attempt_status = django_filters.MultipleChoiceFilter(choices=SyncRunStatusChoices)
    source_id = _multi(DNSSource, _("Source (ID)"))
    zone_id = _multi(DNSZone, _("Zone (ID)"))
    last_complete_run_id = _multi(SyncRun, _("Last complete run (ID)"))

    class Meta:
        model = SourceZoneState
        fields = ("id", "scope", "last_serial", "last_complete_at", "record_count", "skipped_runs")

    def search(self, queryset: QuerySet[Any], name: str, value: str) -> QuerySet[Any]:
        if not value.strip():
            return queryset
        return queryset.filter(Q(source__name__icontains=value) | Q(zone__name_ci__icontains=value.strip().lower()))


@register_filterset
class DNSRRsetFilterSet(_InventoryFilterSet):
    zone_id = _multi(DNSZone, _("Zone (ID)"))
    view_id = django_filters.ModelMultipleChoiceFilter(
        queryset=DNSView.objects.all(), field_name="zone__view_id", label=_("View (ID)")
    )
    under = django_filters.CharFilter(method="filter_under", label=_("Name at or below this domain"))

    class Meta:
        model = DNSRRset
        fields = ("id", "fqdn", "fqdn_ci", "fqdn_rev", "rrtype", "ttl_min", "ttl_max", "is_wildcard")

    def search(self, queryset: QuerySet[Any], name: str, value: str) -> QuerySet[Any]:
        if not value.strip():
            return queryset
        return queryset.filter(fqdn_ci__icontains=value.strip().lower())

    def filter_under(self, queryset: QuerySet[Any], name: str, value: str) -> QuerySet[Any]:
        labels = [label for label in value.strip().lower().strip(".").split(".") if label]
        if not labels:
            return queryset
        prefix = ".".join(reversed(labels))
        # fqdn_rev has no trailing dot: "com.example" matches "com.example" and "com.example.www".
        return queryset.filter(Q(fqdn_rev=prefix) | Q(fqdn_rev__startswith=f"{prefix}."))


@register_filterset
class DNSRecordFilterSet(AddressFilterMixin, _InventoryFilterSet):
    state = django_filters.MultipleChoiceFilter(choices=DNSRecordStateChoices)
    rrset_id = _multi(DNSRRset, _("Record set (ID)"))
    zone_id = django_filters.ModelMultipleChoiceFilter(
        queryset=DNSZone.objects.all(), field_name="rrset__zone_id", label=_("Zone (ID)")
    )
    view_id = django_filters.ModelMultipleChoiceFilter(
        queryset=DNSView.objects.all(), field_name="rrset__zone__view_id", label=_("View (ID)")
    )
    rrtype = django_filters.NumberFilter(field_name="rrset__rrtype", label=_("Record type"))

    class Meta:
        model = DNSRecord
        fields = (
            "id",
            "rdata_text",
            "ttl",
            "target_ci",
            "port",
            "priority",
            "standard",
            "first_seen",
            "last_seen",
            "stale_since",
        )

    def search(self, queryset: QuerySet[Any], name: str, value: str) -> QuerySet[Any]:
        value = value.strip()
        if not value:
            return queryset
        return queryset.filter(
            Q(rdata_text__icontains=value)
            | Q(target_ci__icontains=value.lower())
            | Q(rrset__fqdn_ci__icontains=value.lower())
        )


@register_filterset
class DNSRecordSightingFilterSet(_InventoryFilterSet):
    record_id = _multi(DNSRecord, _("Record (ID)"))
    source_id = _multi(DNSSource, _("Source (ID)"))
    last_run_id = _multi(SyncRun, _("Last run (ID)"))

    class Meta:
        model = DNSRecordSighting
        fields = ("id", "server", "scope", "ttl", "first_seen", "last_seen")

    def search(self, queryset: QuerySet[Any], name: str, value: str) -> QuerySet[Any]:
        if not value.strip():
            return queryset
        return queryset.filter(Q(server__icontains=value) | Q(scope__icontains=value))


@register_filterset
class IPAssociationFilterSet(AddressFilterMixin, _InventoryFilterSet):
    state = django_filters.MultipleChoiceFilter(choices=IPAssociationStateChoices)
    pinned = django_filters.MultipleChoiceFilter(choices=IPAssociationPinChoices)
    record_id = _multi(DNSRecord, _("Record (ID)"))
    vrf_id = _multi(VRF, _("VRF (ID)"))
    ip_address_id = _multi(IPAddress, _("IP address (ID)"))
    prefix_id = _multi(Prefix, _("Prefix (ID)"))

    class Meta:
        model = IPAssociation
        fields = ("id", "candidates", "reason", "computed_at")

    def search(self, queryset: QuerySet[Any], name: str, value: str) -> QuerySet[Any]:
        value = value.strip()
        if not value:
            return queryset
        return queryset.filter(
            Q(reason__icontains=value)
            | Q(record__rdata_text__icontains=value)
            | Q(record__rrset__fqdn_ci__icontains=value.lower())
        )


@register_filterset
class DNSRecordChangeFilterSet(_InventoryFilterSet):
    action = django_filters.MultipleChoiceFilter(choices=DNSRecordChangeActionChoices)
    rrset_id = _multi(DNSRRset, _("Record set (ID)"))
    record_id = _multi(DNSRecord, _("Record (ID)"))
    run_id = _multi(SyncRun, _("Sync run (ID)"))
    source_id = _multi(DNSSource, _("Source (ID)"))

    class Meta:
        model = DNSRecordChange
        fields = ("id", "server", "at", "fqdn", "rrtype", "zone_name", "view_name")

    def search(self, queryset: QuerySet[Any], name: str, value: str) -> QuerySet[Any]:
        if not value.strip():
            return queryset
        value = value.strip()
        return queryset.filter(
            Q(fqdn__icontains=value) | Q(rrset__fqdn_ci__icontains=value.lower()) | Q(server__icontains=value)
        )
