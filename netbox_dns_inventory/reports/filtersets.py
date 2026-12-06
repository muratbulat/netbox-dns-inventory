"""Filter sets of the report pages, the report API and the change feed."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import django_filters
from django.db.models import Q, QuerySet
from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from dns import rdatatype
from extras.models import Tag

from netbox_dns_inventory.filtersets import DNSFindingFilterSet, DNSRecordChangeFilterSet
from netbox_dns_inventory.models import DNSView, DNSZone

from . import codes

__all__ = ("ChangeFeedFilterSet", "ReportFilterSet", "rrtype_codes")


def rrtype_codes(values: list[str]) -> list[int]:
    """Record type mnemonics or numbers as numeric codes; unknown entries are dropped."""
    result: list[int] = []
    for value in values:
        text = str(value).strip()
        if not text:
            continue
        try:
            result.append(int(text) if text.isdigit() else int(rdatatype.from_text(text.upper())))
        except (ValueError, rdatatype.UnknownRdatatype):
            continue
    return result


class ReportFilterSet(DNSFindingFilterSet):
    """Findings of the report pages. Record identity filters read the copy kept in ``details``."""

    reason = django_filters.MultipleChoiceFilter(
        choices=[(code, code) for code in codes.UNUSED_REASONS], method="filter_reason", label=_("Reason")
    )
    score_min = django_filters.NumberFilter(field_name="score", lookup_expr="gte", label=_("Minimum score"))
    score_max = django_filters.NumberFilter(field_name="score", lookup_expr="lte", label=_("Maximum score"))
    zone_id = django_filters.ModelMultipleChoiceFilter(
        queryset=DNSZone.objects.all(), method="filter_zone", label=_("Zone (ID)")
    )
    environment_tag_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Tag.objects.all(), field_name="view__environment_tag", label=_("Environment tag (ID)")
    )
    age_min_days = django_filters.NumberFilter(method="filter_age", label=_("Detected at least N days ago"))
    rrtype = django_filters.CharFilter(method="filter_rrtype", label=_("Record type"))

    def filter_reason(self, queryset: QuerySet[Any], name: str, value: list[str]) -> QuerySet[Any]:
        return queryset.filter(details__reasons__has_any_keys=list(value)) if value else queryset

    def filter_zone(self, queryset: QuerySet[Any], name: str, value: Any) -> QuerySet[Any]:
        ids = [zone.pk for zone in value]
        return queryset.filter(details__zone_id__in=ids) if ids else queryset

    def filter_age(self, queryset: QuerySet[Any], name: str, value: Any) -> QuerySet[Any]:
        if value is None:
            return queryset
        return queryset.filter(first_seen__lte=timezone.now() - timedelta(days=max(0, int(value))))

    def filter_rrtype(self, queryset: QuerySet[Any], name: str, value: str) -> QuerySet[Any]:
        types = rrtype_codes(value.replace(",", " ").split())
        return queryset.filter(details__rrtype__in=types) if types else queryset

    def search(self, queryset: QuerySet[Any], name: str, value: str) -> QuerySet[Any]:
        if not value.strip():
            return queryset
        value = value.strip()
        return queryset.filter(
            Q(details__fqdn__icontains=value)
            | Q(details__rdata__icontains=value)
            | Q(ack_comment__icontains=value)
            | Q(reason_code__icontains=value)
        )


class ChangeFeedFilterSet(DNSRecordChangeFilterSet):
    """The change feed: record changes by zone, view, source, action, VIP flag and time range."""

    zone_id = django_filters.ModelMultipleChoiceFilter(
        queryset=DNSZone.objects.all(), field_name="rrset__zone", label=_("Zone (ID)")
    )
    view_id = django_filters.ModelMultipleChoiceFilter(
        queryset=DNSView.objects.all(), field_name="rrset__zone__view", label=_("View (ID)")
    )
    vip = django_filters.BooleanFilter(field_name="is_vip", label=_("VIP"))
    at_after = django_filters.DateTimeFilter(field_name="at", lookup_expr="gte", label=_("At or after"))
    at_before = django_filters.DateTimeFilter(field_name="at", lookup_expr="lte", label=_("At or before"))
    type = django_filters.CharFilter(method="filter_type", label=_("Record type"))

    def filter_type(self, queryset: QuerySet[Any], name: str, value: str) -> QuerySet[Any]:
        types = rrtype_codes(value.replace(",", " ").split())
        return queryset.filter(rrtype__in=types) if types else queryset
