"""Findings visible together with their target (A15).

A finding copies the name and data of its target into ``details``. Report pages, report exports, the report API, the
"why" panel, the dashboard widget and the digest therefore list a finding only when the user may view the finding
**and** its target: a record (and its record set, see ADR-0009), a record set, a zone, or a NetBox object. Findings
without a target, or with a target of another type, are only listed for superusers.
"""

from __future__ import annotations

from typing import Any

from django.contrib.contenttypes.models import ContentType
from django.db.models import Q

from netbox_dns_inventory.models import DNSRecord, DNSRRset, DNSZone

__all__ = ("REPORT_TARGET_MODELS", "visible_findings")

REPORT_TARGET_MODELS = (DNSRecord, DNSRRset, DNSZone)


def visible_findings(queryset: Any, user: Any) -> Any:
    """Narrow a finding queryset (already restricted to ``user``) to findings whose target the user may view."""
    if user is None:
        return queryset
    allowed = Q()
    for model in REPORT_TARGET_MODELS:
        object_type = ContentType.objects.get_for_model(model)
        base = model.objects.all()
        visible = base.restrict(user, "view")
        if visible is base:  # unconstrained: every target of this type is visible
            allowed |= Q(object_type=object_type)
        else:
            allowed |= Q(object_type=object_type, object_id__in=visible.values("pk"))
    if getattr(user, "is_superuser", False):
        allowed |= ~Q(object_type__in=[ContentType.objects.get_for_model(m) for m in REPORT_TARGET_MODELS])
        allowed |= Q(object_type__isnull=True)
    return queryset.filter(allowed)
