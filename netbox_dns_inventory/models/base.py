"""Base class for sync-owned inventory models."""

from typing import Any

from django.apps import apps
from django.db import models
from django.urls import reverse
from utilities.querysets import RestrictedQuerySet


class LinkedVisibilityQuerySet(RestrictedQuerySet):
    """
    ``RestrictedQuerySet`` for rows that expose the data of other rows (documented API only).

    Derived inventory models (sightings, IP associations, change history, records) show or copy the FQDN and data of a
    record or record set. A user who may not view that record must not see these rows either, however the permission
    on the derived model itself is written. ``restrict()`` therefore also keeps only the rows whose linked objects
    the user may view, with a sub-query on the linked model's own restricted queryset. When the user is unconstrained
    on a linked model the filter is skipped, so rows whose link was set to NULL (a deleted record) stay visible then
    and only then.

    ``linked_visibility`` maps a relation name of the model to the linked model label.
    """

    linked_visibility: dict[str, str] = {}

    def restrict(self, user: Any, action: str = "view") -> Any:
        queryset = super().restrict(user, action)
        if action != "view":
            return queryset
        for field, label in self.linked_visibility.items():
            base = apps.get_model(label).objects.all()
            visible = base.restrict(user, "view")
            if visible is base:  # RestrictedQuerySet.restrict() returns the queryset itself when unconstrained
                continue
            queryset = queryset.filter(**{f"{field}__in": visible.values("pk")})
        return queryset


class RecordLinkedQuerySet(LinkedVisibilityQuerySet):
    linked_visibility = {"record": "netbox_dns_inventory.DNSRecord"}


class RecordSetLinkedQuerySet(LinkedVisibilityQuerySet):
    linked_visibility = {"rrset": "netbox_dns_inventory.DNSRRset"}


class RecordAndSetLinkedQuerySet(LinkedVisibilityQuerySet):
    linked_visibility = {"record": "netbox_dns_inventory.DNSRecord", "rrset": "netbox_dns_inventory.DNSRRset"}


class InventoryModel(models.Model):
    """
    Plain Django model for data written by the sync engine (ADR-0006).

    It supports NetBox object permissions through ``RestrictedQuerySet`` but is not change-logged and has no tags or
    custom fields. It is read-only in the UI, REST API and GraphQL.
    """

    objects = RestrictedQuerySet.as_manager()

    class Meta:
        abstract = True

    def get_absolute_url(self) -> str:
        opts = self._meta
        return str(reverse(f"plugins:{opts.app_label}:{opts.model_name}", args=[self.pk]))


def hex_or_none(value: Any) -> str | None:
    """Hex representation of a binary column value (``bytes`` or ``memoryview``)."""
    if value is None:
        return None
    return bytes(value).hex()


def choice_color(choices: Any, value: str) -> str | None:
    """Color name of a choice value in a NetBox ChoiceSet, or None."""
    color = choices.colors.get(value)
    return str(color) if color else None
