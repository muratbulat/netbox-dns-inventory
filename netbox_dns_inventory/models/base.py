"""Base class for sync-owned inventory models."""

from typing import Any

from django.db import models
from django.urls import reverse
from utilities.querysets import RestrictedQuerySet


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
