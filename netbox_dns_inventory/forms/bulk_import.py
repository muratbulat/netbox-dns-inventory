"""Bulk import forms (CSV, JSON, YAML) for the configuration models."""

from typing import Any

from django.utils.translation import gettext_lazy as _
from extras.models import Tag
from ipam.models import VRF
from netbox.forms import NetBoxModelImportForm, OrganizationalModelImportForm, PrimaryModelImportForm
from tenancy.models import Tenant
from users.models import User
from utilities.forms.fields import CSVChoiceField, CSVModelChoiceField, SlugField

from netbox_dns_inventory.choices import (
    DNSFindingSeverityChoices,
    DNSFindingStatusChoices,
    DNSViewKindChoices,
    DNSZoneKindChoices,
)
from netbox_dns_inventory.models import DNSFinding, DNSSource, DNSView, DNSZone, ZoneGroup

__all__ = (
    "DNSFindingImportForm",
    "DNSSourceImportForm",
    "DNSViewImportForm",
    "DNSZoneImportForm",
    "ZoneGroupImportForm",
)


class DNSViewImportForm(PrimaryModelImportForm):
    kind = CSVChoiceField(label=_("Kind"), choices=DNSViewKindChoices, required=False)
    vrf = CSVModelChoiceField(
        label=_("VRF"), queryset=VRF.objects.all(), to_field_name="name", required=False, help_text=_("VRF name")
    )
    tenant = CSVModelChoiceField(
        label=_("Tenant"),
        queryset=Tenant.objects.all(),
        to_field_name="name",
        required=False,
        help_text=_("Tenant name"),
    )
    environment_tag = CSVModelChoiceField(
        label=_("Environment tag"),
        queryset=Tag.objects.all(),
        to_field_name="name",
        required=False,
        help_text=_("Tag name"),
    )

    class Meta:
        model = DNSView
        fields = ("name", "kind", "vrf", "environment_tag", "tenant", "description", "owner", "comments", "tags")


class _DefaultingImportMixin:
    """Let empty CSV cells (or absent columns) of numeric fields fall back to the model default."""

    default_fields: tuple[str, ...] = ()
    fields: dict[str, Any]
    cleaned_data: dict[str, Any]
    _meta: Any

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        for name in self.default_fields:
            if name in self.fields:
                self.fields[name].required = False

    def _default_for(self, name: str) -> Any:
        value = self.cleaned_data.get(name)
        if value in (None, ""):
            return self._meta.model._meta.get_field(name).get_default()
        return value


class DNSSourceImportForm(_DefaultingImportMixin, PrimaryModelImportForm):
    default_fields = ("priority", "stale_after")
    view = CSVModelChoiceField(
        label=_("View"), queryset=DNSView.objects.all(), to_field_name="name", help_text=_("View name")
    )
    zone_group = CSVModelChoiceField(
        label=_("Zone group"),
        queryset=ZoneGroup.objects.all(),
        to_field_name="name",
        required=False,
        help_text=_("Zone group name"),
    )
    vrf = CSVModelChoiceField(
        label=_("VRF"), queryset=VRF.objects.all(), to_field_name="name", required=False, help_text=_("VRF name")
    )
    tenant = CSVModelChoiceField(
        label=_("Tenant"),
        queryset=Tenant.objects.all(),
        to_field_name="name",
        required=False,
        help_text=_("Tenant name"),
    )
    environment_tag = CSVModelChoiceField(
        label=_("Environment tag"),
        queryset=Tag.objects.all(),
        to_field_name="name",
        required=False,
        help_text=_("Tag name"),
    )

    def clean_priority(self) -> Any:
        return self._default_for("priority")

    def clean_stale_after(self) -> Any:
        return self._default_for("stale_after")

    class Meta:
        model = DNSSource
        fields = (
            "name",
            "provider",
            "view",
            "zone_group",
            "config",
            "secret_ref",
            "vrf",
            "environment_tag",
            "tenant",
            "enabled",
            "sync_interval",
            "priority",
            "stale_after",
            "description",
            "owner",
            "comments",
            "tags",
        )


class ZoneGroupImportForm(OrganizationalModelImportForm):
    slug = SlugField()

    class Meta:
        model = ZoneGroup
        fields = ("name", "slug", "description", "owner", "comments", "tags")


class DNSZoneImportForm(NetBoxModelImportForm):
    view = CSVModelChoiceField(
        label=_("View"), queryset=DNSView.objects.all(), to_field_name="name", help_text=_("View name")
    )
    kind = CSVChoiceField(label=_("Kind"), choices=DNSZoneKindChoices, required=False)
    group = CSVModelChoiceField(
        label=_("Zone group"),
        queryset=ZoneGroup.objects.all(),
        to_field_name="name",
        required=False,
        help_text=_("Zone group name"),
    )

    class Meta:
        model = DNSZone
        fields = ("view", "name", "kind", "group", "is_reverse", "dnssec_signed", "tags")


class DNSFindingImportForm(_DefaultingImportMixin, NetBoxModelImportForm):
    default_fields = ("score",)

    severity = CSVChoiceField(label=_("Severity"), choices=DNSFindingSeverityChoices, required=False)
    status = CSVChoiceField(label=_("Status"), choices=DNSFindingStatusChoices, required=False)
    view = CSVModelChoiceField(
        label=_("View"),
        queryset=DNSView.objects.all(),
        to_field_name="name",
        required=False,
        help_text=_("View name"),
    )
    assigned_to = CSVModelChoiceField(
        label=_("Assigned to"),
        queryset=User.objects.all(),
        to_field_name="username",
        required=False,
        help_text=_("Username"),
    )

    def clean_score(self) -> Any:
        return self._default_for("score")

    class Meta:
        model = DNSFinding
        fields = (
            "kind",
            "reason_code",
            "severity",
            "score",
            "view",
            "fingerprint",
            "details",
            "status",
            "assigned_to",
            "first_seen",
            "last_seen",
            "suppressed_until",
            "ack_comment",
            "tags",
        )
