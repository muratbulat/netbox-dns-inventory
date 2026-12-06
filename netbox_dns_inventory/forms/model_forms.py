"""Create and edit forms for the configuration models."""

from typing import Any

from django import forms
from django.utils.translation import gettext_lazy as _
from extras.models import Tag
from ipam.models import VRF
from netbox.forms import NetBoxModelForm, OrganizationalModelForm, PrimaryModelForm
from tenancy.models import Tenant
from users.models import User
from utilities.forms.fields import DynamicModelChoiceField, JSONField
from utilities.forms.rendering import FieldSet
from utilities.forms.widgets import DateTimePicker

from netbox_dns_inventory.models import DNSFinding, DNSSource, DNSView, DNSZone, ZoneGroup

__all__ = (
    "DNSFindingForm",
    "DNSSourceForm",
    "DNSViewForm",
    "DNSZoneForm",
    "ZoneGroupForm",
)


class DNSViewForm(PrimaryModelForm):
    vrf = DynamicModelChoiceField(queryset=VRF.objects.all(), required=False, label=_("VRF"))
    tenant = DynamicModelChoiceField(queryset=Tenant.objects.all(), required=False, label=_("Tenant"))
    environment_tag = DynamicModelChoiceField(queryset=Tag.objects.all(), required=False, label=_("Environment tag"))

    fieldsets = (
        FieldSet("name", "kind", "description", "tags", name=_("DNS view")),
        FieldSet("vrf", "environment_tag", "tenant", name=_("Scope")),
    )

    class Meta:
        model = DNSView
        fields = ("name", "kind", "vrf", "environment_tag", "tenant", "description", "owner", "comments", "tags")


def provider_choices() -> list[tuple[str, str]]:
    """Choices of the installed providers (evaluated when a form is built, so new providers show up)."""
    from netbox_dns_inventory.providers.registry import available_providers  # noqa: PLC0415

    return [(key, key) for key in sorted(available_providers())]


class DNSSourceForm(PrimaryModelForm):
    provider = forms.ChoiceField(label=_("Provider"), choices=())
    view = DynamicModelChoiceField(queryset=DNSView.objects.all(), label=_("View"))
    zone_group = DynamicModelChoiceField(queryset=ZoneGroup.objects.all(), required=False, label=_("Zone group"))
    vrf = DynamicModelChoiceField(queryset=VRF.objects.all(), required=False, label=_("VRF"))
    tenant = DynamicModelChoiceField(queryset=Tenant.objects.all(), required=False, label=_("Tenant"))
    environment_tag = DynamicModelChoiceField(queryset=Tag.objects.all(), required=False, label=_("Environment tag"))
    config = JSONField(
        required=False,
        label=_("Configuration"),
        help_text=_("Provider settings as a JSON object. Must not contain secrets; use a secret reference instead."),
    )

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        choices = provider_choices()
        current = self.instance.provider if self.instance and self.instance.pk else ""
        if current and current not in dict(choices):
            choices.append((current, current))  # keep an installed-then-removed provider editable
        self.fields["provider"].choices = [("", "---------"), *choices]

    fieldsets = (
        FieldSet("name", "provider", "view", "zone_group", "description", "tags", name=_("DNS source")),
        FieldSet("config", "secret_ref", name=_("Connection")),
        FieldSet("enabled", "sync_interval", "priority", "stale_after", name=_("Synchronization")),
        FieldSet("vrf", "environment_tag", "tenant", name=_("Scope")),
    )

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


class ZoneGroupForm(OrganizationalModelForm):
    fieldsets = (FieldSet("name", "slug", "description", "tags", name=_("Zone group")),)

    class Meta:
        model = ZoneGroup
        fields = ("name", "slug", "description", "owner", "comments", "tags")


class DNSZoneForm(NetBoxModelForm):
    view = DynamicModelChoiceField(queryset=DNSView.objects.all(), label=_("View"))
    group = DynamicModelChoiceField(queryset=ZoneGroup.objects.all(), required=False, label=_("Zone group"))

    fieldsets = (
        FieldSet("view", "name", "kind", "group", "tags", name=_("DNS zone")),
        FieldSet("dnssec_signed", name=_("Attributes")),
    )

    class Meta:
        model = DNSZone
        fields = ("view", "name", "kind", "group", "dnssec_signed", "tags")


class DNSFindingForm(NetBoxModelForm):
    """Workflow fields only: findings are detected by the sync engine, so what was detected is not editable."""

    assigned_to = DynamicModelChoiceField(queryset=User.objects.all(), required=False, label=_("Assigned to"))

    fieldsets = (FieldSet("status", "assigned_to", "suppressed_until", "ack_comment", "tags", name=_("Workflow")),)

    class Meta:
        model = DNSFinding
        fields = ("status", "assigned_to", "suppressed_until", "ack_comment", "tags")
        widgets = {"suppressed_until": DateTimePicker()}
