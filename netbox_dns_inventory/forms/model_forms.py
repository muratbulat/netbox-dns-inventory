"""Create and edit forms for the configuration models."""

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


class DNSSourceForm(PrimaryModelForm):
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
        FieldSet("is_reverse", "dnssec_signed", name=_("Attributes")),
    )

    class Meta:
        model = DNSZone
        fields = ("view", "name", "kind", "group", "is_reverse", "dnssec_signed", "tags")


class DNSFindingForm(NetBoxModelForm):
    view = DynamicModelChoiceField(queryset=DNSView.objects.all(), required=False, label=_("View"))
    assigned_to = DynamicModelChoiceField(queryset=User.objects.all(), required=False, label=_("Assigned to"))
    details = JSONField(required=False, label=_("Details"))

    fieldsets = (
        FieldSet("kind", "reason_code", "severity", "score", "view", "fingerprint", "tags", name=_("Finding")),
        FieldSet("status", "assigned_to", "suppressed_until", "ack_comment", name=_("Workflow")),
        FieldSet("first_seen", "last_seen", "details", name=_("Detection")),
    )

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
        widgets = {
            "first_seen": DateTimePicker(),
            "last_seen": DateTimePicker(),
            "suppressed_until": DateTimePicker(),
        }
