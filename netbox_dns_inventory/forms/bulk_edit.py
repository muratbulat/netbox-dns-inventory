"""Bulk edit forms for the configuration models."""

from django import forms
from django.utils.translation import gettext_lazy as _
from extras.models import Tag
from ipam.models import VRF
from netbox.forms import NetBoxModelBulkEditForm, OrganizationalModelBulkEditForm, PrimaryModelBulkEditForm
from tenancy.models import Tenant
from users.models import User
from utilities.forms import add_blank_choice
from utilities.forms.fields import DynamicModelChoiceField
from utilities.forms.rendering import FieldSet
from utilities.forms.widgets import BulkEditNullBooleanSelect, DateTimePicker

from netbox_dns_inventory.choices import (
    DNSFindingSeverityChoices,
    DNSFindingStatusChoices,
    DNSViewKindChoices,
    DNSZoneKindChoices,
)
from netbox_dns_inventory.models import DNSFinding, DNSSource, DNSView, DNSZone, ZoneGroup

__all__ = (
    "DNSFindingBulkEditForm",
    "DNSSourceBulkEditForm",
    "DNSViewBulkEditForm",
    "DNSZoneBulkEditForm",
    "ZoneGroupBulkEditForm",
)


class DNSViewBulkEditForm(PrimaryModelBulkEditForm):
    kind = forms.ChoiceField(label=_("Kind"), choices=add_blank_choice(DNSViewKindChoices), required=False)
    vrf = DynamicModelChoiceField(queryset=VRF.objects.all(), required=False, label=_("VRF"))
    tenant = DynamicModelChoiceField(queryset=Tenant.objects.all(), required=False, label=_("Tenant"))
    environment_tag = DynamicModelChoiceField(queryset=Tag.objects.all(), required=False, label=_("Environment tag"))

    model = DNSView
    fieldsets = (
        FieldSet("kind", "description"),
        FieldSet("vrf", "environment_tag", "tenant", name=_("Scope")),
    )
    nullable_fields = ("vrf", "environment_tag", "tenant", "description", "comments")


class DNSSourceBulkEditForm(PrimaryModelBulkEditForm):
    view = DynamicModelChoiceField(queryset=DNSView.objects.all(), required=False, label=_("View"))
    zone_group = DynamicModelChoiceField(queryset=ZoneGroup.objects.all(), required=False, label=_("Zone group"))
    vrf = DynamicModelChoiceField(queryset=VRF.objects.all(), required=False, label=_("VRF"))
    tenant = DynamicModelChoiceField(queryset=Tenant.objects.all(), required=False, label=_("Tenant"))
    environment_tag = DynamicModelChoiceField(queryset=Tag.objects.all(), required=False, label=_("Environment tag"))
    enabled = forms.NullBooleanField(label=_("Enabled"), required=False, widget=BulkEditNullBooleanSelect)
    sync_interval = forms.IntegerField(label=_("Sync interval (minutes)"), required=False, min_value=1)
    priority = forms.IntegerField(label=_("Priority"), required=False, min_value=0)
    stale_after = forms.IntegerField(label=_("Stale after (hours)"), required=False, min_value=1)

    model = DNSSource
    fieldsets = (
        FieldSet("view", "zone_group", "description", name=_("DNS source")),
        FieldSet("enabled", "sync_interval", "priority", "stale_after", name=_("Synchronization")),
        FieldSet("vrf", "environment_tag", "tenant", name=_("Scope")),
    )
    nullable_fields = ("zone_group", "vrf", "environment_tag", "tenant", "sync_interval", "description", "comments")


class ZoneGroupBulkEditForm(OrganizationalModelBulkEditForm):
    model = ZoneGroup
    fieldsets = (FieldSet("description"),)
    nullable_fields = ("description", "comments")


class DNSZoneBulkEditForm(NetBoxModelBulkEditForm):
    view = DynamicModelChoiceField(queryset=DNSView.objects.all(), required=False, label=_("View"))
    kind = forms.ChoiceField(label=_("Kind"), choices=add_blank_choice(DNSZoneKindChoices), required=False)
    group = DynamicModelChoiceField(queryset=ZoneGroup.objects.all(), required=False, label=_("Zone group"))
    is_reverse = forms.NullBooleanField(label=_("Reverse zone"), required=False, widget=BulkEditNullBooleanSelect)
    dnssec_signed = forms.NullBooleanField(label=_("DNSSEC signed"), required=False, widget=BulkEditNullBooleanSelect)

    model = DNSZone
    fieldsets = (FieldSet("view", "kind", "group", "is_reverse", "dnssec_signed"),)
    nullable_fields = ("group",)


class DNSFindingBulkEditForm(NetBoxModelBulkEditForm):
    severity = forms.ChoiceField(
        label=_("Severity"), choices=add_blank_choice(DNSFindingSeverityChoices), required=False
    )
    status = forms.ChoiceField(label=_("Status"), choices=add_blank_choice(DNSFindingStatusChoices), required=False)
    assigned_to = DynamicModelChoiceField(queryset=User.objects.all(), required=False, label=_("Assigned to"))
    suppressed_until = forms.DateTimeField(label=_("Suppressed until"), required=False, widget=DateTimePicker())
    ack_comment = forms.CharField(label=_("Acknowledgement comment"), required=False, widget=forms.Textarea)

    model = DNSFinding
    fieldsets = (FieldSet("severity", "status", "assigned_to", "suppressed_until", "ack_comment"),)
    nullable_fields = ("assigned_to", "suppressed_until", "ack_comment")
