"""Filter forms for the list views."""

from typing import Any

from django import forms
from django.utils.translation import gettext_lazy as _
from extras.models import Tag
from ipam.models import VRF
from netbox.forms import NetBoxModelFilterSetForm, OrganizationalModelFilterSetForm, PrimaryModelFilterSetForm
from tenancy.models import Tenant
from users.models import User
from utilities.forms import BOOLEAN_WITH_BLANK_CHOICES
from utilities.forms.fields import DynamicModelMultipleChoiceField, TagFilterField
from utilities.forms.rendering import FieldSet

from netbox_dns_inventory.choices import (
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
from netbox_dns_inventory.models import (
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
    "DNSFindingFilterForm",
    "DNSRRsetFilterForm",
    "DNSRecordChangeFilterForm",
    "DNSRecordFilterForm",
    "DNSRecordSightingFilterForm",
    "DNSSourceFilterForm",
    "DNSViewFilterForm",
    "DNSZoneFilterForm",
    "IPAssociationFilterForm",
    "SourceZoneStateFilterForm",
    "SyncRunFilterForm",
    "ZoneGroupFilterForm",
)


def _multi(queryset: Any, label: Any) -> Any:
    return DynamicModelMultipleChoiceField(queryset=queryset, required=False, label=label)


def _bool(label: Any) -> Any:
    return forms.NullBooleanField(required=False, label=label, widget=forms.Select(choices=BOOLEAN_WITH_BLANK_CHOICES))


#
# Configuration models
#


class DNSViewFilterForm(PrimaryModelFilterSetForm):
    model = DNSView
    fieldsets = (
        FieldSet("q", "filter_id", "tag"),
        FieldSet("kind", name=_("DNS view")),
        FieldSet("vrf_id", "environment_tag_id", "tenant_id", name=_("Scope")),
        FieldSet("owner_group_id", "owner_id", name=_("Ownership")),
    )
    kind = forms.MultipleChoiceField(label=_("Kind"), choices=DNSViewKindChoices, required=False)
    vrf_id = _multi(VRF.objects.all(), _("VRF"))
    environment_tag_id = _multi(Tag.objects.all(), _("Environment tag"))
    tenant_id = _multi(Tenant.objects.all(), _("Tenant"))
    tag = TagFilterField(model)


class DNSSourceFilterForm(PrimaryModelFilterSetForm):
    model = DNSSource
    fieldsets = (
        FieldSet("q", "filter_id", "tag"),
        FieldSet("provider", "status", "enabled", "view_id", "zone_group_id", name=_("DNS source")),
        FieldSet("vrf_id", "environment_tag_id", "tenant_id", name=_("Scope")),
        FieldSet("owner_group_id", "owner_id", name=_("Ownership")),
    )
    provider = forms.CharField(label=_("Provider"), required=False)
    status = forms.MultipleChoiceField(label=_("Status"), choices=DNSSourceStatusChoices, required=False)
    enabled = _bool(_("Enabled"))
    view_id = _multi(DNSView.objects.all(), _("View"))
    zone_group_id = _multi(ZoneGroup.objects.all(), _("Zone group"))
    vrf_id = _multi(VRF.objects.all(), _("VRF"))
    environment_tag_id = _multi(Tag.objects.all(), _("Environment tag"))
    tenant_id = _multi(Tenant.objects.all(), _("Tenant"))
    tag = TagFilterField(model)


class ZoneGroupFilterForm(OrganizationalModelFilterSetForm):
    model = ZoneGroup
    fieldsets = (
        FieldSet("q", "filter_id", "tag"),
        FieldSet("owner_group_id", "owner_id", name=_("Ownership")),
    )
    tag = TagFilterField(model)


class DNSZoneFilterForm(NetBoxModelFilterSetForm):
    model = DNSZone
    fieldsets = (
        FieldSet("q", "filter_id", "tag"),
        FieldSet("view_id", "kind", "group_id", "is_reverse", "dnssec_signed", name=_("DNS zone")),
    )
    view_id = _multi(DNSView.objects.all(), _("View"))
    kind = forms.MultipleChoiceField(label=_("Kind"), choices=DNSZoneKindChoices, required=False)
    group_id = _multi(ZoneGroup.objects.all(), _("Zone group"))
    is_reverse = _bool(_("Reverse zone"))
    dnssec_signed = _bool(_("DNSSEC signed"))
    tag = TagFilterField(model)


class DNSFindingFilterForm(NetBoxModelFilterSetForm):
    model = DNSFinding
    fieldsets = (
        FieldSet("q", "filter_id", "tag"),
        FieldSet("kind", "severity", "status", "view_id", "assigned_to_id", name=_("Finding")),
    )
    kind = forms.CharField(label=_("Kind"), required=False)
    severity = forms.MultipleChoiceField(label=_("Severity"), choices=DNSFindingSeverityChoices, required=False)
    status = forms.MultipleChoiceField(label=_("Status"), choices=DNSFindingStatusChoices, required=False)
    view_id = _multi(DNSView.objects.all(), _("View"))
    assigned_to_id = _multi(User.objects.all(), _("Assigned to"))
    tag = TagFilterField(model)


#
# Inventory models
#


class SyncRunFilterForm(NetBoxModelFilterSetForm):
    model = SyncRun
    fieldsets = (
        FieldSet("q"),
        FieldSet("source_id", "mode", "status", name=_("Sync run")),
    )
    source_id = _multi(DNSSource.objects.all(), _("Source"))
    mode = forms.MultipleChoiceField(label=_("Mode"), choices=SyncRunModeChoices, required=False)
    status = forms.MultipleChoiceField(label=_("Status"), choices=SyncRunStatusChoices, required=False)


class SourceZoneStateFilterForm(NetBoxModelFilterSetForm):
    model = SourceZoneState
    fieldsets = (
        FieldSet("q"),
        FieldSet("source_id", "zone_id", "last_attempt_status", name=_("Source zone state")),
    )
    source_id = _multi(DNSSource.objects.all(), _("Source"))
    zone_id = _multi(DNSZone.objects.all(), _("Zone"))
    last_attempt_status = forms.MultipleChoiceField(
        label=_("Last attempt status"), choices=SyncRunStatusChoices, required=False
    )


class DNSRRsetFilterForm(NetBoxModelFilterSetForm):
    model = DNSRRset
    fieldsets = (
        FieldSet("q"),
        FieldSet("view_id", "zone_id", "rrtype", "under", "is_wildcard", name=_("Record set")),
    )
    view_id = _multi(DNSView.objects.all(), _("View"))
    zone_id = _multi(DNSZone.objects.all(), _("Zone"))
    rrtype = forms.IntegerField(label=_("Record type (number)"), required=False, min_value=0, max_value=65535)
    under = forms.CharField(label=_("At or below domain"), required=False)
    is_wildcard = _bool(_("Wildcard"))


class DNSRecordFilterForm(NetBoxModelFilterSetForm):
    model = DNSRecord
    fieldsets = (
        FieldSet("q"),
        FieldSet("view_id", "zone_id", "rrtype", "state", "standard", name=_("Record")),
        FieldSet("address", "within", name=_("Address")),
    )
    view_id = _multi(DNSView.objects.all(), _("View"))
    zone_id = _multi(DNSZone.objects.all(), _("Zone"))
    rrtype = forms.IntegerField(label=_("Record type (number)"), required=False, min_value=0, max_value=65535)
    state = forms.MultipleChoiceField(label=_("State"), choices=DNSRecordStateChoices, required=False)
    standard = _bool(_("Standard"))
    address = forms.CharField(label=_("Address"), required=False)
    within = forms.CharField(label=_("Within network (CIDR)"), required=False)


class DNSRecordSightingFilterForm(NetBoxModelFilterSetForm):
    model = DNSRecordSighting
    fieldsets = (
        FieldSet("q"),
        FieldSet("source_id", "server", "scope", name=_("Sighting")),
    )
    source_id = _multi(DNSSource.objects.all(), _("Source"))
    server = forms.CharField(label=_("Server"), required=False)
    scope = forms.CharField(label=_("Scope"), required=False)


class IPAssociationFilterForm(NetBoxModelFilterSetForm):
    model = IPAssociation
    fieldsets = (
        FieldSet("q"),
        FieldSet("state", "pinned", "vrf_id", name=_("IP association")),
        FieldSet("address", "within", name=_("Address")),
    )
    state = forms.MultipleChoiceField(label=_("State"), choices=IPAssociationStateChoices, required=False)
    pinned = forms.MultipleChoiceField(label=_("Pinned"), choices=IPAssociationPinChoices, required=False)
    vrf_id = _multi(VRF.objects.all(), _("VRF"))
    address = forms.CharField(label=_("Address"), required=False)
    within = forms.CharField(label=_("Within network (CIDR)"), required=False)


class DNSRecordChangeFilterForm(NetBoxModelFilterSetForm):
    model = DNSRecordChange
    fieldsets = (
        FieldSet("q"),
        FieldSet("action", "source_id", "server", name=_("Record change")),
    )
    action = forms.MultipleChoiceField(label=_("Action"), choices=DNSRecordChangeActionChoices, required=False)
    source_id = _multi(DNSSource.objects.all(), _("Source"))
    server = forms.CharField(label=_("Server"), required=False)
