"""Forms of the report pages: filters and the bulk workflow actions."""

from __future__ import annotations

from typing import Any

from django import forms
from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from extras.models import Tag
from netbox.forms import NetBoxModelFilterSetForm
from users.models import User
from utilities.forms.fields import DynamicModelChoiceField, DynamicModelMultipleChoiceField
from utilities.forms.rendering import FieldSet
from utilities.forms.widgets import DateTimePicker

from netbox_dns_inventory.choices import (
    DNSFindingDispositionChoices,
    DNSFindingSeverityChoices,
    DNSFindingStatusChoices,
    DNSRecordChangeActionChoices,
)
from netbox_dns_inventory.models import DNSFinding, DNSRecordChange, DNSSource, DNSView, DNSZone

from . import codes
from .workflow import MAX_COMMENT

__all__ = ("AssignForm", "ChangeFeedFilterForm", "KeepForm", "RemovalForm", "ReportFilterForm")


def _multi(queryset: Any, label: Any) -> Any:
    return DynamicModelMultipleChoiceField(queryset=queryset, required=False, label=label)


class ReportFilterForm(NetBoxModelFilterSetForm):
    model = DNSFinding
    fieldsets = (
        FieldSet("q", "filter_id"),
        FieldSet("reason", "score_min", "score_max", "severity", name=_("Detection")),
        FieldSet("zone_id", "view_id", "environment_tag_id", "rrtype", "age_min_days", name=_("Scope")),
        FieldSet("status", "disposition", "assigned_to_id", name=_("Workflow")),
    )
    reason = forms.MultipleChoiceField(
        label=_("Reason"),
        choices=[(code, codes.reason_label(code)) for code in codes.UNUSED_REASONS],
        required=False,
    )
    score_min = forms.IntegerField(label=_("Minimum score"), required=False, min_value=0, max_value=100)
    score_max = forms.IntegerField(label=_("Maximum score"), required=False, min_value=0, max_value=100)
    severity = forms.MultipleChoiceField(label=_("Severity"), choices=DNSFindingSeverityChoices, required=False)
    zone_id = _multi(DNSZone.objects.all(), _("Zone"))
    view_id = _multi(DNSView.objects.all(), _("View"))
    environment_tag_id = _multi(Tag.objects.all(), _("Environment tag"))
    rrtype = forms.CharField(label=_("Record type"), required=False, help_text=_("For example A, AAAA or PTR."))
    age_min_days = forms.IntegerField(label=_("Detected at least (days)"), required=False, min_value=0)
    status = forms.MultipleChoiceField(label=_("Status"), choices=DNSFindingStatusChoices, required=False)
    disposition = forms.MultipleChoiceField(
        label=_("Disposition"), choices=DNSFindingDispositionChoices, required=False
    )
    assigned_to_id = _multi(User.objects.all(), _("Assigned to"))


class ChangeFeedFilterForm(NetBoxModelFilterSetForm):
    model = DNSRecordChange
    fieldsets = (
        FieldSet("q"),
        FieldSet("zone_id", "view_id", "source_id", "action", "type", "vip", name=_("Change")),
        FieldSet("at_after", "at_before", name=_("Time range")),
    )
    zone_id = _multi(DNSZone.objects.all(), _("Zone"))
    view_id = _multi(DNSView.objects.all(), _("View"))
    source_id = _multi(DNSSource.objects.all(), _("Source"))
    action = forms.MultipleChoiceField(label=_("Action"), choices=DNSRecordChangeActionChoices, required=False)
    type = forms.CharField(label=_("Record type"), required=False)
    vip = forms.NullBooleanField(
        label=_("VIP only"),
        required=False,
        widget=forms.Select(choices=[("", "---------"), ("true", _("Yes")), ("false", _("No"))]),
    )
    at_after = forms.DateTimeField(label=_("At or after"), required=False, widget=DateTimePicker())
    at_before = forms.DateTimeField(label=_("At or before"), required=False, widget=DateTimePicker())


class _SelectionForm(forms.Form):
    pk = forms.ModelMultipleChoiceField(queryset=DNSFinding.objects.all(), widget=forms.MultipleHiddenInput)


class KeepForm(_SelectionForm):
    """Mark as keep: suppress with a comment and an expiry date (both required)."""

    comment = forms.CharField(label=_("Comment"), max_length=MAX_COMMENT, widget=forms.Textarea(attrs={"rows": 3}))
    suppressed_until = forms.DateTimeField(label=_("Keep until"), widget=DateTimePicker())

    def clean_suppressed_until(self) -> Any:
        value = self.cleaned_data["suppressed_until"]
        if value is not None and value <= timezone.now():
            raise forms.ValidationError(_("The expiry date must lie in the future."))
        return value


class RemovalForm(_SelectionForm):
    """Mark as removal candidate (optional comment)."""

    comment = forms.CharField(
        label=_("Comment"), max_length=MAX_COMMENT, required=False, widget=forms.Textarea(attrs={"rows": 3})
    )


class AssignForm(_SelectionForm):
    """Assign to a user (empty removes the assignment)."""

    assigned_to = DynamicModelChoiceField(queryset=User.objects.all(), required=False, label=_("Assign to"))
