"""Create and edit forms for the configuration models."""

from typing import Any

from django import forms
from django.contrib.contenttypes.models import ContentType
from django.utils.translation import gettext_lazy as _
from extras.models import Tag
from ipam.models import VRF, IPAddress
from netbox.forms import NetBoxModelForm, OrganizationalModelForm, PrimaryModelForm
from tenancy.models import Tenant
from users.models import User
from utilities.forms.fields import DynamicModelChoiceField, GenericObjectChoiceField, JSONField
from utilities.forms.mixins import GenericObjectFormMixin
from utilities.forms.rendering import FieldSet
from utilities.forms.widgets import DateTimePicker

from netbox_dns_inventory.models import (
    DNSFinding,
    DNSSource,
    DNSView,
    DNSZone,
    LoadBalancer,
    LoadBalancerMember,
    LoadBalancerVIP,
    ZoneGroup,
)
from netbox_dns_inventory.models.loadbalancing import LB_HOST_MODELS, LB_MEMBER_TARGET_MODELS

from .fields import HostnamesField

__all__ = (
    "DNSFindingForm",
    "DNSSourceForm",
    "DNSViewForm",
    "DNSZoneForm",
    "LoadBalancerForm",
    "LoadBalancerMemberForm",
    "LoadBalancerVIPForm",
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

    fieldsets = (
        FieldSet("status", "disposition", "assigned_to", "suppressed_until", "ack_comment", "tags", name=_("Workflow")),
    )

    class Meta:
        model = DNSFinding
        fields = ("status", "disposition", "assigned_to", "suppressed_until", "ack_comment", "tags")
        widgets = {"suppressed_until": DateTimePicker()}


class LoadBalancerForm(GenericObjectFormMixin, PrimaryModelForm):
    host = GenericObjectChoiceField(
        label=_("Host"),
        content_type_queryset=ContentType.objects.filter(LB_HOST_MODELS),
        required=False,
        selector=True,
        hx_target_id="load-balancer",
        help_text=_("Device or virtual machine the load balancer runs on (optional)."),
    )
    tenant = DynamicModelChoiceField(queryset=Tenant.objects.all(), required=False, label=_("Tenant"))
    environment_tag = DynamicModelChoiceField(queryset=Tag.objects.all(), required=False, label=_("Environment tag"))

    fieldsets = (
        FieldSet("name", "kind", "host", "description", "tags", name=_("Load balancer"), html_id="load-balancer"),
        FieldSet("tenant", "environment_tag", "origin", name=_("Attributes")),
    )

    class Meta:
        model = LoadBalancer
        fields = ("name", "kind", "tenant", "environment_tag", "origin", "description", "owner", "comments", "tags")


class LoadBalancerVIPForm(PrimaryModelForm):
    load_balancer = DynamicModelChoiceField(queryset=LoadBalancer.objects.all(), label=_("Load balancer"))
    ip_address = DynamicModelChoiceField(queryset=IPAddress.objects.all(), label=_("IP address"))
    hostnames = HostnamesField()

    fieldsets = (
        FieldSet("load_balancer", "name", "ip_address", "protocol", "port", "description", "tags", name=_("VIP")),
        FieldSet("hostnames", "origin", name=_("Routing")),
    )

    class Meta:
        model = LoadBalancerVIP
        fields = (
            "load_balancer",
            "name",
            "ip_address",
            "protocol",
            "port",
            "hostnames",
            "origin",
            "description",
            "owner",
            "comments",
            "tags",
        )


class LoadBalancerMemberForm(GenericObjectFormMixin, PrimaryModelForm):
    vip = DynamicModelChoiceField(queryset=LoadBalancerVIP.objects.all(), label=_("VIP"))
    target = GenericObjectChoiceField(
        label=_("Target"),
        content_type_queryset=ContentType.objects.filter(LB_MEMBER_TARGET_MODELS),
        required=False,
        selector=True,
        hx_target_id="lb-member",
        help_text=_(
            "IP address, virtual machine or device behind the VIP. Leave empty and enter an address instead "
            "when the backend is not in NetBox."
        ),
    )

    fieldsets = (
        FieldSet("vip", "target", "address", "port", "description", "tags", name=_("Member"), html_id="lb-member"),
        FieldSet("weight", "state", "match", "origin", name=_("Routing")),
    )

    class Meta:
        model = LoadBalancerMember
        fields = (
            "vip",
            "address",
            "port",
            "weight",
            "state",
            "match",
            "origin",
            "description",
            "owner",
            "comments",
            "tags",
        )
