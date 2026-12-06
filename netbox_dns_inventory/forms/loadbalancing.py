"""Bulk import, bulk edit and filter forms of the load balancing models (create/edit forms: model_forms.py)."""

import ipaddress
from typing import Any

from dcim.models import Device
from django import forms
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import ValidationError
from django.utils.translation import gettext_lazy as _
from extras.models import Tag
from ipam.models import VRF, IPAddress
from netbox.forms import PrimaryModelBulkEditForm, PrimaryModelFilterSetForm, PrimaryModelImportForm
from tenancy.models import Tenant
from utilities.forms import add_blank_choice
from utilities.forms.fields import (
    CSVChoiceField,
    CSVModelChoiceField,
    DynamicModelChoiceField,
    DynamicModelMultipleChoiceField,
    TagFilterField,
)
from utilities.forms.rendering import FieldSet
from virtualization.models import VirtualMachine

from netbox_dns_inventory.choices import (
    LoadBalancerKindChoices,
    LoadBalancerMemberStateChoices,
    LoadBalancerOriginChoices,
    LoadBalancerProtocolChoices,
)
from netbox_dns_inventory.models import LoadBalancer, LoadBalancerMember, LoadBalancerVIP

from .fields import HostnamesField

__all__ = (
    "LoadBalancerBulkEditForm",
    "LoadBalancerFilterForm",
    "LoadBalancerImportForm",
    "LoadBalancerMemberBulkEditForm",
    "LoadBalancerMemberFilterForm",
    "LoadBalancerMemberImportForm",
    "LoadBalancerVIPBulkEditForm",
    "LoadBalancerVIPFilterForm",
    "LoadBalancerVIPImportForm",
)

_OBJECT_TYPES: dict[str, Any] = {
    "device": Device,
    "dcim.device": Device,
    "virtual_machine": VirtualMachine,
    "virtualmachine": VirtualMachine,
    "vm": VirtualMachine,
    "virtualization.virtualmachine": VirtualMachine,
    "ip_address": IPAddress,
    "ipaddress": IPAddress,
    "ipam.ipaddress": IPAddress,
}


def _object_type(value: str, allowed: tuple[type, ...], field: str) -> Any:
    model = _OBJECT_TYPES.get(value.strip().lower())
    if model is None or model not in allowed:
        raise ValidationError({field: _("Unsupported object type.")})
    return model


def _host(value: str, field: str) -> str:
    try:
        return str(ipaddress.ip_interface(value.strip()).ip)
    except ValueError:
        raise ValidationError({field: _("{value} is not an IP address.").format(value=value[:60])}) from None


def _ip_by_address(value: str, vrf: Any, field: str) -> IPAddress | None:
    """The single IP address with this host address (in ``vrf`` when given); ``None`` when there is none."""
    queryset = IPAddress.objects.filter(address__net_host=_host(value, field))
    if vrf is not None:
        queryset = queryset.filter(vrf=vrf)
    matches = list(queryset[:2])
    if len(matches) > 1:
        raise ValidationError({field: _("Several IP addresses have this address; give the VRF.")})
    return matches[0] if matches else None


def _by_name(model: Any, name: str, field: str) -> Any:
    matches = list(model.objects.filter(name=name.strip())[:2])
    if len(matches) != 1:
        raise ValidationError({field: _("No unique object named {name}.").format(name=name.strip()[:100])})
    return matches[0]


class _ImportDefaultsMixin:
    """Empty cells of choice fields fall back to the current value (updates) or the default; new rows imported from
    a file get origin ``import`` unless the file says otherwise."""

    choice_defaults: dict[str, str] = {}
    instance: Any
    cleaned_data: dict[str, Any]

    def _default(self, name: str) -> Any:
        value = self.cleaned_data.get(name)
        if value not in (None, ""):
            return value
        if self.instance.pk:
            return getattr(self.instance, name)
        return self.choice_defaults[name]

    def clean_origin(self) -> Any:
        return self._default("origin")


class LoadBalancerImportForm(_ImportDefaultsMixin, PrimaryModelImportForm):
    choice_defaults = {"origin": LoadBalancerOriginChoices.ORIGIN_IMPORT, "kind": LoadBalancerKindChoices.KIND_OTHER}
    kind = CSVChoiceField(label=_("Kind"), choices=LoadBalancerKindChoices, required=False)
    origin = CSVChoiceField(label=_("Origin"), choices=LoadBalancerOriginChoices, required=False)
    host_type = forms.CharField(
        label=_("Host type"), required=False, help_text=_("device or virtual_machine (or dcim.device and so on)")
    )
    host = forms.CharField(label=_("Host"), required=False, help_text=_("Name of the device or virtual machine"))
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
        model = LoadBalancer
        fields = ("name", "kind", "tenant", "environment_tag", "origin", "description", "owner", "comments", "tags")

    def clean_kind(self) -> Any:
        return self._default("kind")

    def clean(self) -> Any:
        cleaned = super().clean()
        host_type = (self.cleaned_data.get("host_type") or "").strip()
        host = (self.cleaned_data.get("host") or "").strip()
        if host_type or host:
            if not (host_type and host):
                raise ValidationError(_("Give both host_type and host."))
            obj = _by_name(_object_type(host_type, (Device, VirtualMachine), "host_type"), host, "host")
            self.instance.host_object_type = ContentType.objects.get_for_model(obj)
            self.instance.host_object_id = obj.pk
        return cleaned


class LoadBalancerVIPImportForm(_ImportDefaultsMixin, PrimaryModelImportForm):
    choice_defaults = {
        "origin": LoadBalancerOriginChoices.ORIGIN_IMPORT,
        "protocol": LoadBalancerProtocolChoices.PROTOCOL_ANY,
    }
    load_balancer = CSVModelChoiceField(
        label=_("Load balancer"),
        queryset=LoadBalancer.objects.all(),
        to_field_name="name",
        required=False,
        help_text=_("Load balancer name"),
    )
    ip_address = forms.CharField(
        label=_("IP address"), required=False, help_text=_("Address of the VIP, for example 192.0.2.10")
    )
    vrf = CSVModelChoiceField(
        label=_("VRF"),
        queryset=VRF.objects.all(),
        to_field_name="name",
        required=False,
        help_text=_("VRF of the IP address, when the address exists in several VRFs"),
    )
    protocol = CSVChoiceField(label=_("Protocol"), choices=LoadBalancerProtocolChoices, required=False)
    origin = CSVChoiceField(label=_("Origin"), choices=LoadBalancerOriginChoices, required=False)
    hostnames = HostnamesField(help_text=_("Host names separated by commas or spaces"))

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

    def clean_protocol(self) -> Any:
        return self._default("protocol")

    def clean_load_balancer(self) -> Any:
        value = self.cleaned_data.get("load_balancer")
        if value is None and self.instance.pk:
            return self.instance.load_balancer
        if value is None:
            raise ValidationError(_("This field is required."))
        return value

    def clean(self) -> Any:
        cleaned = super().clean()
        value = str(self.cleaned_data.get("ip_address") or "").strip()
        if value:
            ip = _ip_by_address(value, self.cleaned_data.get("vrf"), "ip_address")
            if ip is None:
                raise ValidationError({"ip_address": _("No IP address with this address exists in NetBox.")})
            self.cleaned_data["ip_address"] = ip
        elif self.instance.pk:
            self.cleaned_data["ip_address"] = self.instance.ip_address
        else:
            raise ValidationError({"ip_address": _("This field is required.")})
        return cleaned


class LoadBalancerMemberImportForm(_ImportDefaultsMixin, PrimaryModelImportForm):
    choice_defaults = {
        "origin": LoadBalancerOriginChoices.ORIGIN_IMPORT,
        "state": LoadBalancerMemberStateChoices.STATE_ENABLED,
    }
    load_balancer = forms.CharField(
        label=_("Load balancer"), required=False, help_text=_("Load balancer name, when the VIP name is not unique")
    )
    vip = forms.CharField(label=_("VIP"), required=False, help_text=_("VIP name, or the address of the VIP"))
    target_type = forms.CharField(
        label=_("Target type"), required=False, help_text=_("ip_address (default), virtual_machine or device")
    )
    target = forms.CharField(
        label=_("Target"),
        required=False,
        help_text=_(
            "IP address, or the name of the virtual machine or device. An address that is no IP address in NetBox "
            "is stored as the member address."
        ),
    )
    weight = forms.IntegerField(label=_("Weight"), required=False, min_value=0)
    state = CSVChoiceField(label=_("State"), choices=LoadBalancerMemberStateChoices, required=False)
    origin = CSVChoiceField(label=_("Origin"), choices=LoadBalancerOriginChoices, required=False)

    class Meta:
        model = LoadBalancerMember
        fields = ("vip", "port", "weight", "state", "match", "origin", "description", "owner", "comments", "tags")

    def clean_state(self) -> Any:
        return self._default("state")

    def clean_weight(self) -> int:
        value = self.cleaned_data.get("weight")
        if value is None:
            return int(self.instance.weight) if self.instance.pk else 1
        return int(value)

    def clean_vip(self) -> Any:
        value = (self.cleaned_data.get("vip") or "").strip()
        if not value:
            if self.instance.pk:
                return self.instance.vip
            raise ValidationError(_("This field is required."))
        queryset = LoadBalancerVIP.objects.all()
        lb_name = str(self.data.get("load_balancer") or "").strip()
        if lb_name:
            queryset = queryset.filter(load_balancer__name=lb_name)
        matches = list(queryset.filter(name=value)[:2])
        if not matches:
            try:
                host = str(ipaddress.ip_interface(value).ip)
            except ValueError:
                host = ""
            if host:
                matches = list(queryset.filter(ip_address__address__net_host=host)[:2])
        if len(matches) != 1:
            raise ValidationError(_("No unique VIP {value}; add the load_balancer column.").format(value=value[:100]))
        return matches[0]

    def clean(self) -> Any:
        cleaned = super().clean()
        target = (self.cleaned_data.get("target") or "").strip()
        if not target:
            if not self.instance.pk:
                raise ValidationError({"target": _("This field is required.")})
            return cleaned
        kind = self.cleaned_data.get("target_type") or "ip_address"
        model = _object_type(kind, (IPAddress, VirtualMachine, Device), "target_type")
        obj: Any
        if model is IPAddress:
            obj = _ip_by_address(target, None, "target")
            if obj is None:
                self.instance.target_object_type, self.instance.target_object_id = None, None
                self.instance.address = _host(target, "target")
                return cleaned
        else:
            obj = _by_name(model, target, "target")
        self.instance.target_object_type = ContentType.objects.get_for_model(obj)
        self.instance.target_object_id = obj.pk
        self.instance.address = None
        return cleaned


class LoadBalancerBulkEditForm(PrimaryModelBulkEditForm):
    kind = forms.ChoiceField(label=_("Kind"), choices=add_blank_choice(LoadBalancerKindChoices), required=False)
    origin = forms.ChoiceField(label=_("Origin"), choices=add_blank_choice(LoadBalancerOriginChoices), required=False)
    tenant = DynamicModelChoiceField(queryset=Tenant.objects.all(), required=False, label=_("Tenant"))
    environment_tag = DynamicModelChoiceField(queryset=Tag.objects.all(), required=False, label=_("Environment tag"))

    model = LoadBalancer
    fieldsets = (FieldSet("kind", "origin", "tenant", "environment_tag", "description"),)
    nullable_fields = ("tenant", "environment_tag", "description", "comments")


class LoadBalancerVIPBulkEditForm(PrimaryModelBulkEditForm):
    load_balancer = DynamicModelChoiceField(
        queryset=LoadBalancer.objects.all(), required=False, label=_("Load balancer")
    )
    protocol = forms.ChoiceField(
        label=_("Protocol"), choices=add_blank_choice(LoadBalancerProtocolChoices), required=False
    )
    port = forms.IntegerField(label=_("Port"), required=False, min_value=1, max_value=65535)
    origin = forms.ChoiceField(label=_("Origin"), choices=add_blank_choice(LoadBalancerOriginChoices), required=False)

    model = LoadBalancerVIP
    fieldsets = (FieldSet("load_balancer", "protocol", "port", "origin", "description"),)
    nullable_fields = ("port", "description", "comments")


class LoadBalancerMemberBulkEditForm(PrimaryModelBulkEditForm):
    vip = DynamicModelChoiceField(queryset=LoadBalancerVIP.objects.all(), required=False, label=_("VIP"))
    port = forms.IntegerField(label=_("Port"), required=False, min_value=1, max_value=65535)
    weight = forms.IntegerField(label=_("Weight"), required=False, min_value=0)
    state = forms.ChoiceField(
        label=_("State"), choices=add_blank_choice(LoadBalancerMemberStateChoices), required=False
    )
    match = forms.CharField(label=_("Match"), required=False, max_length=255)
    origin = forms.ChoiceField(label=_("Origin"), choices=add_blank_choice(LoadBalancerOriginChoices), required=False)

    model = LoadBalancerMember
    fieldsets = (FieldSet("vip", "port", "weight", "state", "match", "origin", "description"),)
    nullable_fields = ("port", "match", "description", "comments")


class LoadBalancerFilterForm(PrimaryModelFilterSetForm):
    model = LoadBalancer
    fieldsets = (
        FieldSet("q", "filter_id", "tag"),
        FieldSet("kind", "origin", "tenant_id", "environment_tag_id", name=_("Load balancer")),
        FieldSet("owner_group_id", "owner_id", name=_("Ownership")),
    )
    kind = forms.MultipleChoiceField(label=_("Kind"), choices=LoadBalancerKindChoices, required=False)
    origin = forms.MultipleChoiceField(label=_("Origin"), choices=LoadBalancerOriginChoices, required=False)
    tenant_id = DynamicModelMultipleChoiceField(queryset=Tenant.objects.all(), required=False, label=_("Tenant"))
    environment_tag_id = DynamicModelMultipleChoiceField(
        queryset=Tag.objects.all(), required=False, label=_("Environment tag")
    )
    tag = TagFilterField(model)


class LoadBalancerVIPFilterForm(PrimaryModelFilterSetForm):
    model = LoadBalancerVIP
    fieldsets = (
        FieldSet("q", "filter_id", "tag"),
        FieldSet("load_balancer_id", "kind", "protocol", "port", "origin", "hostname", name=_("VIP")),
        FieldSet("owner_group_id", "owner_id", name=_("Ownership")),
    )
    load_balancer_id = DynamicModelMultipleChoiceField(
        queryset=LoadBalancer.objects.all(), required=False, label=_("Load balancer")
    )
    kind = forms.MultipleChoiceField(label=_("Kind"), choices=LoadBalancerKindChoices, required=False)
    protocol = forms.MultipleChoiceField(label=_("Protocol"), choices=LoadBalancerProtocolChoices, required=False)
    port = forms.IntegerField(label=_("Port"), required=False, min_value=1, max_value=65535)
    origin = forms.MultipleChoiceField(label=_("Origin"), choices=LoadBalancerOriginChoices, required=False)
    hostname = forms.CharField(label=_("Host name"), required=False)
    tag = TagFilterField(model)


class LoadBalancerMemberFilterForm(PrimaryModelFilterSetForm):
    model = LoadBalancerMember
    fieldsets = (
        FieldSet("q", "filter_id", "tag"),
        FieldSet("load_balancer_id", "vip_id", "state", "origin", "address", name=_("Member")),
        FieldSet("owner_group_id", "owner_id", name=_("Ownership")),
    )
    load_balancer_id = DynamicModelMultipleChoiceField(
        queryset=LoadBalancer.objects.all(), required=False, label=_("Load balancer")
    )
    vip_id = DynamicModelMultipleChoiceField(queryset=LoadBalancerVIP.objects.all(), required=False, label=_("VIP"))
    state = forms.MultipleChoiceField(label=_("State"), choices=LoadBalancerMemberStateChoices, required=False)
    origin = forms.MultipleChoiceField(label=_("Origin"), choices=LoadBalancerOriginChoices, required=False)
    address = forms.CharField(label=_("Address"), required=False)
    tag = TagFilterField(model)
