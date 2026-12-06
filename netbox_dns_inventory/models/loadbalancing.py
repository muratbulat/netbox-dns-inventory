"""Load balancers and reverse proxies: VIPs and their members (prompt section 5.3, ADR-0010).

The models are vendor-neutral: F5, HAProxy and NGINX are values of ``LoadBalancer.kind``. They are configuration
objects (NetBox ``PrimaryModel``: change-logged, tags, custom fields) entered manually, imported, or maintained by the
read-only NetBox mapping adapter (``origin``). The plugin never writes to the NetBox objects they point at.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from django.contrib.contenttypes.fields import GenericForeignKey
from django.contrib.postgres.fields import ArrayField
from django.core.exceptions import ValidationError
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.db.models import Q
from django.urls import reverse
from django.utils.translation import gettext_lazy as _
from netbox.models import PrimaryModel

from netbox_dns_inventory import normalize
from netbox_dns_inventory.choices import (
    LoadBalancerKindChoices,
    LoadBalancerMemberStateChoices,
    LoadBalancerOriginChoices,
    LoadBalancerProtocolChoices,
)
from netbox_dns_inventory.models.base import choice_color

__all__ = (
    "LB_HOST_MODELS",
    "LB_MEMBER_TARGET_MODELS",
    "LoadBalancer",
    "LoadBalancerMember",
    "LoadBalancerVIP",
    "normalize_hostnames",
)

# Objects a load balancer may run on, and objects a member may point at.
LB_HOST_MODELS = Q(app_label="dcim", model="device") | Q(app_label="virtualization", model="virtualmachine")
LB_MEMBER_TARGET_MODELS = (
    Q(app_label="ipam", model="ipaddress")
    | Q(app_label="virtualization", model="virtualmachine")
    | Q(app_label="dcim", model="device")
)
_HOST_LABELS = frozenset({("dcim", "device"), ("virtualization", "virtualmachine")})
_TARGET_LABELS = frozenset({("ipam", "ipaddress"), ("virtualization", "virtualmachine"), ("dcim", "device")})
MAX_HOSTNAMES = 100

_PORT_VALIDATORS = [MinValueValidator(1), MaxValueValidator(65535)]


# Lower-case A-label host names with a trailing dot; an optional leading "*." wildcard; "_" allowed (service labels).
_HOSTNAME_RE = re.compile(r"(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+")


def normalize_hostnames(values: Any, *, strict: bool = True) -> list[str]:
    """Case-folded, absolute, de-duplicated and sorted host names (``*.`` wildcards allowed).

    With ``strict`` an invalid name raises ``ValidationError``; otherwise it is kept lower-cased as given.
    """
    if values in (None, ""):
        return []
    if isinstance(values, str):
        values = [part for part in values.replace(",", " ").split() if part]
    result: set[str] = set()
    for value in values:
        text = str(value).strip()
        if not text:
            continue
        try:
            name = normalize.fqdn_ci(text)
            if not _HOSTNAME_RE.fullmatch(name):
                raise normalize.NormalizationError(text)
            result.add(name)
        except normalize.NormalizationError:
            if strict:
                raise ValidationError(
                    _("{name} is not a valid DNS name.").format(name=text[:255]), code="invalid_hostname"
                ) from None
            result.add(text.lower()[:255])
    if strict and len(result) > MAX_HOSTNAMES:
        raise ValidationError(_("At most {count} host names are allowed.").format(count=MAX_HOSTNAMES))
    return sorted(result)


def _validate_gfk(instance: Any, prefix: str, allowed: frozenset[tuple[str, str]], *, required: bool) -> None:
    type_field, id_field = f"{prefix}_object_type", f"{prefix}_object_id"
    ct = getattr(instance, type_field)
    object_id = getattr(instance, id_field)
    if ct is None:
        if object_id is not None:
            raise ValidationError({id_field: _("An object ID needs an object type.")})
        if required:
            raise ValidationError({type_field: _("This field is required.")})
        return
    if (ct.app_label, ct.model) not in allowed:
        raise ValidationError({type_field: _("Objects of this type cannot be assigned here.")})
    if object_id is None:
        raise ValidationError({id_field: _("An object type needs an object ID.")})
    model = ct.model_class()
    if model is None or not model._default_manager.filter(pk=object_id).exists():
        raise ValidationError({id_field: _("The referenced object does not exist.")})


class LoadBalancer(PrimaryModel):
    """A load balancer or reverse proxy instance (F5, HAProxy, NGINX or other)."""

    name = models.CharField(verbose_name=_("name"), max_length=100, unique=True)
    kind = models.CharField(
        verbose_name=_("kind"),
        max_length=30,
        choices=LoadBalancerKindChoices,
        default=LoadBalancerKindChoices.KIND_OTHER,
    )
    host_object_type = models.ForeignKey(
        to="contenttypes.ContentType",
        on_delete=models.PROTECT,
        related_name="+",
        limit_choices_to=LB_HOST_MODELS,
        blank=True,
        null=True,
        verbose_name=_("host type"),
    )
    host_object_id = models.PositiveBigIntegerField(verbose_name=_("host ID"), blank=True, null=True)
    host = GenericForeignKey(ct_field="host_object_type", fk_field="host_object_id")
    tenant = models.ForeignKey(
        to="tenancy.Tenant",
        on_delete=models.PROTECT,
        related_name="+",
        blank=True,
        null=True,
        verbose_name=_("tenant"),
    )
    environment_tag = models.ForeignKey(
        to="extras.Tag",
        on_delete=models.PROTECT,
        related_name="+",
        blank=True,
        null=True,
        verbose_name=_("environment tag"),
        help_text=_("Environment of the load balancer, the same tag that scopes DNS sources (for example dmz)."),
    )
    origin = models.CharField(
        verbose_name=_("origin"),
        max_length=30,
        choices=LoadBalancerOriginChoices,
        default=LoadBalancerOriginChoices.ORIGIN_MANUAL,
    )

    clone_fields = ("kind", "tenant", "environment_tag", "origin")

    class Meta:
        ordering = ("name",)
        verbose_name = _("load balancer")
        verbose_name_plural = _("load balancers")
        indexes = (models.Index(fields=("host_object_type", "host_object_id"), name="dnsinv_lb_host"),)

    def __str__(self) -> str:
        return str(self.name)

    def get_absolute_url(self) -> str:
        return str(reverse("plugins:netbox_dns_inventory:loadbalancer", args=[self.pk]))

    def get_kind_color(self) -> str | None:
        return choice_color(LoadBalancerKindChoices, self.kind)

    def get_origin_color(self) -> str | None:
        return choice_color(LoadBalancerOriginChoices, self.origin)

    def clean(self) -> None:
        super().clean()
        _validate_gfk(self, "host", _HOST_LABELS, required=False)


class LoadBalancerVIP(PrimaryModel):
    """A virtual IP (frontend, virtual server, listener) of a load balancer."""

    load_balancer = models.ForeignKey(
        to="netbox_dns_inventory.LoadBalancer",
        on_delete=models.CASCADE,
        related_name="vips",
        verbose_name=_("load balancer"),
    )
    ip_address = models.ForeignKey(
        to="ipam.IPAddress",
        on_delete=models.PROTECT,
        related_name="dns_lb_vips",
        verbose_name=_("IP address"),
    )
    protocol = models.CharField(
        verbose_name=_("protocol"),
        max_length=10,
        choices=LoadBalancerProtocolChoices,
        default=LoadBalancerProtocolChoices.PROTOCOL_ANY,
    )
    port = models.PositiveIntegerField(
        verbose_name=_("port"),
        blank=True,
        null=True,
        validators=_PORT_VALIDATORS,
        help_text=_("Leave empty for all ports."),
    )
    name = models.CharField(verbose_name=_("name"), max_length=100, blank=True)
    hostnames = ArrayField(
        base_field=models.CharField(max_length=255),
        verbose_name=_("host names"),
        blank=True,
        default=list,
        help_text=_("Host names this VIP routes (host header or SNI), for example app.example.com."),
    )
    origin = models.CharField(
        verbose_name=_("origin"),
        max_length=30,
        choices=LoadBalancerOriginChoices,
        default=LoadBalancerOriginChoices.ORIGIN_MANUAL,
    )

    clone_fields = ("load_balancer", "protocol", "origin")

    class Meta:
        ordering = ("load_balancer", "name", "ip_address", "port", "pk")
        verbose_name = _("load balancer VIP")
        verbose_name_plural = _("load balancer VIPs")
        constraints = (
            models.UniqueConstraint(
                fields=("ip_address", "protocol", "port", "load_balancer"),
                name="dnsinv_unique_lb_vip",
                nulls_distinct=False,
            ),
        )

    def __str__(self) -> str:
        if self.name:
            return str(self.name)
        address = str(ipaddress.ip_interface(str(self.ip_address.address)).ip) if self.ip_address_id else "?"
        port = f":{self.port}" if self.port else ""
        return f"{address}{port}/{self.protocol}"

    def get_absolute_url(self) -> str:
        return str(reverse("plugins:netbox_dns_inventory:loadbalancervip", args=[self.pk]))

    def get_protocol_color(self) -> str | None:
        return choice_color(LoadBalancerProtocolChoices, self.protocol)

    def get_origin_color(self) -> str | None:
        return choice_color(LoadBalancerOriginChoices, self.origin)

    def clean(self) -> None:
        super().clean()
        self.hostnames = normalize_hostnames(self.hostnames)

    def save(self, *args: Any, **kwargs: Any) -> None:
        self.hostnames = normalize_hostnames(self.hostnames, strict=False)
        super().save(*args, **kwargs)


class LoadBalancerMember(PrimaryModel):
    """A backend (pool member, upstream server) behind a VIP."""

    vip = models.ForeignKey(
        to="netbox_dns_inventory.LoadBalancerVIP",
        on_delete=models.CASCADE,
        related_name="members",
        verbose_name=_("VIP"),
    )
    target_object_type = models.ForeignKey(
        to="contenttypes.ContentType",
        on_delete=models.PROTECT,
        related_name="+",
        limit_choices_to=LB_MEMBER_TARGET_MODELS,
        blank=True,
        null=True,
        verbose_name=_("target type"),
    )
    target_object_id = models.PositiveBigIntegerField(verbose_name=_("target ID"), blank=True, null=True)
    target = GenericForeignKey(ct_field="target_object_type", fk_field="target_object_id")
    address = models.GenericIPAddressField(
        verbose_name=_("address"),
        blank=True,
        null=True,
        help_text=_("Backend address as configured on the load balancer, when it is not an IP address in NetBox."),
    )
    port = models.PositiveIntegerField(
        verbose_name=_("port"),
        blank=True,
        null=True,
        validators=_PORT_VALIDATORS,
    )
    weight = models.PositiveIntegerField(verbose_name=_("weight"), default=1)
    state = models.CharField(
        verbose_name=_("state"),
        max_length=30,
        choices=LoadBalancerMemberStateChoices,
        default=LoadBalancerMemberStateChoices.STATE_ENABLED,
    )
    match = models.CharField(
        verbose_name=_("match"),
        max_length=255,
        blank=True,
        help_text=_(
            "Routing rule of a reverse proxy, for example host:app.example.com, sni:app.example.com or path:/api."
        ),
    )
    origin = models.CharField(
        verbose_name=_("origin"),
        max_length=30,
        choices=LoadBalancerOriginChoices,
        default=LoadBalancerOriginChoices.ORIGIN_MANUAL,
    )

    clone_fields = ("vip", "port", "weight", "state", "match", "origin")

    class Meta:
        ordering = ("vip", "pk")
        verbose_name = _("load balancer member")
        verbose_name_plural = _("load balancer members")
        constraints = (
            models.UniqueConstraint(
                fields=("vip", "target_object_type", "target_object_id", "address", "port", "match"),
                name="dnsinv_unique_lb_member",
                nulls_distinct=False,
            ),
        )
        indexes = (
            models.Index(fields=("target_object_type", "target_object_id"), name="dnsinv_lbmember_target"),
            models.Index(fields=("address",), name="dnsinv_lbmember_address"),
        )

    def __str__(self) -> str:
        if self.target_object_type_id and self.target_object_id:
            target = self.target
            label = str(target) if target is not None else f"#{self.target_object_id}"
        else:
            label = str(self.address or "?")
        return f"{label}:{self.port}" if self.port else label

    def get_absolute_url(self) -> str:
        return str(reverse("plugins:netbox_dns_inventory:loadbalancermember", args=[self.pk]))

    def get_state_color(self) -> str | None:
        return choice_color(LoadBalancerMemberStateChoices, self.state)

    def get_origin_color(self) -> str | None:
        return choice_color(LoadBalancerOriginChoices, self.origin)

    def clean(self) -> None:
        super().clean()
        _validate_gfk(self, "target", _TARGET_LABELS, required=False)
        if self.target_object_type_id is None and not self.address:
            raise ValidationError(_("A member needs a target object or an address."))
        if self.address and self.target_object_type_id is not None:
            ct = self.target_object_type
            if (ct.app_label, ct.model) == ("ipam", "ipaddress"):
                target = self.target
                host = str(target.address.ip) if target is not None else None
                if host != str(ipaddress.ip_address(self.address)):
                    raise ValidationError({"address": _("The address must match the target IP address.")})
