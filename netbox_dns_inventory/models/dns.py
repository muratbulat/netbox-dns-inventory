"""DNS models: views, zone groups, zones, record sets, records and sightings."""

from typing import Any

from django.contrib.postgres.indexes import GinIndex, GistIndex
from django.core.exceptions import ValidationError
from django.db import models
from django.urls import reverse
from django.utils.translation import gettext_lazy as _
from dns import rdatatype
from netbox.models import NetBoxModel, OrganizationalModel, PrimaryModel

from netbox_dns_inventory import normalize
from netbox_dns_inventory.choices import DNSRecordStateChoices, DNSViewKindChoices, DNSZoneKindChoices
from netbox_dns_inventory.models.base import (
    InventoryModel,
    RecordLinkedQuerySet,
    RecordSetLinkedQuerySet,
    choice_color,
    hex_or_none,
)

REVERSE_SUFFIXES = (".in-addr.arpa.", ".ip6.arpa.")

__all__ = ("DNSRRset", "DNSRecord", "DNSRecordSighting", "DNSView", "DNSZone", "ZoneGroup")


class DNSView(PrimaryModel):
    """An answer namespace: BIND view, Windows zone scope, virtualization instance, or "external"."""

    name = models.CharField(verbose_name=_("name"), max_length=100, unique=True)
    kind = models.CharField(
        verbose_name=_("kind"),
        max_length=30,
        choices=DNSViewKindChoices,
        default=DNSViewKindChoices.KIND_INTERNAL,
    )
    vrf = models.ForeignKey(
        to="ipam.VRF",
        on_delete=models.PROTECT,
        related_name="+",
        blank=True,
        null=True,
        verbose_name=_("VRF"),
    )
    environment_tag = models.ForeignKey(
        to="extras.Tag",
        on_delete=models.PROTECT,
        related_name="+",
        blank=True,
        null=True,
        verbose_name=_("environment tag"),
    )
    tenant = models.ForeignKey(
        to="tenancy.Tenant",
        on_delete=models.PROTECT,
        related_name="+",
        blank=True,
        null=True,
        verbose_name=_("tenant"),
    )

    clone_fields = ("kind", "vrf", "environment_tag", "tenant")

    class Meta:
        ordering = ("name",)
        verbose_name = _("DNS view")
        verbose_name_plural = _("DNS views")

    def __str__(self) -> str:
        return str(self.name)

    def get_absolute_url(self) -> str:
        return str(reverse("plugins:netbox_dns_inventory:dnsview", args=[self.pk]))

    def get_kind_color(self) -> str | None:
        return choice_color(DNSViewKindChoices, self.kind)


class ZoneGroup(OrganizationalModel):
    """Zones (and sources) that are expected to hold identical copies, such as an AD partition."""

    class Meta:
        ordering = ("name",)
        verbose_name = _("zone group")
        verbose_name_plural = _("zone groups")

    def get_absolute_url(self) -> str:
        return str(reverse("plugins:netbox_dns_inventory:zonegroup", args=[self.pk]))


class DNSZone(NetBoxModel):
    """A zone as seen in one view."""

    view = models.ForeignKey(
        to="netbox_dns_inventory.DNSView",
        on_delete=models.PROTECT,
        related_name="zones",
        verbose_name=_("view"),
    )
    name = models.CharField(
        verbose_name=_("name"),
        max_length=255,
        help_text=_("Absolute name in A-label form with a trailing dot, for example example.com."),
    )
    name_ci = models.CharField(verbose_name=_("name (case-folded)"), max_length=255, editable=False)
    kind = models.CharField(
        verbose_name=_("kind"),
        max_length=30,
        choices=DNSZoneKindChoices,
        default=DNSZoneKindChoices.KIND_PRIMARY,
    )
    is_reverse = models.BooleanField(verbose_name=_("reverse zone"), default=False)
    dnssec_signed = models.BooleanField(verbose_name=_("DNSSEC signed"), default=False)
    group = models.ForeignKey(
        to="netbox_dns_inventory.ZoneGroup",
        on_delete=models.SET_NULL,
        related_name="zones",
        blank=True,
        null=True,
        verbose_name=_("zone group"),
    )

    clone_fields = ("view", "kind", "is_reverse", "dnssec_signed", "group")

    class Meta:
        ordering = ("name_ci", "view_id")
        verbose_name = _("DNS zone")
        verbose_name_plural = _("DNS zones")
        constraints = (models.UniqueConstraint(fields=("view", "name_ci"), name="dnsinv_unique_zone_view_name_ci"),)

    def __str__(self) -> str:
        return str(self.name)

    def get_absolute_url(self) -> str:
        return str(reverse("plugins:netbox_dns_inventory:dnszone", args=[self.pk]))

    def get_kind_color(self) -> str | None:
        return choice_color(DNSZoneKindChoices, self.kind)

    def clean(self) -> None:
        super().clean()
        if self.name:
            if not self.name.endswith("."):
                raise ValidationError({"name": _("The zone name must be absolute and end with a dot.")})
            if not self.name.isascii():
                raise ValidationError({"name": _("The zone name must be in A-label (ASCII) form.")})
            try:
                self.name = normalize.absolute_name(self.name)
            except normalize.NormalizationError:
                raise ValidationError({"name": _("This is not a valid DNS zone name.")}) from None
        self._derive()
        # name_ci is not a form field, so the model validation of the unique constraint skips it; check it here.
        if self.view_id and self.name_ci:
            duplicates = DNSZone.objects.filter(view_id=self.view_id, name_ci=self.name_ci).exclude(pk=self.pk)
            if duplicates.exists():
                raise ValidationError({"name": _("A zone with this name already exists in this view.")})

    def _derive(self) -> None:
        """Set the case-folded name and the reverse flag, which follows from the name, not from user input."""
        try:
            self.name_ci = normalize.fqdn_ci(self.name)
        except normalize.NormalizationError:
            self.name_ci = self.name.lower()
        self.is_reverse = self.name_ci.endswith(REVERSE_SUFFIXES)

    def save(self, *args: Any, **kwargs: Any) -> None:
        self._derive()
        super().save(*args, **kwargs)


class DNSRRset(InventoryModel):
    """All records of one name and type within a zone."""

    zone = models.ForeignKey(
        to="netbox_dns_inventory.DNSZone",
        on_delete=models.CASCADE,
        related_name="rrsets",
        verbose_name=_("zone"),
    )
    fqdn = models.CharField(verbose_name=_("FQDN"), max_length=1024)
    fqdn_ci = models.CharField(verbose_name=_("FQDN (case-folded)"), max_length=1024)
    fqdn_rev = models.CharField(
        verbose_name=_("FQDN (reversed labels)"),
        max_length=1024,
        help_text=_("Labels in reverse order, so that everything below a domain is a prefix search."),
    )
    rrtype = models.PositiveIntegerField(verbose_name=_("record type"), help_text=_("Numeric DNS type code."))
    content_hash = models.BinaryField(verbose_name=_("content hash"), max_length=32)
    ttl_min = models.PositiveIntegerField(verbose_name=_("minimum TTL"), blank=True, null=True)
    ttl_max = models.PositiveIntegerField(verbose_name=_("maximum TTL"), blank=True, null=True)
    is_wildcard = models.BooleanField(verbose_name=_("wildcard"), default=False)

    class Meta:
        ordering = ("fqdn_ci", "rrtype", "zone_id")
        verbose_name = _("record set")
        verbose_name_plural = _("record sets")
        constraints = (models.UniqueConstraint(fields=("zone", "fqdn_ci", "rrtype"), name="dnsinv_unique_rrset"),)
        indexes = (
            models.Index(fields=("fqdn_ci",), name="dnsinv_rrset_fqdn_ci_pat", opclasses=("text_pattern_ops",)),
            GinIndex(fields=("fqdn_ci",), name="dnsinv_rrset_fqdn_ci_trgm", opclasses=("gin_trgm_ops",)),
            models.Index(fields=("fqdn_rev",), name="dnsinv_rrset_fqdn_rev_pat", opclasses=("text_pattern_ops",)),
        )

    def __str__(self) -> str:
        return f"{self.fqdn} {self.rrtype_name}"

    @property
    def rrtype_name(self) -> str:
        """Mnemonic of the record type, for example ``A``; ``TYPEnnn`` for unknown types (RFC 3597)."""
        try:
            return str(rdatatype.to_text(self.rrtype))
        except (ValueError, TypeError):
            return f"TYPE{self.rrtype}"

    @property
    def content_hash_hex(self) -> str | None:
        return hex_or_none(self.content_hash)


class DNSRecord(InventoryModel):
    """One record value, deduplicated across servers."""

    objects = RecordSetLinkedQuerySet.as_manager()

    rrset = models.ForeignKey(
        to="netbox_dns_inventory.DNSRRset",
        on_delete=models.CASCADE,
        related_name="records",
        verbose_name=_("record set"),
    )
    rdata_text = models.TextField(verbose_name=_("record data"))
    rdata_digest = models.BinaryField(verbose_name=_("data digest"), max_length=32)
    ttl = models.PositiveIntegerField(verbose_name=_("TTL"), blank=True, null=True)
    address = models.GenericIPAddressField(verbose_name=_("address"), blank=True, null=True)
    target_ci = models.CharField(  # noqa: DJ001  (NULL means "no target", distinct from an empty name)
        verbose_name=_("target (case-folded)"), max_length=1024, blank=True, null=True
    )
    port = models.PositiveIntegerField(verbose_name=_("port"), blank=True, null=True)
    priority = models.PositiveIntegerField(verbose_name=_("priority"), blank=True, null=True)
    state = models.CharField(
        verbose_name=_("state"),
        max_length=30,
        choices=DNSRecordStateChoices,
        default=DNSRecordStateChoices.STATE_PRESENT,
    )
    standard = models.BooleanField(
        verbose_name=_("standard"),
        default=True,
        help_text=_("False for provider-specific record types that are not part of the DNS standards."),
    )
    first_seen = models.DateTimeField(verbose_name=_("first seen"))
    last_seen = models.DateTimeField(verbose_name=_("last seen"))
    stale_since = models.DateTimeField(
        verbose_name=_("stale since"),
        blank=True,
        null=True,
        help_text=_("When the record lost its last sighting or was last seen too long ago."),
    )
    provider_meta = models.JSONField(verbose_name=_("provider metadata"), default=dict, blank=True)

    class Meta:
        ordering = ("rrset_id", "id")
        verbose_name = _("record")
        verbose_name_plural = _("records")
        constraints = (models.UniqueConstraint(fields=("rrset", "rdata_digest"), name="dnsinv_unique_record"),)
        indexes = (
            models.Index(fields=("address",), name="dnsinv_record_address"),
            GistIndex(fields=("address",), name="dnsinv_record_address_gist", opclasses=("inet_ops",)),
            models.Index(fields=("target_ci",), name="dnsinv_record_target_pat", opclasses=("text_pattern_ops",)),
            GinIndex(fields=("target_ci",), name="dnsinv_record_target_trgm", opclasses=("gin_trgm_ops",)),
            models.Index(fields=("state", "last_seen"), name="dnsinv_record_state_seen"),
        )

    def __str__(self) -> str:
        return f"{self.rrset.fqdn} {self.rdata_text}"

    def get_state_color(self) -> str | None:
        return choice_color(DNSRecordStateChoices, self.state)

    @property
    def rdata_digest_hex(self) -> str | None:
        return hex_or_none(self.rdata_digest)


class DNSRecordSighting(InventoryModel):
    """Provenance: a record seen on one source, server and scope."""

    objects = RecordLinkedQuerySet.as_manager()

    record = models.ForeignKey(
        to="netbox_dns_inventory.DNSRecord",
        on_delete=models.CASCADE,
        related_name="sightings",
        verbose_name=_("record"),
    )
    source = models.ForeignKey(
        to="netbox_dns_inventory.DNSSource",
        on_delete=models.CASCADE,
        related_name="sightings",
        verbose_name=_("source"),
    )
    server = models.CharField(verbose_name=_("server"), max_length=255)
    scope = models.CharField(
        verbose_name=_("scope"),
        max_length=255,
        blank=True,
        help_text=_("Zone scope or view name on the server. Empty means the default scope."),
    )
    ttl = models.PositiveIntegerField(verbose_name=_("TTL"), blank=True, null=True)
    first_seen = models.DateTimeField(verbose_name=_("first seen"))
    last_seen = models.DateTimeField(
        verbose_name=_("last changed"),
        help_text=_("When the sync engine last wrote this sighting (created or changed)."),
    )
    last_run = models.ForeignKey(
        to="netbox_dns_inventory.SyncRun",
        on_delete=models.RESTRICT,
        related_name="sightings",
        verbose_name=_("last run"),
    )
    meta = models.JSONField(verbose_name=_("metadata"), default=dict, blank=True)

    class Meta:
        ordering = ("record_id", "source_id", "server", "scope")
        verbose_name = _("sighting")
        verbose_name_plural = _("sightings")
        constraints = (
            models.UniqueConstraint(fields=("record", "source", "server", "scope"), name="dnsinv_unique_sighting"),
        )
        indexes = (
            models.Index(fields=("source", "scope"), name="dnsinv_sighting_src_scope"),
            models.Index(fields=("record",), name="dnsinv_sighting_record"),
        )

    def __str__(self) -> str:
        return f"{self.record_id} @ {self.server}"

    @property
    def last_confirmed(self) -> Any:
        """When this sighting was last confirmed: the last complete snapshot of its source, zone and scope.

        Unchanged sightings are not rewritten on every run, so ``last_seen`` is the time of the last change only.
        """
        from netbox_dns_inventory.models.sources import SourceZoneState  # noqa: PLC0415

        state = (
            SourceZoneState.objects.filter(
                source_id=self.source_id, zone_id=self.record.rrset.zone_id, scope=self.scope
            )
            .only("last_complete_at")
            .first()
        )
        return state.last_complete_at if state else None
