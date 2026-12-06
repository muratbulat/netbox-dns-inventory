"""Persistent staging of normalized snapshots (ADR-0007). Internal: not exposed in the UI, REST API or GraphQL."""

from django.db import models
from django.utils.translation import gettext_lazy as _

from netbox_dns_inventory.models.base import InventoryModel

__all__ = ("SyncStagedRecord",)


class SyncStagedRecord(InventoryModel):
    """One normalized record of a zone snapshot, waiting to be reconciled (or held for approval)."""

    run = models.ForeignKey(
        to="netbox_dns_inventory.SyncRun",
        on_delete=models.CASCADE,
        related_name="staged_records",
        verbose_name=_("sync run"),
    )
    zone = models.ForeignKey(
        to="netbox_dns_inventory.DNSZone",
        on_delete=models.CASCADE,
        related_name="+",
        verbose_name=_("zone"),
    )
    view = models.CharField(verbose_name=_("provider view"), max_length=255, blank=True)
    fqdn = models.CharField(verbose_name=_("FQDN"), max_length=1024)
    fqdn_ci = models.CharField(verbose_name=_("FQDN (case-folded)"), max_length=1024)
    fqdn_rev = models.CharField(verbose_name=_("FQDN (reversed labels)"), max_length=1024)
    is_wildcard = models.BooleanField(verbose_name=_("wildcard"), default=False)
    rrtype = models.PositiveIntegerField(verbose_name=_("record type"))
    ttl = models.PositiveIntegerField(verbose_name=_("TTL"), blank=True, null=True)
    rdata_text = models.TextField(verbose_name=_("record data"))
    rdata_digest = models.BinaryField(verbose_name=_("data digest"), max_length=32)
    address = models.GenericIPAddressField(verbose_name=_("address"), blank=True, null=True)
    target_ci = models.CharField(  # noqa: DJ001  (NULL means "no target", as on DNSRecord)
        verbose_name=_("target (case-folded)"), max_length=1024, blank=True, null=True
    )
    port = models.PositiveIntegerField(verbose_name=_("port"), blank=True, null=True)
    priority = models.PositiveIntegerField(verbose_name=_("priority"), blank=True, null=True)
    standard = models.BooleanField(verbose_name=_("standard"), default=True)
    scope = models.CharField(verbose_name=_("scope"), max_length=255, blank=True)
    server = models.CharField(verbose_name=_("server"), max_length=255)
    meta = models.JSONField(verbose_name=_("metadata"), default=dict, blank=True)

    class Meta:
        ordering = ("run_id", "zone_id", "id")
        verbose_name = _("staged record")
        verbose_name_plural = _("staged records")
        indexes = (models.Index(fields=("run", "zone", "scope"), name="dnsinv_staged_run_zone_scope"),)

    def __str__(self) -> str:
        return f"{self.fqdn} {self.rrtype} {self.rdata_text}"
