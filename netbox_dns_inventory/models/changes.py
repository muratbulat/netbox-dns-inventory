"""Plugin-owned history of DNS changes (written by the sync engine)."""

from django.db import models
from django.utils.translation import gettext_lazy as _

from netbox_dns_inventory.choices import DNSRecordChangeActionChoices
from netbox_dns_inventory.models.base import InventoryModel, RecordAndSetLinkedQuerySet, choice_color

__all__ = ("DNSRecordChange",)


class DNSRecordChange(InventoryModel):
    """A change of a record set or record detected by a synchronization."""

    objects = RecordAndSetLinkedQuerySet.as_manager()

    rrset = models.ForeignKey(
        to="netbox_dns_inventory.DNSRRset",
        on_delete=models.SET_NULL,
        related_name="changes",
        blank=True,
        null=True,
        verbose_name=_("record set"),
    )
    # Copies of the identifying data, so that the history survives the deletion of the record set or zone.
    fqdn = models.CharField(verbose_name=_("FQDN"), max_length=1024, blank=True)
    rrtype = models.PositiveIntegerField(verbose_name=_("record type"), blank=True, null=True)
    zone_name = models.CharField(verbose_name=_("zone name"), max_length=255, blank=True)
    view_name = models.CharField(verbose_name=_("view name"), max_length=100, blank=True)
    record = models.ForeignKey(
        to="netbox_dns_inventory.DNSRecord",
        on_delete=models.SET_NULL,
        related_name="changes",
        blank=True,
        null=True,
        verbose_name=_("record"),
    )
    run = models.ForeignKey(
        to="netbox_dns_inventory.SyncRun",
        on_delete=models.SET_NULL,
        related_name="changes",
        blank=True,
        null=True,
        verbose_name=_("sync run"),
    )
    source = models.ForeignKey(
        to="netbox_dns_inventory.DNSSource",
        on_delete=models.SET_NULL,
        related_name="changes",
        blank=True,
        null=True,
        verbose_name=_("source"),
    )
    server = models.CharField(verbose_name=_("server"), max_length=255, blank=True)
    action = models.CharField(
        verbose_name=_("action"),
        max_length=30,
        choices=DNSRecordChangeActionChoices,
    )
    before = models.JSONField(verbose_name=_("before"), blank=True, null=True)
    after = models.JSONField(verbose_name=_("after"), blank=True, null=True)
    at = models.DateTimeField(verbose_name=_("at"))
    is_vip = models.BooleanField(
        verbose_name=_("VIP when changed"),
        default=False,
        db_default=False,
        help_text=_("The record set resolved to a load balancer or other VIP when the change was recorded."),
    )

    class Meta:
        ordering = ("-at", "-id")
        verbose_name = _("record change")
        verbose_name_plural = _("record changes")
        indexes = (
            models.Index(fields=("rrset", "-at"), name="dnsinv_change_rrset_at"),
            models.Index(fields=("at",), name="dnsinv_change_at"),
            models.Index(fields=("source", "-at"), name="dnsinv_change_source_at"),
        )

    def __str__(self) -> str:
        return f"{self.get_action_display()} {self.fqdn or self.rrset_id} @ {self.at:%Y-%m-%d %H:%M:%S}"

    def get_action_color(self) -> str | None:
        return choice_color(DNSRecordChangeActionChoices, self.action)
