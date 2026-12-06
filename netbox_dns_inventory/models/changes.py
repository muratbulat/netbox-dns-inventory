"""Plugin-owned history of DNS changes (written by the sync engine)."""

from django.db import models
from django.utils.translation import gettext_lazy as _

from netbox_dns_inventory.choices import DNSRecordChangeActionChoices
from netbox_dns_inventory.models.base import InventoryModel, choice_color

__all__ = ("DNSRecordChange",)


class DNSRecordChange(InventoryModel):
    """A change of a record set or record detected by a synchronization."""

    rrset = models.ForeignKey(
        to="netbox_dns_inventory.DNSRRset",
        on_delete=models.CASCADE,
        related_name="changes",
        verbose_name=_("record set"),
    )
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

    class Meta:
        ordering = ("-at", "-id")
        verbose_name = _("record change")
        verbose_name_plural = _("record changes")
        indexes = (
            models.Index(fields=("rrset", "-at"), name="dnsinv_change_rrset_at"),
            models.Index(fields=("at",), name="dnsinv_change_at"),
        )

    def __str__(self) -> str:
        return f"{self.get_action_display()} {self.rrset_id} @ {self.at:%Y-%m-%d %H:%M:%S}"

    def get_action_color(self) -> str | None:
        return choice_color(DNSRecordChangeActionChoices, self.action)
