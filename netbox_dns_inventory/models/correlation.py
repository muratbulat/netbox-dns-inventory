"""Correlation of DNS record addresses with NetBox objects."""

from django.db import models
from django.utils.translation import gettext_lazy as _

from netbox_dns_inventory.choices import IPAssociationPinChoices, IPAssociationStateChoices
from netbox_dns_inventory.models.base import InventoryModel, RecordLinkedQuerySet, choice_color

__all__ = ("IPAssociation",)


class IPAssociation(InventoryModel):
    """Link between a record's address and a NetBox IP address, scoped by VRF."""

    objects = RecordLinkedQuerySet.as_manager()

    record = models.ForeignKey(
        to="netbox_dns_inventory.DNSRecord",
        on_delete=models.CASCADE,
        related_name="ip_associations",
        verbose_name=_("record"),
    )
    address = models.GenericIPAddressField(verbose_name=_("address"))
    vrf = models.ForeignKey(
        to="ipam.VRF",
        on_delete=models.PROTECT,
        related_name="+",
        blank=True,
        null=True,
        verbose_name=_("VRF"),
    )
    ip_address = models.ForeignKey(
        to="ipam.IPAddress",
        on_delete=models.SET_NULL,
        related_name="dns_associations",
        blank=True,
        null=True,
        verbose_name=_("IP address"),
    )
    prefix = models.ForeignKey(
        to="ipam.Prefix",
        on_delete=models.SET_NULL,
        related_name="dns_associations",
        blank=True,
        null=True,
        verbose_name=_("prefix"),
    )
    state = models.CharField(
        verbose_name=_("state"),
        max_length=30,
        choices=IPAssociationStateChoices,
        default=IPAssociationStateChoices.STATE_UNRESOLVED,
    )
    candidates = models.PositiveIntegerField(
        verbose_name=_("candidates"),
        default=0,
        help_text=_("Number of NetBox IP addresses that matched within the scope."),
    )
    reason = models.CharField(verbose_name=_("reason"), max_length=100, blank=True)
    pinned = models.CharField(
        verbose_name=_("pinned"),
        max_length=30,
        choices=IPAssociationPinChoices,
        default=IPAssociationPinChoices.PIN_NONE,
    )
    computed_at = models.DateTimeField(verbose_name=_("computed at"))

    class Meta:
        ordering = ("address", "vrf_id", "id")
        verbose_name = _("IP association")
        verbose_name_plural = _("IP associations")
        constraints = (
            models.UniqueConstraint(
                fields=("record", "address", "vrf"),
                name="dnsinv_unique_ipassociation",
                nulls_distinct=False,
            ),
        )
        indexes = (
            models.Index(fields=("ip_address",), name="dnsinv_ipassoc_ip_address"),
            models.Index(fields=("address", "vrf"), name="dnsinv_ipassoc_addr_vrf"),
        )

    def __str__(self) -> str:
        return f"{self.address} ({self.state})"

    def get_state_color(self) -> str | None:
        return choice_color(IPAssociationStateChoices, self.state)

    def get_pinned_color(self) -> str | None:
        return choice_color(IPAssociationPinChoices, self.pinned)
