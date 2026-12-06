"""Data-quality findings."""

from django.conf import settings
from django.contrib.contenttypes.fields import GenericForeignKey
from django.db import models
from django.urls import reverse
from django.utils.translation import gettext_lazy as _
from netbox.models import NetBoxModel

from netbox_dns_inventory.choices import DNSFindingSeverityChoices, DNSFindingStatusChoices
from netbox_dns_inventory.models.base import choice_color

__all__ = ("DNSFinding",)


class DNSFinding(NetBoxModel):
    """A data-quality result with a workflow (acknowledge, suppress, resolve)."""

    kind = models.CharField(verbose_name=_("kind"), max_length=100)
    reason_code = models.CharField(verbose_name=_("reason code"), max_length=100, blank=True)
    severity = models.CharField(
        verbose_name=_("severity"),
        max_length=30,
        choices=DNSFindingSeverityChoices,
        default=DNSFindingSeverityChoices.SEVERITY_INFO,
    )
    score = models.PositiveIntegerField(verbose_name=_("score"), default=0)
    object_type = models.ForeignKey(
        to="contenttypes.ContentType",
        on_delete=models.CASCADE,
        related_name="+",
        blank=True,
        null=True,
        verbose_name=_("object type"),
    )
    object_id = models.PositiveBigIntegerField(verbose_name=_("object ID"), blank=True, null=True)
    object = GenericForeignKey(ct_field="object_type", fk_field="object_id")
    view = models.ForeignKey(
        to="netbox_dns_inventory.DNSView",
        on_delete=models.SET_NULL,
        related_name="findings",
        blank=True,
        null=True,
        verbose_name=_("view"),
    )
    fingerprint = models.CharField(
        verbose_name=_("fingerprint"),
        max_length=64,
        help_text=_("Stable identifier of the finding, so that repeated detections update one finding."),
    )
    details = models.JSONField(verbose_name=_("details"), default=dict, blank=True)
    status = models.CharField(
        verbose_name=_("status"),
        max_length=30,
        choices=DNSFindingStatusChoices,
        default=DNSFindingStatusChoices.STATUS_OPEN,
    )
    first_seen = models.DateTimeField(verbose_name=_("first seen"))
    last_seen = models.DateTimeField(verbose_name=_("last seen"))
    assigned_to = models.ForeignKey(
        to=settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        related_name="+",
        blank=True,
        null=True,
        verbose_name=_("assigned to"),
    )
    suppressed_until = models.DateTimeField(verbose_name=_("suppressed until"), blank=True, null=True)
    ack_comment = models.TextField(verbose_name=_("acknowledgement comment"), blank=True)

    clone_fields = ("kind", "severity", "view")

    class Meta:
        ordering = ("-last_seen", "-id")
        verbose_name = _("finding")
        verbose_name_plural = _("findings")
        constraints = (models.UniqueConstraint(fields=("kind", "fingerprint"), name="dnsinv_unique_finding"),)
        indexes = (
            models.Index(fields=("status", "severity"), name="dnsinv_finding_status_sev"),
            models.Index(fields=("object_type", "object_id"), name="dnsinv_finding_object"),
        )

    def __str__(self) -> str:
        return f"{self.kind} ({self.fingerprint[:12]})"

    def get_absolute_url(self) -> str:
        return str(reverse("plugins:netbox_dns_inventory:dnsfinding", args=[self.pk]))

    def get_severity_color(self) -> str | None:
        return choice_color(DNSFindingSeverityChoices, self.severity)

    def get_status_color(self) -> str | None:
        return choice_color(DNSFindingStatusChoices, self.status)
