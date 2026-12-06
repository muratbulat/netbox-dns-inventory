"""Data-quality findings."""

from typing import Any

from django.conf import settings
from django.contrib.contenttypes.fields import GenericForeignKey
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import ValidationError
from django.db import models
from django.db.models.query import ModelIterable
from django.urls import reverse
from django.utils.translation import gettext_lazy as _
from netbox.models import NetBoxModel
from utilities.querysets import RestrictedQuerySet

from netbox_dns_inventory.choices import (
    DNSFindingDispositionChoices,
    DNSFindingSeverityChoices,
    DNSFindingStatusChoices,
)
from netbox_dns_inventory.models.base import choice_color

__all__ = ("FINDING_OBJECT_TARGETS", "DNSFinding", "finding_object_types")

# Objects a finding may point at: every model of this plugin plus the NetBox objects the correlation reports on.
# (app label, model name); a finding that points anywhere else is rejected.
FINDING_OBJECT_TARGETS = (
    ("ipam", "ipaddress"),
    ("ipam", "prefix"),
    ("dcim", "device"),
    ("virtualization", "virtualmachine"),
)
PLUGIN_APP_LABEL = "netbox_dns_inventory"
REDACTION_BATCH = 500


def finding_object_types() -> Any:
    """Queryset of the content types a finding may point at."""
    from django.db.models import Q  # noqa: PLC0415

    query = Q(app_label=PLUGIN_APP_LABEL)
    for app_label, model in FINDING_OBJECT_TARGETS:
        query |= Q(app_label=app_label, model=model)
    return ContentType.objects.filter(query)


_NOT_SET: Any = object()


class DNSFindingQuerySet(RestrictedQuerySet):
    """
    ``RestrictedQuerySet`` that shows a finding only together with its target and with ``details`` redacted for the
    user (A15, ADR-0009 amendment).

    ``details`` copy names and data of the target record and of other objects, so every path that goes through
    ``restrict()`` (REST, GraphQL, UI list and detail, filters, exports, bulk edit, search) applies
    ``visible_findings`` (the target gate) and, when the findings are loaded, ``redact_findings`` (per-user
    redaction, one batch per loaded page). Both live in ``reports/visibility.py``, the single source of truth.
    ``visible_findings`` is called on the already restricted queryset and only restricts the target models, never
    findings, so it cannot recurse.
    """

    _redact_for: Any = _NOT_SET

    def restrict(self, user: Any, action: str = "view") -> Any:
        from netbox_dns_inventory.reports.visibility import visible_findings  # noqa: PLC0415

        queryset = visible_findings(super().restrict(user, action), user)
        if user is not None and not (user.is_active and user.is_superuser):
            queryset = queryset.all()  # a copy: ``restrict`` may have returned the queryset itself
            queryset._redact_for = user
        return queryset

    def _clone(self) -> Any:
        clone = super()._clone()
        clone._redact_for = self._redact_for
        return clone

    def _redacting(self) -> bool:
        return self._redact_for is not _NOT_SET and self._iterable_class is ModelIterable

    def _fetch_all(self) -> None:
        fresh = self._result_cache is None
        super()._fetch_all()
        if fresh and self._redacting() and self._result_cache:
            from netbox_dns_inventory.reports.visibility import redact_findings  # noqa: PLC0415

            redact_findings(self._result_cache, self._redact_for)

    def iterator(self, chunk_size: int | None = None) -> Any:
        rows = super().iterator(chunk_size=chunk_size)
        if not self._redacting():
            yield from rows
            return
        from netbox_dns_inventory.reports.visibility import redact_findings  # noqa: PLC0415

        batch: list[Any] = []
        for row in rows:
            batch.append(row)
            if len(batch) >= REDACTION_BATCH:
                redact_findings(batch, self._redact_for)
                yield from batch
                batch = []
        redact_findings(batch, self._redact_for)
        yield from batch


class DNSFinding(NetBoxModel):
    """A data-quality result with a workflow (acknowledge, suppress, resolve)."""

    objects = DNSFindingQuerySet.as_manager()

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
    disposition = models.CharField(
        verbose_name=_("disposition"),
        max_length=30,
        choices=DNSFindingDispositionChoices,
        default=DNSFindingDispositionChoices.DISPOSITION_NONE,
        db_default=DNSFindingDispositionChoices.DISPOSITION_NONE,
        blank=True,
        help_text=_("Operator decision: keep the object, or list it as a removal candidate."),
    )

    clone_fields = ("kind", "severity", "view")

    class Meta:
        ordering = ("-last_seen", "-id")
        verbose_name = _("finding")
        verbose_name_plural = _("findings")
        constraints = (models.UniqueConstraint(fields=("kind", "fingerprint"), name="dnsinv_unique_finding"),)
        indexes = (
            models.Index(fields=("status", "severity"), name="dnsinv_finding_status_sev"),
            models.Index(fields=("object_type", "object_id"), name="dnsinv_finding_object"),
            models.Index(fields=("kind", "status"), name="dnsinv_finding_kind_status"),
        )

    def __str__(self) -> str:
        # No record data: this text is the ``object_repr`` of the change log and the display of the finding. The
        # fingerprint of some kinds contains an address, so it is not part of it.
        return f"{self.kind} #{self.pk}" if self.pk else str(self.kind)

    def serialize_object(self, exclude: Any = None) -> dict[str, Any]:
        """
        Change-log snapshot without ``details`` and ``fingerprint``: ``details`` copies the data of the finding's
        target and other objects, the fingerprint of some kinds contains an address, and the change log is readable
        with ``core.view_objectchange`` alone. ``exclude`` is the documented ``ChangeLoggingMixin`` hook.
        """
        return dict(super().serialize_object(exclude=[*(exclude or []), "details", "fingerprint"]))

    def refresh_from_db(self, *args: Any, **kwargs: Any) -> None:
        super().refresh_from_db(*args, **kwargs)
        self.__dict__.pop("_dnsinv_redacted_for", None)  # the stored details are loaded again
        self.__dict__.pop("_dnsinv_stored_details", None)

    def save(self, *args: Any, **kwargs: Any) -> None:
        """A finding loaded through ``restrict()`` holds the redacted ``details``; saving never writes them back."""
        if getattr(self, "_dnsinv_redacted_for", None) is not None and not self._state.adding:
            names = kwargs.get("update_fields")
            if names is None:
                names = [f.name for f in self._meta.concrete_fields if not f.primary_key]
            kwargs["update_fields"] = [name for name in names if name != "details"]
        super().save(*args, **kwargs)

    def get_absolute_url(self) -> str:
        return str(reverse("plugins:netbox_dns_inventory:dnsfinding", args=[self.pk]))

    def clean(self) -> None:
        self._validate_object()
        super().clean()

    def _validate_object(self) -> None:
        if self.object_type_id is None:
            if self.object_id is not None:
                raise ValidationError({"object_id": _("An object ID needs an object type.")})
            return
        if not finding_object_types().filter(pk=self.object_type_id).exists():
            raise ValidationError({"object_type": _("Findings cannot refer to objects of this type.")})
        if self.object_id is None:
            raise ValidationError({"object_id": _("An object type needs an object ID.")})
        # An existing finding keeps pointing at an object that was deleted since; only a new finding must hit one.
        model = self.object_type.model_class()
        if self._state.adding and (model is None or not model._default_manager.filter(pk=self.object_id).exists()):
            raise ValidationError({"object_id": _("The referenced object does not exist.")})

    def get_severity_color(self) -> str | None:
        return choice_color(DNSFindingSeverityChoices, self.severity)

    def get_status_color(self) -> str | None:
        return choice_color(DNSFindingStatusChoices, self.status)

    def get_disposition_color(self) -> str | None:
        return choice_color(DNSFindingDispositionChoices, self.disposition)
