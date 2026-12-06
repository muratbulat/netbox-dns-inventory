"""Sources and synchronization bookkeeping models."""

import logging
from typing import Any

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models
from django.urls import reverse
from django.utils.translation import gettext_lazy as _
from netbox.models import PrimaryModel
from netbox.models.features import JobsMixin

from netbox_dns_inventory.choices import DNSSourceStatusChoices, SyncRunModeChoices, SyncRunStatusChoices
from netbox_dns_inventory.models.base import InventoryModel, choice_color
from netbox_dns_inventory.validators import validate_non_secret_config, validate_secret_ref

logger = logging.getLogger(__name__)

__all__ = ("DNSSource", "SourceZoneState", "SyncRun")


class DNSSource(JobsMixin, PrimaryModel):
    """A configured collection endpoint (one DNS server, one zone-transfer primary, one import feed)."""

    name = models.CharField(verbose_name=_("name"), max_length=100, unique=True)
    provider = models.CharField(
        verbose_name=_("provider"),
        max_length=100,
        help_text=_("Key of the provider implementation that collects the data."),
    )
    config = models.JSONField(
        verbose_name=_("configuration"),
        default=dict,
        blank=True,
        validators=[validate_non_secret_config],
        help_text=_("Provider settings as a JSON object. Must not contain secrets; use a secret reference instead."),
    )
    secret_ref = models.CharField(
        verbose_name=_("secret reference"),
        max_length=255,
        blank=True,
        validators=[validate_secret_ref],
        help_text=_(
            "Reference to a secret, either env:NAME (environment variable) or file:/absolute/path. "
            "Never enter the secret itself."
        ),
    )
    view = models.ForeignKey(
        to="netbox_dns_inventory.DNSView",
        on_delete=models.PROTECT,
        related_name="sources",
        verbose_name=_("view"),
    )
    zone_group = models.ForeignKey(
        to="netbox_dns_inventory.ZoneGroup",
        on_delete=models.SET_NULL,
        related_name="sources",
        blank=True,
        null=True,
        verbose_name=_("zone group"),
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
    enabled = models.BooleanField(verbose_name=_("enabled"), default=True)
    sync_interval = models.PositiveIntegerField(
        verbose_name=_("sync interval"),
        blank=True,
        null=True,
        help_text=_("Minutes between scheduled synchronizations. Leave empty for manual runs only."),
    )
    priority = models.PositiveSmallIntegerField(
        verbose_name=_("priority"),
        default=100,
        help_text=_("Lower values win when sources disagree."),
    )
    stale_after = models.PositiveIntegerField(
        verbose_name=_("stale after"),
        default=24,
        help_text=_("Hours without a successful synchronization after which the data of this source is stale."),
    )
    status = models.CharField(
        verbose_name=_("status"),
        max_length=30,
        choices=DNSSourceStatusChoices,
        default=DNSSourceStatusChoices.STATUS_NEW,
        editable=False,
    )
    last_success = models.DateTimeField(verbose_name=_("last success"), blank=True, null=True, editable=False)

    clone_fields = ("provider", "view", "zone_group", "vrf", "environment_tag", "tenant", "enabled", "sync_interval")

    class Meta:
        ordering = ("name",)
        verbose_name = _("DNS source")
        verbose_name_plural = _("DNS sources")
        permissions = (("run_sync", "Run a synchronization of the DNS source"),)

    def __str__(self) -> str:
        return str(self.name)

    def clean(self) -> None:
        super().clean()
        from netbox_dns_inventory.providers.registry import available_providers  # noqa: PLC0415

        providers = available_providers()
        if self.provider and self.provider not in providers:
            raise ValidationError({"provider": _("Unknown provider. Install the provider or pick an available one.")})
        provider_class = providers.get(self.provider)
        if provider_class is not None and isinstance(self.config, dict):
            # The provider's own configuration rules run here, so a bad source is refused when it is saved rather
            # than failing at its first run. Secrets and run-time inputs are not resolved (see check_source_config).
            from netbox_dns_inventory.conf import plugin_setting  # noqa: PLC0415
            from netbox_dns_inventory.providers.base import accepts_keyword  # noqa: PLC0415
            from netbox_dns_inventory.providers.errors import ProviderError  # noqa: PLC0415

            extra: dict[str, Any] = {}
            if accepts_keyword(provider_class.check_source_config, "operator"):  # additive keyword (api_version 1)
                extra["operator"] = {
                    "allow_insecure_winrm": plugin_setting("allow_insecure_winrm") is True,
                    "ca_dirs": tuple(plugin_setting("ca_dirs") or ()),
                }
            try:
                problems = provider_class.check_source_config(
                    self.config,
                    secret_supplied=bool(self.secret_ref),
                    import_roots=tuple(plugin_setting("import_roots") or ()),
                    **extra,
                )
            except ProviderError as exc:  # the expected failure: the provider's own, secret-scrubbed message
                problems = [str(exc)]
            except Exception as exc:
                # Anything else is a bug or an environment problem. The text of the exception may name paths or
                # values, so it is neither shown nor logged; the class name is enough to find the cause.
                logger.error("source configuration check failed unexpectedly (%s)", type(exc).__name__)
                raise ValidationError(
                    {"config": _("The configuration could not be checked. See the server log for details.")}
                ) from None
            if problems:
                raise ValidationError({"config": [str(problem) for problem in problems]})

    def save(self, *args: Any, **kwargs: Any) -> None:
        super().save(*args, **kwargs)
        # Keep the periodic synchronization job in line with sync_interval and enabled (documented JobRunner API).
        from netbox_dns_inventory.sync.jobs import schedule_source  # noqa: PLC0415  (jobs import the models)

        schedule_source(self)

    def get_absolute_url(self) -> str:
        return str(reverse("plugins:netbox_dns_inventory:dnssource", args=[self.pk]))

    def get_status_color(self) -> str | None:
        return choice_color(DNSSourceStatusChoices, self.status)


class SyncRun(InventoryModel):
    """One synchronization execution of a source."""

    source = models.ForeignKey(
        to="netbox_dns_inventory.DNSSource",
        on_delete=models.CASCADE,
        related_name="runs",
        verbose_name=_("source"),
    )
    job = models.ForeignKey(
        to="core.Job",
        on_delete=models.SET_NULL,
        related_name="+",
        blank=True,
        null=True,
        verbose_name=_("job"),
    )
    mode = models.CharField(
        verbose_name=_("mode"),
        max_length=30,
        choices=SyncRunModeChoices,
        default=SyncRunModeChoices.MODE_FULL,
    )
    started = models.DateTimeField(verbose_name=_("started"))
    finished = models.DateTimeField(verbose_name=_("finished"), blank=True, null=True)
    status = models.CharField(
        verbose_name=_("status"),
        max_length=30,
        choices=SyncRunStatusChoices,
        default=SyncRunStatusChoices.STATUS_RUNNING,
    )
    counters = models.JSONField(verbose_name=_("counters"), default=dict, blank=True)
    snapshot_digest = models.CharField(verbose_name=_("snapshot digest"), max_length=64, blank=True)
    approved_by = models.ForeignKey(
        to=settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        related_name="+",
        blank=True,
        null=True,
        verbose_name=_("approved by"),
    )
    approved_at = models.DateTimeField(verbose_name=_("approved at"), blank=True, null=True)

    class Meta:
        ordering = ("-started", "-id")
        verbose_name = _("sync run")
        verbose_name_plural = _("sync runs")
        indexes = (models.Index(fields=("source", "-started"), name="dnsinv_syncrun_src_started"),)
        permissions = (("approve", "Approve a held sync run and apply its staged snapshot"),)

    def __str__(self) -> str:
        return f"{self.source} @ {self.started:%Y-%m-%d %H:%M:%S}"

    def get_status_color(self) -> str | None:
        return choice_color(SyncRunStatusChoices, self.status)


class SourceZoneState(InventoryModel):
    """Per source and zone status that makes safe reconciliation possible."""

    source = models.ForeignKey(
        to="netbox_dns_inventory.DNSSource",
        on_delete=models.CASCADE,
        related_name="zone_states",
        verbose_name=_("source"),
    )
    zone = models.ForeignKey(
        to="netbox_dns_inventory.DNSZone",
        on_delete=models.CASCADE,
        related_name="source_states",
        verbose_name=_("zone"),
    )
    scope = models.CharField(
        verbose_name=_("scope"),
        max_length=255,
        blank=True,
        default="",
        help_text=_("Zone scope on the server. Empty means the default scope."),
    )
    last_serial = models.PositiveBigIntegerField(verbose_name=_("last serial"), blank=True, null=True)
    last_complete_run = models.ForeignKey(
        to="netbox_dns_inventory.SyncRun",
        on_delete=models.SET_NULL,
        related_name="+",
        blank=True,
        null=True,
        verbose_name=_("last complete run"),
    )
    last_attempt_status = models.CharField(
        verbose_name=_("last attempt status"),
        max_length=30,
        choices=SyncRunStatusChoices,
        blank=True,
    )
    last_complete_at = models.DateTimeField(
        verbose_name=_("last complete at"),
        blank=True,
        null=True,
        help_text=_("When a complete snapshot last confirmed the data (reconciled or serial unchanged)."),
    )
    record_count = models.PositiveIntegerField(verbose_name=_("record count"), default=0)
    skipped_runs = models.PositiveIntegerField(
        verbose_name=_("skipped runs"),
        default=0,
        help_text=_("Consecutive runs that skipped this zone because its serial was unchanged."),
    )

    class Meta:
        ordering = ("source_id", "zone_id", "scope")
        verbose_name = _("source zone state")
        verbose_name_plural = _("source zone states")
        constraints = (
            models.UniqueConstraint(fields=("source", "zone", "scope"), name="dnsinv_unique_sourcezonestate_scope"),
        )

    def __str__(self) -> str:
        suffix = f" [{self.scope}]" if self.scope else ""
        return f"{self.source} / {self.zone}{suffix}"

    def get_last_attempt_status_color(self) -> str | None:
        return choice_color(SyncRunStatusChoices, self.last_attempt_status)
