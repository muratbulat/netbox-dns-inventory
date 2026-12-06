"""Correlation runs: one zone (after each reconciled sync unit) or a full recompute (job, command, schedule)."""

from __future__ import annotations

import logging
import zlib
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from django.db import connection, transaction
from django.utils import timezone

from netbox_dns_inventory.conf import plugin_setting
from netbox_dns_inventory.models import DNSSource, DNSZone, IPAssociation, SourceZoneState
from netbox_dns_inventory.sync.reconcile import refresh_statistics

from .engine import ZoneCorrelation, correlate_zone
from .findings import sync_ambiguous_findings, sync_load_balancer_findings
from .mapping import MappingResult, apply_mapping, parse_mapping

__all__ = ("CorrelationSettings", "RecomputeResult", "correlate_one_zone", "get_correlation_settings", "recompute")

logger = logging.getLogger(__name__)

ASSOCIATIONS = IPAssociation._meta.db_table
_ZONE_LOCK = zlib.crc32(b"netbox_dns_inventory.correlation") & 0x7FFFFFFF


@dataclass(frozen=True)
class CorrelationSettings:
    """Effective correlation settings (``PLUGINS_CONFIG``; defaults in ``conf.DEFAULTS``)."""

    correlate_after_sync: bool = True
    interval: int = 60
    prefer_vip_role: bool = True
    lb_mapping: Any = None


def get_correlation_settings() -> CorrelationSettings:
    interval = plugin_setting("correlation_interval")
    return CorrelationSettings(
        correlate_after_sync=bool(plugin_setting("correlate_after_sync")),
        interval=max(0, int(interval or 0)),
        prefer_vip_role=bool(plugin_setting("correlation_prefer_vip_role")),
        lb_mapping=plugin_setting("lb_mapping"),
    )


def correlate_one_zone(zone: DNSZone, *, now: datetime, prefer_vip_role: bool = True) -> ZoneCorrelation:
    """Correlate one zone and refresh its ``ambiguous_association`` findings in one transaction.

    Serialized per zone with a transaction-level advisory lock, so a sync and the scheduled job never interleave on
    the same zone. A fixed number of statements, whatever the zone size.

    After a large write the planner statistics of the association table are refreshed (``ANALYZE``, only when the
    estimate is far below the rows just written). Without it the report queries that follow plan with a "nearly empty
    table" estimate and can pick nested loops that are quadratic in the zone size (measured in docs/benchmarks.md).
    """
    with transaction.atomic():
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_advisory_xact_lock(%s, %s)", [_ZONE_LOCK, int(zone.pk)])
        stats = correlate_zone(zone.pk, now=now, prefer_vip_role=prefer_vip_role)
        refresh_statistics({ASSOCIATIONS: stats.written})
        sync_ambiguous_findings(zone_id=zone.pk, view_id=zone.view_id, now=now)
        # Report rules read the fresh associations (docs/reports.md); a failure there never undoes the correlation.
        from netbox_dns_inventory.reports.run import safe_zone_reports  # noqa: PLC0415  (reports import correlation)

        safe_zone_reports(zone, now=now)
    return stats


@dataclass
class RecomputeResult:
    """Totals of a recompute."""

    zones: int = 0
    associations: int = 0
    written: int = 0
    deleted: int = 0
    mapping: MappingResult = field(default_factory=MappingResult)
    findings: dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "zones": self.zones,
            "associations": self.associations,
            "written": self.written,
            "deleted": self.deleted,
            "mapping": self.mapping.as_dict(),
            "findings": self.findings,
        }


def recompute(
    *,
    source: DNSSource | None = None,
    now: datetime | None = None,
    settings: CorrelationSettings | None = None,
    log: logging.Logger | None = None,
) -> RecomputeResult:
    """Recompute associations of every zone (or the zones ``source`` synchronizes), one transaction per zone.

    A full run (no ``source``) also applies the load balancer mapping adapter (when configured) and refreshes the
    load balancer findings.
    """
    log = log or logger
    settings = settings or get_correlation_settings()
    now = now or timezone.now()
    zones = DNSZone.objects.all().order_by("pk")
    if source is not None:
        zones = zones.filter(pk__in=SourceZoneState.objects.filter(source=source).values("zone_id"))
    result = RecomputeResult()
    for zone in zones.only("pk", "view_id", "name", "name_ci"):
        stats = correlate_one_zone(zone, now=now, prefer_vip_role=settings.prefer_vip_role)
        result.zones += 1
        result.associations += stats.associations
        result.written += stats.written
        result.deleted += stats.deleted
    if source is None:
        result.mapping = apply_mapping(parse_mapping(settings.lb_mapping))
        result.findings = sync_load_balancer_findings(now=now)
    log.info("correlation: %s", result.as_dict())
    return result
