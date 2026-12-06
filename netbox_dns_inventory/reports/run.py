"""Evaluation of all report rules: per zone (after correlation, inside its transaction) or for every zone (job)."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from django.db import DatabaseError, transaction
from django.utils import timezone

from netbox_dns_inventory.models import DNSZone

from . import codes
from .consistency import evaluate_consistency
from .settings import ReportSettings, get_report_settings
from .store import Detection, reactivate_expired, store_zone_findings
from .unused import evaluate_unused

__all__ = ("REPORT_RULE_KINDS", "ReportRun", "run_reports", "run_zone_reports", "safe_zone_reports")

logger = logging.getLogger(__name__)

# Every kind written by the report rules; a kind whose rule is disabled is resolved on the next evaluation.
REPORT_RULE_KINDS = (codes.KIND_UNUSED, *codes.CONSISTENCY_KINDS)


def run_zone_reports(
    zone: DNSZone,
    *,
    now: datetime,
    settings: ReportSettings | None = None,
    unused: bool = True,
    consistency: bool = True,
) -> dict[str, int]:
    """Evaluate the report rules of one zone and store the findings. A fixed number of statements.

    ``unused`` and ``consistency`` select the rule groups; only the kinds of the evaluated groups are resolved. Call
    inside a transaction (the correlation of the zone holds one). Returns the store counters plus the number of
    detections per kind.
    """
    settings = settings or get_report_settings()
    detections: list[Detection] = []
    kinds: list[str] = []
    if unused:
        detections += evaluate_unused(zone, now=now, settings=settings)
        kinds.append(codes.KIND_UNUSED)
    if consistency:
        detections += evaluate_consistency(zone, now=now, settings=settings)
        kinds.extend(codes.CONSISTENCY_KINDS)
    counters = store_zone_findings(zone_id=zone.pk, kinds=kinds, detections=detections, now=now)
    for detection in detections:
        counters[detection.kind] = counters.get(detection.kind, 0) + 1
    return counters


def safe_zone_reports(zone: DNSZone, *, now: datetime, settings: ReportSettings | None = None) -> dict[str, int] | None:
    """:func:`run_zone_reports` in a savepoint: a database error is logged and rolled back, never raised.

    Used after the correlation of a zone, so that a failing report rule never undoes the correlation or the sync.
    """
    settings = settings or get_report_settings()
    if not settings.after_correlation:
        return None
    try:
        with transaction.atomic():
            return run_zone_reports(zone, now=now, settings=settings)
    except DatabaseError:
        logger.exception("reports of zone %s failed; the scheduled report job retries", zone.pk)
        return None


@dataclass
class ReportRun:
    """Totals of a run over several zones."""

    zones: int = 0
    reactivated: int = 0
    counters: dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {"zones": self.zones, "reactivated": self.reactivated, **self.counters}


def run_reports(
    *,
    zones: Any = None,
    now: datetime | None = None,
    settings: ReportSettings | None = None,
    log: logging.Logger | None = None,
    unused: bool = True,
    consistency: bool = True,
) -> ReportRun:
    """Evaluate the reports of ``zones`` (default: every zone), one transaction per zone; reactivate expired
    suppressions first."""
    log = log or logger
    now = now or timezone.now()
    settings = settings or get_report_settings()
    result = ReportRun()
    result.reactivated = reactivate_expired(now)
    queryset = zones if zones is not None else DNSZone.objects.all()
    for zone in queryset.order_by("pk"):
        with transaction.atomic():
            counters = run_zone_reports(zone, now=now, settings=settings, unused=unused, consistency=consistency)
        result.zones += 1
        for key, value in counters.items():
            result.counters[key] = result.counters.get(key, 0) + value
    log.info("reports: %s", result.as_dict())
    return result
