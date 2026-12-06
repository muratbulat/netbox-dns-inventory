"""Typed view of the report and retention settings (defaults in ``conf.DEFAULTS``, documented in docs/reports.md)."""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from netbox_dns_inventory.conf import plugin_setting

from .codes import CONSISTENCY_KINDS, DEFAULT_SCORES, UNUSED_REASONS

__all__ = ("ReportSettings", "RetentionSettings", "get_report_settings", "get_retention_settings")

logger = logging.getLogger(__name__)

DEFAULT_STALE_DYNAMIC_DAYS = 30
DEFAULT_NOT_SEEN_DAYS = 14
MAX_SCORE = 100


@dataclass(frozen=True)
class ReportSettings:
    """Effective report settings. Build with :func:`get_report_settings`; tests may construct it directly."""

    enabled_reasons: frozenset[str] = frozenset(UNUSED_REASONS)
    scores: Mapping[str, int] = field(default_factory=lambda: dict(DEFAULT_SCORES))
    stale_dynamic_days: int = DEFAULT_STALE_DYNAMIC_DAYS
    not_seen_days: int = DEFAULT_NOT_SEEN_DAYS
    consistency_kinds: frozenset[str] = frozenset(CONSISTENCY_KINDS)
    ttl_low: int = 60
    ttl_high: int = 604800
    naming_policies: Mapping[str, re.Pattern[str]] = field(default_factory=dict)
    after_correlation: bool = True
    interval: int = 1440

    def score(self, reason: str) -> int:
        return int(self.scores.get(reason, DEFAULT_SCORES.get(reason, 0)))

    def policy_for(self, zone_name_ci: str) -> re.Pattern[str] | None:
        return self.naming_policies.get(zone_name_ci) or self.naming_policies.get("*")


def _int(value: Any, default: int, *, minimum: int = 0) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(minimum, number)


def _reasons(value: Any) -> frozenset[str]:
    if value is None:
        return frozenset(UNUSED_REASONS)
    return frozenset(str(item) for item in value if str(item) in UNUSED_REASONS)


def _scores(value: Any) -> dict[str, int]:
    scores = dict(DEFAULT_SCORES)
    if isinstance(value, Mapping):
        for reason, score in value.items():
            if reason in scores:
                scores[reason] = min(MAX_SCORE, _int(score, scores[reason]))
    return scores


def _policies(value: Any) -> dict[str, re.Pattern[str]]:
    """Compile the naming policies; an invalid pattern is logged and ignored (the rule stays off for that zone)."""
    policies: dict[str, re.Pattern[str]] = {}
    if not isinstance(value, Mapping):
        return policies
    for zone, pattern in value.items():
        key = "*" if zone == "*" else str(zone).strip().lower()
        if key != "*" and not key.endswith("."):
            key += "."
        try:
            policies[key] = re.compile(str(pattern))
        except re.error:
            logger.warning("naming policy for %s is not a valid regular expression; ignored", key)
    return policies


def get_report_settings() -> ReportSettings:
    """Read the report settings from ``PLUGINS_CONFIG``; invalid values fall back to the defaults."""
    rules = plugin_setting("unused_rules") or {}
    if not isinstance(rules, Mapping):
        rules = {}
    kinds = plugin_setting("consistency_rules")
    return ReportSettings(
        enabled_reasons=_reasons(rules.get("enabled")),
        scores=_scores(rules.get("scores")),
        stale_dynamic_days=_int(rules.get("stale_dynamic_days"), DEFAULT_STALE_DYNAMIC_DAYS, minimum=1),
        not_seen_days=_int(rules.get("not_seen_days"), DEFAULT_NOT_SEEN_DAYS, minimum=1),
        consistency_kinds=frozenset(CONSISTENCY_KINDS)
        if kinds is None
        else frozenset(str(k) for k in kinds if str(k) in CONSISTENCY_KINDS),
        ttl_low=_int(plugin_setting("ttl_low"), 60),
        ttl_high=_int(plugin_setting("ttl_high"), 604800, minimum=1),
        naming_policies=_policies(plugin_setting("naming_policies")),
        after_correlation=bool(plugin_setting("reports_after_correlation")),
        interval=_int(plugin_setting("reports_interval"), 1440),
    )


@dataclass(frozen=True)
class RetentionSettings:
    """Retention periods of ADR-0012."""

    change_days: int = 365
    finding_days: int = 365
    syncrun_days: int = 90
    batch_size: int = 5000
    interval: int = 1440


def get_retention_settings() -> RetentionSettings:
    return RetentionSettings(
        change_days=_int(plugin_setting("change_retention_days"), 365, minimum=1),
        finding_days=_int(plugin_setting("finding_retention_days"), 365, minimum=1),
        syncrun_days=_int(plugin_setting("syncrun_retention_days"), 90, minimum=1),
        batch_size=_int(plugin_setting("prune_batch_size"), 5000, minimum=1),
        interval=_int(plugin_setting("prune_interval"), 1440),
    )
