"""Prometheus text exposition (version 0.0.4) of aggregate sync, finding and change numbers (docs/dashboards.md).

Hand-written, no dependency. Only aggregates leave the system: per source the status, last success, last run duration,
record count and recent failures; open findings per kind; record changes per action in the last 24 hours. No record,
name, address or secret appears. Label values are escaped as the format requires.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from netbox_dns_inventory.choices import DNSRecordChangeActionChoices as Action
from netbox_dns_inventory.choices import DNSSourceStatusChoices as SourceStatus

from . import health

__all__ = ("CONTENT_TYPE", "render_metrics")

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
_ACTIONS = [value for value, *_rest in Action.CHOICES]
_STATUSES = [value for value, *_rest in SourceStatus.CHOICES]


def _escape(value: Any) -> str:
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _labels(**labels: Any) -> str:
    return "{" + ",".join(f'{key}="{_escape(value)}"' for key, value in labels.items()) + "}" if labels else ""


def _family(name: str, kind: str, help_text: str, samples: Iterable[tuple[str, Any]]) -> list[str]:
    lines = [f"# HELP {name} {help_text}", f"# TYPE {name} {kind}"]
    lines += [f"{name}{labels} {value}" for labels, value in samples]
    return lines


def render_metrics(user: Any) -> str:
    """The metrics of everything ``user`` may view, as exposition text ending in a newline."""
    data = health.source_health(user)
    rows = data.sources
    lines: list[str] = []
    lines += _family(
        "dnsinv_source_status",
        "gauge",
        "Status of a DNS source (1 for the current status, 0 for the others).",
        [(_labels(source=r.source.name, status=s), int(r.source.status == s)) for r in rows for s in _STATUSES],
    )
    lines += _family(
        "dnsinv_source_enabled",
        "gauge",
        "1 when the DNS source is enabled.",
        [(_labels(source=r.source.name), int(r.source.enabled)) for r in rows],
    )
    lines += _family(
        "dnsinv_source_last_success_timestamp_seconds",
        "gauge",
        "Unix time of the last successful synchronization (0: never).",
        [
            (_labels(source=r.source.name), int(r.source.last_success.timestamp()) if r.source.last_success else 0)
            for r in rows
        ],
    )
    lines += _family(
        "dnsinv_source_last_run_duration_seconds",
        "gauge",
        "Duration of the most recent run (0: none or still running).",
        [(_labels(source=r.source.name), round(r.last_duration or 0, 3)) for r in rows],
    )
    lines += _family(
        "dnsinv_source_records",
        "gauge",
        "Records of the source, summed over its zone states.",
        [(_labels(source=r.source.name), r.records) for r in rows],
    )
    lines += _family(
        "dnsinv_source_recent_runs_failed",
        "gauge",
        f"Failed or partial runs among the newest {data.window} runs of the source.",
        [(_labels(source=r.source.name), r.runs_failed) for r in rows],
    )
    kinds = health.findings_per_kind(user)
    lines += _family(
        "dnsinv_findings_open",
        "gauge",
        "Open findings per kind.",
        [(_labels(kind=kind), count) for kind, count in sorted(kinds.items())],
    )
    changes = health.changes_last_24h(user)
    lines += _family(
        "dnsinv_record_changes_24h",
        "gauge",
        "Record changes per action in the last 24 hours.",
        [(_labels(action=action), changes.get(action, 0)) for action in _ACTIONS],
    )
    return "\n".join(lines) + "\n"
