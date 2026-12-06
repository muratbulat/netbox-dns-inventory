"""Typed access to the plugin settings used by the sync engine, with defaults and validation."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from netbox.plugins import get_plugin_config

PLUGIN = "netbox_dns_inventory"

DEFAULTS: dict[str, Any] = {
    "allowed_targets": [],
    "import_roots": [],
    "mass_delete_threshold": 0.30,
    "forced_full_refresh_runs": 24,
    "max_events_per_run": 100,
    "retry_attempts": 3,
    "retry_backoff_seconds": 2.0,
    "failure_finding_after": 3,
    "require_soa": True,
    "dnssec_drop_types": None,
    "staging_chunk_size": 5000,
    "max_import_bytes": 32 * 1024 * 1024,
}


@dataclass(frozen=True)
class SyncSettings:
    """Effective sync settings. Build with :func:`get_settings`; tests may construct it directly."""

    allowed_targets: tuple[str, ...] = ()
    import_roots: tuple[str, ...] = ()
    mass_delete_threshold: float = 0.30
    forced_full_refresh_runs: int = 24
    max_events_per_run: int = 100
    retry_attempts: int = 3
    retry_backoff_seconds: float = 2.0
    failure_finding_after: int = 3
    require_soa: bool = True
    dnssec_drop_types: tuple[str, ...] | None = None
    staging_chunk_size: int = 5000
    max_import_bytes: int = 32 * 1024 * 1024


def _as_tuple(value: Any, name: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str) or not isinstance(value, list | tuple | set | frozenset):
        raise ValueError(f"{name} must be a list of strings")
    return tuple(str(item) for item in value)


def _bounded_float(value: Any, name: str, low: float, high: float) -> float:
    number = float(value)
    if not low <= number <= high:
        raise ValueError(f"{name} must be between {low} and {high}")
    return number


def _non_negative_int(value: Any, name: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be an integer")
    number = int(value)
    if number < 0:
        raise ValueError(f"{name} must not be negative")
    return number


def build_settings(raw: Mapping[str, Any]) -> SyncSettings:
    """Validate a settings mapping (missing keys take the defaults). Raises ``ValueError`` on invalid values."""
    values = {**DEFAULTS, **{k: v for k, v in raw.items() if k in DEFAULTS}}
    drop = values["dnssec_drop_types"]
    return SyncSettings(
        allowed_targets=_as_tuple(values["allowed_targets"], "allowed_targets"),
        import_roots=_as_tuple(values["import_roots"], "import_roots"),
        mass_delete_threshold=_bounded_float(values["mass_delete_threshold"], "mass_delete_threshold", 0.0, 1.0),
        forced_full_refresh_runs=max(
            1, _non_negative_int(values["forced_full_refresh_runs"], "forced_full_refresh_runs")
        ),
        max_events_per_run=_non_negative_int(values["max_events_per_run"], "max_events_per_run"),
        retry_attempts=_non_negative_int(values["retry_attempts"], "retry_attempts"),
        retry_backoff_seconds=_bounded_float(values["retry_backoff_seconds"], "retry_backoff_seconds", 0.0, 3600.0),
        failure_finding_after=max(1, _non_negative_int(values["failure_finding_after"], "failure_finding_after")),
        require_soa=bool(values["require_soa"]),
        dnssec_drop_types=None if drop is None else _as_tuple(drop, "dnssec_drop_types"),
        staging_chunk_size=max(1, _non_negative_int(values["staging_chunk_size"], "staging_chunk_size")),
        max_import_bytes=max(1, _non_negative_int(values["max_import_bytes"], "max_import_bytes")),
    )


def get_settings() -> SyncSettings:
    """Read ``PLUGINS_CONFIG['netbox_dns_inventory']`` through the documented ``get_plugin_config`` accessor."""
    raw = {name: get_plugin_config(PLUGIN, name, default) for name, default in DEFAULTS.items()}
    return build_settings(raw)
