"""Typed, validated view of the plugin settings used by the sync engine (defaults live in ``conf.DEFAULTS``)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from netbox_dns_inventory.conf import DEFAULTS, plugin_setting

SYNC_KEYS = (
    "allowed_targets",
    "allowed_ports",
    "allowed_target_suffixes",
    "import_roots",
    "secret_env_prefix",
    "secret_dirs",
    "allow_insecure_winrm",
    "ca_dirs",
    "mass_delete_threshold",
    "forced_full_refresh_runs",
    "max_events_per_run",
    "retry_attempts",
    "retry_backoff_seconds",
    "failure_finding_after",
    "require_soa",
    "dnssec_drop_types",
    "staging_chunk_size",
    "max_import_bytes",
)


@dataclass(frozen=True)
class SyncSettings:
    """Effective sync settings. Build with :func:`get_settings`; tests may construct it directly."""

    allowed_targets: tuple[str, ...] = ()
    allowed_ports: tuple[int, ...] | None = None
    allowed_target_suffixes: tuple[str, ...] = ()
    import_roots: tuple[str, ...] = ()
    secret_env_prefix: str = "DNSINV_"  # noqa: S105  # nosec B105 - a name prefix, not a secret
    secret_dirs: tuple[str, ...] = ()
    allow_insecure_winrm: bool = False
    ca_dirs: tuple[str, ...] = ()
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
    values = {**{k: DEFAULTS[k] for k in SYNC_KEYS}, **{k: v for k, v in raw.items() if k in SYNC_KEYS}}
    drop = values["dnssec_drop_types"]
    ports = values["allowed_ports"]
    return SyncSettings(
        allowed_targets=_as_tuple(values["allowed_targets"], "allowed_targets"),
        allowed_ports=None if ports is None else tuple(_non_negative_int(p, "allowed_ports") for p in ports),
        allowed_target_suffixes=_as_tuple(values["allowed_target_suffixes"], "allowed_target_suffixes"),
        import_roots=_as_tuple(values["import_roots"], "import_roots"),
        secret_env_prefix=str(values["secret_env_prefix"] or ""),
        secret_dirs=_as_tuple(values["secret_dirs"], "secret_dirs"),
        allow_insecure_winrm=values["allow_insecure_winrm"] is True,
        ca_dirs=_as_tuple(values["ca_dirs"], "ca_dirs"),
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
    """Read ``PLUGINS_CONFIG['netbox_dns_inventory']`` through ``conf.plugin_setting``."""
    return build_settings({name: plugin_setting(name) for name in SYNC_KEYS})
