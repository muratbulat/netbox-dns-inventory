"""Read plugin settings with in-code defaults.

Settings come from ``PLUGINS_CONFIG["netbox_dns_inventory"]`` through NetBox's documented
``netbox.plugins.get_plugin_config``. Defaults live here so that a missing key is always the safe (deny) value.
"""

from __future__ import annotations

from typing import Any

PLUGIN_NAME = "netbox_dns_inventory"

DEFAULTS: dict[str, Any] = {
    # Add DNS sources, views and zones to NetBox global search.
    "global_search": True,
    # Also index record sets and records (opt-in: set-based sync writes bypass the search cache signals).
    "global_search_records": False,
    # Hosts, IP addresses or CIDRs providers may connect to. Empty: every target is denied.
    "allowed_targets": [],
    # Directories from which file imports may read by path. Empty: uploads only.
    "import_roots": [],
    # Sync engine (docs/sync.md). Hold a zone snapshot more than this fraction smaller than the last complete one.
    "mass_delete_threshold": 0.30,
    # Fetch a zone in full at least every N serial-gated runs, even if its serial is unchanged.
    "forced_full_refresh_runs": 24,
    # At most this many events per run; above it, one summary event per event type.
    "max_events_per_run": 100,
    # Retries of a zone after a transient failure (exponential backoff with jitter, seconds).
    "retry_attempts": 3,
    "retry_backoff_seconds": 2.0,
    # Consecutive failed runs before a source_unreachable finding is raised.
    "failure_finding_after": 3,
    # Reject a snapshot of an authoritative (primary/secondary) zone without SOA.
    "require_soa": True,
    # Record types not stored. None: the default policy (RRSIG, NSEC, NSEC3, NSEC3PARAM).
    "dnssec_drop_types": None,
    # Staged rows written per INSERT.
    "staging_chunk_size": 5000,
    # Largest file dnsinv_import queues as a background job.
    "max_import_bytes": 32 * 1024 * 1024,
    # Environment variables a ``secret_ref`` of the form ``env:NAME`` may read must start with this prefix.
    "secret_env_prefix": "DNSINV_",  # nosec B105 - a name prefix, not a secret
    # Windows DNS: allow sources to disable TLS (``ssl: false``, ``insecure_skip_verify: true``). Off: refused.
    "allow_insecure_winrm": False,
    # Windows DNS: directories a source's ``ca_bundle`` file may be in. Empty: ``ca_bundle`` is denied.
    "ca_dirs": [],
    # Directories a ``file:/path`` secret reference may point into. Empty: file references are denied.
    "secret_dirs": [],
    # Destination ports allowed for provider targets. ``None``: each provider's DEFAULT_PORTS (AXFR: 53).
    "allowed_ports": None,
    # Domain suffixes whose host names may be resolved and matched against CIDR entries of the target allow-list.
    "allowed_target_suffixes": [],
    # Correlation (docs/correlation.md). Correlate each reconciled zone right after its transaction commits.
    "correlate_after_sync": True,
    # Minutes between scheduled full correlation runs (system job; NetBox data changes too). 0 disables it.
    "correlation_interval": 60,
    # A/AAAA with several candidates in scope: link the single one with role vip or anycast (state inferred).
    "correlation_prefer_vip_role": True,
    # Read-only mapping of NetBox data (tags, custom fields) to load balancer VIPs and members. None: disabled.
    "lb_mapping": None,
    # Reports (docs/reports.md). Evaluate the report rules of a zone right after it was correlated.
    "reports_after_correlation": True,
    # Minutes between scheduled runs of all report rules (time-based rules, expired suppressions). 0 disables it.
    "reports_interval": 1440,
    # Unused-record rules: enabled reason codes, thresholds and scores; missing keys keep their defaults.
    "unused_rules": {},
    # Consistency report kinds that are evaluated (None: all of them; naming_policy also needs naming_policies).
    "consistency_rules": None,
    # TTL anomalies: TTLs below ttl_low or above ttl_high seconds.
    "ttl_low": 60,
    "ttl_high": 604800,
    # Naming policy per zone: {"example.com.": "^[a-z0-9-]+$"}; "*" applies to zones without an own entry.
    "naming_policies": {},
    # Retention (ADR-0012), enforced by the daily housekeeping job and manage.py dnsinv_prune.
    "change_retention_days": 365,
    "finding_retention_days": 365,
    "syncrun_retention_days": 90,
    "prune_batch_size": 5000,
    # Minutes between housekeeping runs. 0 disables the schedule.
    "prune_interval": 1440,
    # Daily digest notifications for users subscribed to DNS zones or sources (system job, daily).
    "digest_enabled": False,
    # Topology view (docs/topology.md). Upper bound of nodes per graph or API response (hard limit 500); depth is
    # always limited to 3 hops.
    "topology_max_nodes": 200,
    # Dashboards (docs/dashboards.md). Runs per source that count towards "failures in the last N runs".
    "health_recent_runs": 10,
    # Prometheus-style metrics endpoint /api/plugins/dns-inventory/metrics/ (off by default; needs view_dnssource).
    "metrics_enabled": False,
    # Seconds the rendered metrics text is cached per user and permission set. 0 disables the cache.
    "metrics_cache_seconds": 30,
}


def plugin_setting(key: str, default: Any = None) -> Any:
    """Return the plugin setting *key*; falls back to the in-code default, then to *default*."""
    from netbox.plugins import get_plugin_config  # noqa: PLC0415 - keeps the module importable without NetBox

    return get_plugin_config(PLUGIN_NAME, key, DEFAULTS.get(key, default))
