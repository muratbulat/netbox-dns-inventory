"""NetBox DNS Inventory: read-only, vendor-independent DNS inventory for NetBox."""

from netbox.plugins import PluginConfig

__version__ = "0.1.0"


class DNSInventoryConfig(PluginConfig):
    name = "netbox_dns_inventory"
    verbose_name = "DNS Inventory"
    description = "Read-only, vendor-independent DNS inventory for NetBox."
    version = __version__
    base_url = "dns-inventory"
    min_version = "4.7.0"
    max_version = "4.7.99"
    default_settings: dict[str, object] = {
        # Add DNS sources, views and zones to NetBox global search.
        "global_search": True,
        # Also index record sets and records (opt-in: set-based sync writes bypass the search cache signals).
        "global_search_records": False,
        # Sync engine (see docs/sync.md). Hosts, IPs or CIDRs providers may connect to; empty denies everything.
        "allowed_targets": [],
        # Directories from which file imports may read by path; empty allows uploads only.
        "import_roots": [],
        # Hold a zone snapshot that is more than this fraction smaller than the last complete one.
        "mass_delete_threshold": 0.30,
        # Fetch a zone in full at least every N serial-gated runs, even if its serial is unchanged.
        "forced_full_refresh_runs": 24,
        # Emit at most this many events per run; above it, one summary event per event type.
        "max_events_per_run": 100,
        # Retries of a zone after a transient failure (exponential backoff with jitter).
        "retry_attempts": 3,
        "retry_backoff_seconds": 2.0,
        # Consecutive failed runs before a source_unreachable finding is raised.
        "failure_finding_after": 3,
        # An authoritative (primary/secondary) zone snapshot without SOA is rejected.
        "require_soa": True,
        # Record types not stored (None = default policy: RRSIG, NSEC, NSEC3, NSEC3PARAM).
        "dnssec_drop_types": None,
        "staging_chunk_size": 5000,
        # Largest file accepted by dnsinv_import when it is queued as a background job.
        "max_import_bytes": 32 * 1024 * 1024,
    }
    graphql_schema = "graphql.schema"

    def ready(self) -> None:
        super().ready()
        from .events import register_event_types  # noqa: PLC0415  (needs the app registry)
        from .sync import jobs  # noqa: PLC0415  (imports the job runner)

        register_event_types()


config = DNSInventoryConfig
