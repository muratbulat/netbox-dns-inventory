# Configuration

Enable the plugin in NetBox's `configuration.py`:

```python
PLUGINS = ["netbox_dns_inventory"]

PLUGINS_CONFIG = {
    "netbox_dns_inventory": {
        "global_search": True,
    },
}
```

Compatible with NetBox 4.7.0 to 4.7.99. The plugin requires PostgreSQL with the `pg_trgm` extension available; the first
migration runs `CREATE EXTENSION IF NOT EXISTS pg_trgm`, which needs a database role that is allowed to create
extensions (or the extension created beforehand by an administrator).

## Settings

Every setting lives under `PLUGINS_CONFIG["netbox_dns_inventory"]`. A missing key uses the default below, which is
always the safe (deny) value; the defaults are defined in `netbox_dns_inventory/conf.py`. NetBox reads
`configuration.py` at start-up, so restart the NetBox and worker services after changing a setting. The settings are
grouped by feature; the feature is named in the heading of each table.

Settings marked "read at start-up" (the schedule intervals and `digest_enabled`) register system jobs when NetBox starts;
all others are read when they are used.

### Search, targets, imports and secrets

Features: [global search](sync.md#global-search), the [target allow-list](providers/index.md#target-allow-list),
[file imports](providers/file-import.md) and [secret references](#secrets).

| Setting | Type | Default | Description |
| --- | --- | --- | --- |
| `global_search` | bool | `True` | Index DNS sources, views and zones in NetBox global search. Set to `False` to register no search indexes. Takes effect after a restart. |
| `global_search_records` | bool | `False` | Also index record sets and records (requires `global_search`). Opt-in because the sync engine writes records with set-based SQL that bypasses NetBox's search cache updates; see [Synchronization](sync.md#global-search). Takes effect after a restart. |
| `allowed_targets` | list of str | `[]` | Host names, IP addresses or CIDRs providers may connect to. Empty denies every target. |
| `import_roots` | list of str | `[]` | Directories from which file imports may read by path. Empty allows uploaded payloads only. |
| `secret_env_prefix` | str | `"DNSINV_"` | `env:NAME` secret references may only read variables whose name starts with this prefix. An empty value denies all `env:` references. |
| `allow_insecure_winrm` | bool | `false` | Windows DNS sources may use `ssl: false` or `insecure_skip_verify: true` only when this is `true`. Checked when a source is saved and again at every run. |
| `ca_dirs` | list of str | `[]` | Directories a Windows DNS source's `ca_bundle` file must lie inside (resolved with `realpath`, so symlinks out of the directory are refused). An empty list denies `ca_bundle`; the system trust store is used then. |
| `secret_dirs` | list of str | `[]` | Directories that `file:/path` secret references may point into (resolved with `realpath`; the file must lie inside). An empty list denies all `file:` references. |
| `allowed_ports` | list of int or None | `None` | Destination ports providers may connect to. `None` means each provider's own default (AXFR: 53). |
| `allowed_target_suffixes` | list of str | `[]` | Domain suffixes (for example `internal.example`) whose host names may be resolved and matched against CIDR entries of the target allow-list. Host names that are neither listed nor under a suffix are denied without being resolved. |

### Sync engine

| Setting | Type | Default | Description |
| --- | --- | --- | --- |
| `mass_delete_threshold` | float | `0.30` | Hold a zone snapshot that has more than this fraction fewer records than the last complete snapshot (0.0 to 1.0). |
| `forced_full_refresh_runs` | int | `24` | In scheduled runs, fetch a zone in full after this many runs skipped because of an unchanged serial. |
| `max_events_per_run` | int | `100` | Maximum events per run; above it, one summary event per event type is emitted. |
| `retry_attempts` | int | `3` | Retries of a zone after a transient error. |
| `retry_backoff_seconds` | float | `2.0` | Base delay of the exponential backoff (doubled per retry, plus jitter). |
| `failure_finding_after` | int | `3` | Consecutive failed runs before a `source_unreachable` finding is opened. |
| `require_soa` | bool | `True` | Reject a snapshot of a primary or secondary zone without SOA record. |
| `dnssec_drop_types` | list of str or None | `None` | Record types not stored. `None` uses the default DNSSEC policy (RRSIG, NSEC, NSEC3, NSEC3PARAM). |
| `staging_chunk_size` | int | `5000` | Staged records written per database statement. |
| `max_import_bytes` | int (bytes) | `33554432` | Largest file `dnsinv_import` queues as a background job (32 MiB); larger files need `--inline`. |

See [Synchronization](sync.md) for how these settings are used.

### Correlation

| Setting | Type | Default | Description |
| --- | --- | --- | --- |
| `correlate_after_sync` | bool | `True` | Correlate each zone right after the sync reconciled it. |
| `correlation_interval` | int (minutes) | `60` | Minutes between runs of the `DNS correlation` system job (full recompute, mapping adapter, load balancer findings). `0` disables the schedule. Read at start-up. |
| `correlation_prefer_vip_role` | bool | `True` | When an A/AAAA address matches several IP addresses and exactly one has role `vip` or `anycast`, link that one (state inferred). |
| `lb_mapping` | dict or None | `None` | Mapping adapter for load balancer data written into NetBox by another tool. Disabled by default; configure it once the fields are confirmed. See [Load balancers](load-balancers.md#mapping-adapter-disabled-by-default). |

See [Correlation](correlation.md).

### Reports and retention

| Setting | Type | Default | Description |
| --- | --- | --- | --- |
| `reports_after_correlation` | bool | `True` | Evaluate the report rules of a zone right after it was correlated. |
| `reports_interval` | int (minutes) | `1440` | Minutes between runs of the `DNS reports` system job (all zones; reopens expired keep decisions). `0` disables the schedule. Read at start-up. |
| `unused_rules` | dict | `{}` | Unused-record rules: `enabled` (list of reason codes; default all eleven), `scores` (reason → 0..100), `stale_dynamic_days` (`30`), `not_seen_days` (`14`). Unknown reasons and invalid values fall back to the defaults. |
| `consistency_rules` | list of str or None | `None` | Consistency report kinds to evaluate (`fwd_rev_mismatch`, `ip_multi_name`, `name_multi_env`, `ttl_low`, `ttl_high`, `ttl_inconsistent`, `naming_policy`). `None` evaluates all. |
| `ttl_low` | int (seconds) | `60` | `ttl_low` fires below this TTL (seconds). |
| `ttl_high` | int (seconds) | `604800` | `ttl_high` fires above this TTL (seconds). |
| `naming_policies` | dict | `{}` | Zone name (or `"*"` for every zone) → regular expression that every name relative to the zone must match completely. Empty disables the `naming_policy` report; an invalid expression is logged and ignored. |
| `change_retention_days` | int (days) | `365` | Record changes older than this are deleted ([ADR-0012](adr/0012-change-retention.md)). |
| `finding_retention_days` | int (days) | `365` | Resolved findings whose `last_seen` is older than this are deleted. Open, acknowledged and suppressed findings are kept. |
| `syncrun_retention_days` | int (days) | `90` | Sync runs older than this are deleted, except running and held runs, the last complete run per source and runs still referenced by a zone state or a sighting. |
| `prune_batch_size` | int | `5000` | Rows deleted per statement and transaction by the housekeeping. |
| `prune_interval` | int (minutes) | `1440` | Minutes between runs of the `DNS inventory housekeeping` system job. `0` disables the schedule (run `manage.py dnsinv_prune` instead). Read at start-up. |
| `digest_enabled` | bool | `False` | Register the daily `DNS daily digest` job, which notifies users subscribed to DNS zones or sources of the last 24 hours' changes and new findings. Read at start-up. |

See [Events and change feed](events.md) for the change feed and the digest.

### Topology, dashboards and metrics

| Setting | Default | Description |
| --- | --- | --- |
| `topology_max_nodes` | `200` | Nodes per topology graph and per REST response; clamped to 1..500. Depth is always at most 3 ([Topology](topology.md)). |
| `health_recent_runs` | `10` | Newest runs per source that count towards "failed runs" on the health page, the dashboard widget and the metrics (1..100). |
| `metrics_cache_seconds` | `30` | Seconds the rendered metrics text is cached per user and permission set (Django cache; 0 disables it). Changes in NetBox show up in the metrics after at most this time. |
| `metrics_enabled` | `False` | Serve `/api/plugins/dns-inventory/metrics/` (Prometheus text). While `False` the endpoint answers `404`. Needs `view_dnssource` when enabled ([Dashboards and metrics](dashboards.md)). |

## Secrets

The plugin never stores a secret in the database or returns one through an interface. A DNS source holds only a
reference in `secret_ref`:

- `env:NAME` reads the environment variable `NAME` of the NetBox process.
- `file:/absolute/path` reads a file, for example one mounted by a container runtime.

Both forms are restricted and deny by default ([ADR-0008](adr/0008-secret-reference-restrictions.md)): the variable
name must start with `secret_env_prefix` and the file must lie inside one of `secret_dirs`. A reference outside the
policy is rejected when a source is saved, and again when it is resolved. Use a dedicated prefix such as `DNSINV_` and
a dedicated directory such as `/etc/netbox-dns-inventory/secrets` that is readable only by the NetBox service user.

A provider with several secret fields (for example a TSIG secret and an API token) reads them from one reference whose
value is a JSON object mapping field names to values, such as `{"tsig_secret": "..."}`; providers with one secret
field keep using the raw value.

## Permissions

Standard NetBox object permissions apply, one set per model (`view`, `add`, `change`, `delete`). Inventory models only
need `view`, because no interface writes them. Two additional actions control the sync engine:

- `run_sync` on DNS sources (`netbox_dns_inventory.run_sync_dnssource`): start a sync or dry run from the UI or REST API.
- `approve` on sync runs (`netbox_dns_inventory.approve_syncrun`): approve a held run and apply its snapshot.

Add them as additional actions of an object permission. Grant `view` on the record models carefully: records can reveal
internal host names and addresses.

Load balancers, VIPs and members use the standard actions. The resolution views and the VIP badges show only what you
may view: names need `view` on records, record sets and IP associations; IP objects need `view` on IP addresses; VIPs
need `view` on load balancers and VIPs.
