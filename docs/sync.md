# Synchronization

The sync engine reads every zone of a DNS source through its provider (read-only), stores a normalized snapshot and
reconciles it with the inventory. It never writes to DNS servers and never writes to NetBox IPAM objects
(`IPAddress.dns_name` stays untouched).

## Units of work

A source is synchronized per **unit**: one (source, zone, scope). Each unit has a `SourceZoneState` with the last
serial, the last complete run and when that run confirmed the unit (`last_complete_at`). Units are reconciled one
by one, each in its own database transaction; a failure in one unit never touches another, and scopes of the same
zone never touch each other ([ADR-0007](adr/0007-persistent-staging-and-held-runs.md)).

Provider data is mapped onto configuration, never the other way round:

- The provider's default view maps to the source's DNS view; another view name maps to the DNS view of exactly that
  name. An unknown view name is skipped and reported as an `unmapped_view` finding.
- A zone must exist in the mapped view. A zone that does not is skipped and reported as an `unmapped_zone` finding.
  The finding is resolved automatically once the zone disappears from the provider.

## Run lifecycle

1. **Lock.** A run takes a PostgreSQL advisory lock for the source. If another run holds it, the new run is recorded
   with status `skipped` and does nothing.
2. **Plan.** In serial-gated mode (scheduled runs), a unit whose SOA serial is unchanged since its last *complete*
   run is not fetched; it counts as confirmed (`skipped_runs` increases, `last_complete_at` is refreshed). Every
   `forced_full_refresh_runs` skipped runs, the unit is fetched in full anyway. Manual runs always fetch.
3. **Fetch.** The provider fetches through the core guard: target allow-list (`allowed_targets`, `allowed_ports`,
   `allowed_target_suffixes`), record and byte limits, records outside the zone rejected, the completeness marker.
   Secrets are resolved from `secret_ref` and never logged. Transient errors (timeouts, refused connections) are
   retried `retry_attempts` times with exponential backoff and jitter.
4. **Normalize and stage.** Each record is normalized (names, RDATA, PTR addresses) and written in chunks to the
   staging table. DNSSEC records are dropped by the DNSSEC policy (the zone is marked as signed); unknown types are
   kept; records that fail to parse are counted as `invalid`. The SOA is not stored as a record; its serial is kept on
   the unit state.
5. **Validate.** A snapshot without completeness marker, or (with `require_soa`) an authoritative zone without SOA (named zone scopes are exempt: they carry no SOA of their own),
   fails the unit; nothing is deleted. Then the **mass-deletion guard** compares the number of staged records with the
   last complete snapshot of the unit: if more than `mass_delete_threshold` (default 30 %) would disappear, the unit
   is **held**.
6. **Reconcile.** Set-based SQL in one transaction per unit with a constant number of statements regardless of zone
   size. Unchanged rows are not written, so an unchanged snapshot produces no change rows and no NetBox change log
   entries.
   After large writes (for example a first import) the engine refreshes the PostgreSQL planner statistics of the
   affected tables with `ANALYZE`, so the statements keep efficient plans.
7. **Post.** Records not confirmed by any source within the source's `stale_after` hours become `stale`, then
   `absent`. Run counters, the run status and the source status are written; events are emitted after commit.

A run's status is `ok`, `partial` (some units failed), `failed` (no unit succeeded), `held` (at least one unit
held) or `skipped`.

## Record states and changes

| Change | When |
| --- | --- |
| `added` | A record is seen for the first time. |
| `removed` | The last sighting of a record disappeared; the record becomes `stale`. |
| `value_changed` | The content of an RRset changed while it kept members (before and after list the values). |
| `ttl_changed` | The TTL of one sighting (one server) changed. |
| `became_stale` | No source confirmed the record within `stale_after`, for example because the source is unreachable. |
| `reappeared` | A `stale` or `absent` record is seen again. |

TTLs are kept per sighting: replicas with different TTLs are stable. `DNSRecord.ttl` is the minimum over current
sightings and the RRset shows the minimum and maximum. Change rows copy the FQDN, type, zone and view, so the history
stays readable even if a record set is deleted later.

## Held runs and approval

A held unit keeps its staged snapshot, a `mass_deletion_held` finding is opened and the run gets status `held`. A
user with the `approve` permission on sync runs approves it with **Approve and apply** on the run page or
`POST /api/plugins/dns-inventory/sync-runs/{id}/approve/`. A background job then applies exactly the staged snapshot
and records `approved_by` and `approved_at`. A held snapshot that was superseded by a newer complete or held snapshot
of the same unit cannot be approved.

## Dry run

A dry run fetches, validates and reconciles inside a transaction that is always rolled back. The run's counters show
what would have been added, removed or changed (and `would_hold` for units the guard would hold). No events are
emitted.

## Failures

An unreachable source or a failed unit deletes nothing. After `failure_finding_after` consecutive failed runs a
`source_unreachable` finding is opened; it is resolved by the next successful run. Every failed run emits the
`dns_sync_failed` event.

## Replica divergence

Sources in the same zone group are replicas. After each unit, the engine compares the records of all members with a
complete state for that zone and scope. A record that some members serve and others do not opens a
`replica_divergence` finding (stable fingerprint per zone, scope and record) and emits `dns_replica_divergence`. The
finding is resolved automatically when the replicas agree again.

## Events

The plugin registers these event types for NetBox event rules:

| Event type | Object | Emitted |
| --- | --- | --- |
| `dns_record_added` | DNS zone | per `added` change |
| `dns_record_removed` | DNS zone | per `removed` change |
| `dns_record_changed` | DNS zone | per `value_changed`, `ttl_changed`, `became_stale` and `reappeared` change |
| `dns_vip_record_changed` | DNS zone | per change of a record set that reaches a VIP (see [Events and change feed](events.md)) |
| `dns_sync_failed` | DNS source | per failed run |
| `dns_replica_divergence` | DNS zone | per newly opened divergence finding |
| `dns_daily_digest` | DNS zone or source | notification type of the optional daily digest (not an event rule trigger) |

Record events carry `fqdn`, `type`, `zone`, `view`, `server`, `action`, `before` and `after`. Events are emitted only
after the transaction commits. A run emits at most `max_events_per_run` events; above that, it emits one summary event
per event type (attached to the source, with `summary`, `count` and `run`).

## Triggers

| Trigger | Permission |
| --- | --- |
| Schedule: a source with `sync_interval` (minutes) has one periodic job; disabling the source removes it | — |
| **Sync now** / **Dry run** buttons on the source page | `run_sync` on DNS sources |
| `POST /api/plugins/dns-inventory/sources/{id}/sync/` with optional `{"dry_run": true}` (returns 202 and the job) | `run_sync` on DNS sources |
| `manage.py dnsinv_sync <source> [--dry-run] [--wait] [--inline]` | shell access |
| `manage.py dnsinv_import <source> <file> [--dry-run] [--wait] [--inline]` (file-import sources only) | shell access |

`<source>` is the name or ID. Without `--inline` a background job is queued (`--wait` waits for it, up to `--timeout` seconds).
`dnsinv_import` queues files up to `max_import_bytes`; larger files need `--inline`. Recent runs are listed on the
source page.

## Global search

Sources, views and zones are indexed when `global_search` is on. Record sets and records are indexed only with
`global_search_records`: the sync engine writes them with set-based SQL, which bypasses the signals NetBox uses to
update its search cache, so record search results reflect the last time each object was saved individually.

## Settings

See [Configuration](configuration.md#sync-engine).
