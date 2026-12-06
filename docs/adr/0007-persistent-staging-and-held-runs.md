# 0007. Persistent staging, held runs and per-scope reconciliation

- Status: Accepted
- Date: 2026-12-06

## Context
Research report section 18 streams each zone snapshot into a *temporary* staging table, validates it, and only then
reconciles the zone in one transaction. Two requirements do not fit a temporary table:

- Acceptance criterion A8: a snapshot that is much smaller than the last complete one is **held**, not reconciled,
  and a person can later **approve** it, which applies exactly that snapshot. The snapshot must survive the job that
  fetched it.
- Windows DNS zone scopes and other per-scope data: a source can serve one zone in several scopes. Reconciling one
  scope must never delete the sightings of another.

The code review of phases 1 and 2 added further constraints: no write amplification (unchanged rows are not
rewritten on every run), no configuration objects created from sync data, and an explicit provider view mapping.

## Decision
- **Persistent staging.** Normalized records are written in chunks to a plain inventory table `SyncStagedRecord`
  (run, zone, scope, normalized name, type, TTL, RDATA, digest, helper columns, server, metadata). Staging rows of a
  reconciled unit are deleted in the same transaction; rows of a failed fetch are deleted immediately. The table is
  internal: it has no UI, REST or GraphQL interface.
- **Unit of work = (source, zone, scope).** `SourceZoneState` gains `scope` (unique per source, zone and scope),
  `last_complete_at` and `skipped_runs`. Serial gating, the mass-deletion guard, completeness, `last_complete_run`,
  and stale handling all work per unit. Sightings are deleted only for the unit's source and scope.
- **Held runs.** When the guard trips (default: more than 30 % fewer sightings than the last complete snapshot of the
  unit), the unit is not reconciled, its staging rows stay, its state becomes `held`, the run status is `held` and a
  `mass_deletion_held` finding is raised. A newer held snapshot of the same unit replaces the older one.
- **Approval.** A user with the `approve` action on sync runs (`netbox_dns_inventory.approve_syncrun`) approves a
  held run from the UI or `POST /api/plugins/dns-inventory/sync-runs/{id}/approve/`. A background job takes the
  source lock and reconciles the staged units of that run; `approved_by` and `approved_at` are recorded on the run.
  A unit whose state already references a newer complete run is skipped as superseded; if every unit is superseded,
  the approval fails. The finding is resolved when the unit is reconciled.
- **No write amplification.** Unchanged sightings and records are not written. A sighting is written when it is new
  or its own TTL or metadata changed; a record when it is new, goes stale, reappears or its representative TTL
  changes. When a unit was last confirmed is stored once per unit in `SourceZoneState.last_complete_at`, which is
  also refreshed when a serial-gated run skips an unchanged zone. `DNSRecordSighting.last_confirmed` derives the
  value; `last_seen` on a sighting means "last changed".
- **TTL per sighting.** `DNSRecordSighting.ttl` holds each server's TTL. `ttl_changed` is recorded per sighting when
  that sighting's TTL changes; `DNSRecord.ttl` is the minimum over current sightings and RRset `ttl_min`/`ttl_max`
  are computed from sightings, so replicas with different TTLs never cause churn.
- **View and zone mapping.** The provider's default view (`default` or empty) maps to the source's DNS view; any
  other view name maps to the DNS view with exactly that name. Unknown views and zones that are not configured in
  the mapped view are skipped (nothing is deleted for them) and reported as `unmapped_view` / `unmapped_zone`
  findings. The sync engine never creates configuration objects.
- **Change history survives deletion.** `DNSRecordChange.rrset` is `SET_NULL`; each change row copies the FQDN, type,
  zone name and view name.

## Consequences
- A8 holds across worker restarts, and approval applies exactly the reviewed snapshot.
- Staging needs disk space for at most one held snapshot per unit; reconciled and failed snapshots leave nothing behind.
- "Last seen" of a sighting is a join to its unit state instead of a column; detail pages show it, lists do not.
- Zones must be configured before they are synchronized, and named provider views need a DNS view of the same name.
- Staging content comes and goes, and a large first import outgrows the planner statistics of the inventory tables
  within one transaction. The engine therefore runs `ANALYZE` on a table when it has just written at least 200 rows
  to it and more than 20 % of the table's current estimate (the staging table before the unit transaction, the
  record tables inside it). Without this, PostgreSQL can choose nested-loop plans that are quadratic in the zone
  size. Inside the unit transaction `ANALYZE` holds a lock that makes a concurrent large import into the same table
  wait; steady-state runs write few rows and never trigger it.

## Alternatives considered
- Temporary tables: lost with the job, so a held run could not be approved later.
- Updating `last_seen`/`last_run` on every row each run: simple, but rewrites every sighting of every zone on every run.
- Auto-creating zones and views from provider data: convenient, but turns a provider mistake into configuration.
