# Design note 0001: Phase 1 data model and normalization

- Status: Approved (2026-12-06)
- Related: ADR-0002, ADR-0003, ADR-0006

## Model kinds

| Kind | Base | Edited by | UI / REST |
| --- | --- | --- | --- |
| Configuration | NetBox base models (change-logged, tags, custom fields) | People | Full add / edit / delete / bulk edit / bulk import / bulk delete |
| Inventory (sync-owned) | `django.db.models.Model` with `RestrictedQuerySet` manager (object permissions, no change logging) | Sync engine only | List / detail, read-only REST and GraphQL |

## Models

`?` = nullable. All names below are field names in the Django models.

| Model | Kind / base | Fields | Unique constraint |
| --- | --- | --- | --- |
| `DNSSource` | Config, `PrimaryModel` | `name`, `provider` (provider key, free text until the registry exists), `config` (JSON, non-secret), `secret_ref` (`env:NAME` or `file:/path` reference only), `view` FK DNSView, `zone_group` FK ZoneGroup?, `vrf` FK ipam.VRF?, `environment_tag` FK extras.Tag?, `tenant` FK?, `enabled`, `sync_interval` (minutes, ?), `priority`, `stale_after` (hours), `status` (choice: new/ok/partial/failed/disabled), `last_success`? | `name` |
| `DNSView` | Config, `PrimaryModel` | `name`, `kind` (internal/external/scope/instance), `vrf`?, `environment_tag`?, `tenant`? | `name` |
| `ZoneGroup` | Config, `OrganizationalModel` | `name`, `slug` | `name`; `slug` |
| `DNSZone` | Config, `NetBoxModel` | `view` FK, `name` (absolute A-label, trailing dot), `name_ci`, `kind` (primary/secondary/stub/forwarder/other), `is_reverse`, `dnssec_signed`, `group` FK ZoneGroup? | (`view`, `name_ci`) |
| `SyncRun` | Inventory | `source` FK, `job` FK core.Job?, `mode` (full/serial_gated/dry_run), `started`, `finished`?, `status` (running/ok/partial/failed/held), `counters` JSON, `snapshot_digest`? | — |
| `SourceZoneState` | Inventory | `source` FK, `zone` FK, `last_serial`?, `last_complete_run` FK SyncRun?, `last_attempt_status`, `record_count` | (`source`, `zone`) |
| `DNSRRset` | Inventory | `zone` FK, `fqdn`, `fqdn_ci`, `fqdn_rev`, `rrtype` (int), `content_hash` (bytes 32), `ttl_min`, `ttl_max`, `is_wildcard` | (`zone`, `fqdn_ci`, `rrtype`) |
| `DNSRecord` | Inventory | `rrset` FK, `rdata_text`, `rdata_digest` (bytes 32), `ttl`, `address` (inet)?, `target_ci`?, `port`?, `priority`?, `state` (present/stale/absent), `standard`, `first_seen`, `last_seen`, `provider_meta` JSON | (`rrset`, `rdata_digest`) |
| `DNSRecordSighting` | Inventory | `record` FK, `source` FK, `server`, `scope` (blank = default), `first_seen`, `last_seen`, `last_run` FK SyncRun, `meta` JSON | (`record`, `source`, `server`, `scope`) |
| `IPAssociation` | Inventory (manual pin/reject is change-logged in a later phase) | `record` FK, `address` (inet), `vrf`?, `ip_address` FK ipam.IPAddress? (`SET_NULL`), `prefix` FK ipam.Prefix? (`SET_NULL`), `state` (confirmed/inferred/ambiguous/unresolved), `candidates`, `reason`, `pinned` (none/pinned/rejected), `computed_at` | (`record`, `address`, `vrf`) with `nulls_distinct=False` |
| `DNSRecordChange` | Inventory | `rrset` FK, `record` FK? (`SET_NULL`), `run` FK SyncRun?, `source` FK?, `server`, `action` (added/removed/value_changed/ttl_changed/became_stale/reappeared), `before` JSON, `after` JSON, `at` | — |
| `DNSFinding` | `NetBoxModel` | `kind`, `reason_code`, `severity` (info/low/medium/high), `score`, `object` GFK?, `view` FK?, `fingerprint`, `details` JSON, `status` (open/acknowledged/suppressed/resolved), `first_seen`, `last_seen`, `assigned_to` FK user?, `suppressed_until`?, `ack_comment` | (`kind`, `fingerprint`) |

Not in Phase 1: load-balancer models (Phase 5, own ADR), encrypted secrets (Phase 4).

## Indexes

- `DNSRecord.address`: B-tree; GiST `inet_ops` for CIDR containment.
- `DNSRRset.fqdn_ci`, `DNSRecord.target_ci`: B-tree `text_pattern_ops`; GIN `gin_trgm_ops`.
- `DNSRRset.fqdn_rev`: B-tree (suffix search).
- `DNSRecordSighting (source, last_run)`, `(record)`.
- `IPAssociation (ip_address)`, `(address, vrf)`.
- The first migration runs `TrigramExtension()` (`CREATE EXTENSION IF NOT EXISTS pg_trgm`).

## Normalization library (`netbox_dns_inventory/normalize/`, no Django imports)

- `names.py`: IDNA 2008 A-labels, absolute names with trailing dot, `fqdn_ci` (lower case), U-label for display,
  `fqdn_rev`, wildcard detection, PTR owner name to IP address (IPv4 in-addr.arpa, IPv6 ip6.arpa nibbles, partial
  nibble and RFC 2317 classless forms return None or the derivable address, never a wrong one).
- `rdata.py`: parse presentation text into dnspython Rdata; `rdata_text` (relativize=False); `rdata_digest` = SHA-256
  of `to_digestable()`; helper fields (address in canonical form, target_ci, port, priority); unknown types as
  RFC 3597 generic form; provider-specific types (WINS, WINS-R, ALIAS/ANAME) kept as non-standard text with a digest of
  their normalized text; DNSSEC policy (keep DNSKEY/DS, drop RRSIG/NSEC/NSEC3/NSEC3PARAM by default).
- `hashing.py`: RRset content hash = SHA-256 over sorted member digests; TTL kept separately.
- Tests: `tests/unit/` with pytest + Hypothesis (no Django), coverage >= 95 % of `normalize/`.
