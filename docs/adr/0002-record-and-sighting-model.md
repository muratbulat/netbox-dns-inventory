# 0002. Record identity, RRsets and per-server sightings

- Status: Accepted
- Date: 2026-12-06

## Context
The same record is served by several replicas and may be returned in any order and letter case. Syncs must be
idempotent (no change rows for unchanged data), and we must know which server served what and when.

## Decision
- **RRset** = (zone, `fqdn_ci`, type). A zone belongs to exactly one view, so the same FQDN in two views is two
  RRsets. `fqdn_ci` is the case-folded, IDNA (A-label), absolute name. The RRset content hash is computed over the
  **sorted** member digests, so order changes are not changes.
- **Record** = (RRset, `rdata_digest`), i.e. effectively (view, `fqdn_ci`, type, `rdata_digest`), where
  `rdata_digest` is a hash of the canonical (DNSSEC-style digestable) RDATA form. TTL is an attribute, not part of
  identity. Parsed helper columns (`address` as `inet`, `target_ci`, port, priority) support search and correlation.
- **Sighting** = one row per (record, source, server, scope) with first/last seen and the sync run. A record is
  removed only when its last sighting is removed; partial absence is a replica-divergence finding.
- Unknown types are stored in RFC 3597 generic form.
- Natural keys are `UniqueConstraint`s on surrogate `bigint` keys; nullable key parts use `nulls_distinct=False`.

## Consequences
- A1, A3, A4 and A7 become direct properties of the model (rotating PTR order, replica loss, case/order changes).
- Sighting tables are the largest tables; reconciliation must be set-based.
- Normalisation code needs property-based tests, because any instability creates false changes.

## Alternatives considered
- Identity including TTL: TTL changes would look like remove + add.
- One row per server per record without a shared record: duplicates data and complicates correlation.
