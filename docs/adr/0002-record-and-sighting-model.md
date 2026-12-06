# 0002. Record identity, RRsets and per-server sightings

- Status: Proposed
- Date: 2026-12-06

## Context
The same record is served by several replicas and may be returned in any order and letter case. Syncs must be
idempotent (no change rows for unchanged data), and we must know which server served what and when.

## Decision
- **Record identity** = (view, `fqdn_ci`, type, `rdata_digest`), where `fqdn_ci` is the case-folded, IDNA-normalised,
  absolute name and `rdata_digest` is a hash of the canonical (DNSSEC-style digestable) RDATA form.
  TTL is an attribute, not part of identity.
- **RRset** = (view, `fqdn_ci`, type); its content hash is computed over the **sorted** member digests, so order
  changes are not changes.
- **Sighting** = one row per (record, source, server, scope) with first/last seen and the sync run. A record is
  removed only when its last sighting is removed; partial absence is a replica-divergence finding.
- Unknown types are stored in RFC 3597 generic form.

## Consequences
- A1, A3, A4 and A7 become direct properties of the model (rotating PTR order, replica loss, case/order changes).
- Sighting tables are the largest tables; reconciliation must be set-based.
- Normalisation code needs property-based tests, because any instability creates false changes.

## Alternatives considered
- Identity including TTL: TTL changes would look like remove + add.
- One row per server per record without a shared record: duplicates data and complicates correlation.
