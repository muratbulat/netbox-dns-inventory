# 0006. Change logging only for configuration models

- Status: Accepted
- Date: 2026-12-06

## Context
NetBox change-logs every `NetBoxModel` save as an `ObjectChange` row. The sync engine writes inventory rows
(record sets, records, sightings, associations, runs) on every run. Acceptance criterion A7 requires two
consecutive syncs of unchanged data to create zero `ObjectChange` rows, and inventory history is already kept in the
plugin's own `DNSRecordChange` table.

## Decision
- **Configuration models** that people edit (`DNSSource`, `DNSView`, `ZoneGroup`, `DNSZone`) and the findings
  workflow (`DNSFinding`) use NetBox base models and are change-logged.
- **Inventory models** written by the sync engine (`SyncRun`, `SourceZoneState`, `DNSRRset`, `DNSRecord`,
  `DNSRecordSighting`, `IPAssociation`, `DNSRecordChange`) are plain Django models with NetBox's
  `RestrictedQuerySet` manager. They support object permissions but are not change-logged, have no tags or custom
  fields, and are read-only in the UI, REST and GraphQL.
- Manual decisions on inventory data (e.g. pinning an IP association) will be stored so that they are change-logged
  (decided when that feature is built).

## Consequences
- Re-syncs do not flood the NetBox change log; DNS history lives in `DNSRecordChange`.
- Inventory objects cannot carry tags or custom fields.
- Permission checks still apply to all models (A15).

## Alternatives considered
- `NetBoxModel` everywhere: violates A7 and grows `ObjectChange` with every sync.
- Suppressing change logging at runtime: depends on NetBox internals, not a documented plugin API.
