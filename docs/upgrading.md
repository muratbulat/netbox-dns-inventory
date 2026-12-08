# Upgrading

General procedure: [Operations runbook](operations.md#upgrade-procedure). Back up the database before every upgrade,
run `manage.py migrate` after installing the new package and restart NetBox and the workers.

The plugin follows [Semantic Versioning](https://semver.org/). Until 1.0.0, minor versions may contain breaking
changes; they are listed here and in the [changelog](changelog.md). The supported NetBox versions are in
[COMPATIBILITY.md](https://github.com/muratbulat/netbox-dns-inventory/blob/main/COMPATIBILITY.md): the plugin refuses
to load outside NetBox 4.7.0 to 4.7.99.

## Migrations

| Migration | Adds | Notes |
| --- | --- | --- |
| `0001_initial` | All Phase 1 models (sources, views, zone groups, zones, findings, sync runs, source zone states, record sets, records, sightings, IP associations, record changes), their indexes, and the `pg_trgm` extension | `CREATE EXTENSION IF NOT EXISTS pg_trgm`; needs a role that may create extensions |
| `0002_sync_engine` | Persistent staging table; `SyncRun.approved_by`/`approved_at`; `SourceZoneState.scope`/`last_complete_at`/`skipped_runs`; `DNSRecord.stale_since`; `DNSRecordSighting.ttl`; change rows keep FQDN, type, zone and view; names up to 1024 characters; `fqdn_rev` index with `text_pattern_ops`; `IPAssociation.vrf` protected | Existing rows are kept; new columns have defaults |
| `0003_load_balancing` | `LoadBalancer`, `LoadBalancerVIP`, `LoadBalancerMember` | New tables only |
| `0004_reports_workflow` | `DNSFinding.disposition`, `DNSRecordChange.is_vip`, two indexes | New columns have database defaults |

`manage.py makemigrations netbox_dns_inventory --check --dry-run` is part of CI, so a release never ships a model
change without its migration.

Migrations are written to be reversible. The one exception is intentional: reversing `0001_initial` removes the plugin's
tables but **does not drop `pg_trgm`**, because other applications may use the extension (the reverse of the extension
statement is a no-op). Reversing `0002` drops the staging table and the columns it added, which loses the data in them
(held runs lose their staged snapshot). Restore from a backup rather than relying on reverse migrations on production
data.

## Verified upgrade and rollback paths

Measured on a throwaway NetBox v4.7.6 (PostgreSQL 17, Python 3.12, wheels installed non-editable, 2026-12-06): a database
populated with the build that has migrations up to `0002` (2 views, 3 zones, 2 file-import sources, 209 record sets and
records with CNAME chains and PTRs, 4 sync runs including one held run with 45 staged rows, 214 record changes and 1 finding) was migrated with the new wheel (`0003`, `0004`):

* every row count and the checksums of the record data and record-set hashes were identical before and after the
  migration; only the three new load-balancer tables appeared;
* correlation, the reports, the pruning dry run, the topology API and tab, the health page, the findings and
  IP-association lists and the REST API worked on the old data, and the held run created before the upgrade could be
  approved afterwards;
* no errors in the web or worker logs.

| Migration | Reverse | Data lost on reverse |
| --- | --- | --- |
| `0004_reports_workflow` | Yes | `DNSFinding.disposition` values (reset to the default when applied again) and `DNSRecordChange.is_vip` |
| `0003_load_balancing` | Yes | The load balancer, VIP and member rows (the tables are dropped) |
| `0002_sync_engine` | Yes, on a populated database | Staged rows of held runs (a held run can no longer be approved), the added columns (`approved_by`, scope, `stale_since`, sighting TTL); records, sightings and changes stay |
| `0001_initial` | Yes | All plugin tables. `pg_trgm` stays installed. Object changes and content types of the plugin that NetBox recorded stay in NetBox's tables |

`manage.py migrate netbox_dns_inventory zero` on a populated copy removed every plugin table and index and kept
`pg_trgm`; migrating forward from zero re-created the schema. Reversing `0004` and `0003` and applying them again left
all counts and checksums unchanged (the data lost in the table above excepted).

Upgrade from PyPI with `pip install --upgrade "netbox-dns-inventory==<version>"` (add `[windows]` if the Windows
provider is used), or `pip install --upgrade --pre netbox-dns-inventory` for the newest version including release
candidates. From a release candidate to the final release of the same version (`1.0.0rc1` to `1.0.0`) a plain
`pip install --upgrade netbox-dns-inventory` is enough: PEP 440 orders the final release after its candidates.

A locally built wheel with the same version number does not replace an installed one: use
`pip install --force-reinstall --no-deps <wheel>` for such development builds.

## Breaking changes in the 0.x line

### Permissions: derived rows follow record visibility

[ADR-0009](adr/0009-visibility-of-derived-inventory-rows.md). Sightings, IP associations, change records and records are
now listed, searched, exported and returned by REST and GraphQL only when the user may view the **record and its record
set**. Permission sets that granted `view` on `DNSRecordSighting`, `IPAssociation` or `DNSRecordChange` alone now show
nothing: add `view` on `DNSRecord` and `DNSRRset` (with the same constraints you want to apply). Users without
constraints are unaffected.

Findings can no longer be created through the UI or API (only workflow fields are writable), and a finding's target is
shown only to users who may view it. Code that created findings through `POST findings/` must stop; the sync engine and
the reports create them.

New object actions: `run_sync` on DNS sources and `approve` on sync runs (neither is granted by `change`). Grant them
to the users who start syncs or approve held runs.

### GraphQL field names

The query fields are prefixed with `dns_`: `dns_zone_group`, `dns_sync_run`, `dns_source_zone_state` and
`dns_ip_association` (and their `_list` variants) replace the unprefixed names that existed before the sync engine
release. Update stored queries. The other fields (`dns_view`, `dns_source`, `dns_zone`, `dns_finding`, `dns_rrset`,
`dns_record`, `dns_record_sighting`, `dns_record_change`, `dns_load_balancer`, `dns_lb_vip`, `dns_lb_member`) keep
their names.

### Other changes that can affect you

* Table exports neutralize cells that start with `=`, `+`, `-`, `@`, tab or carriage return with a leading `'`.
  Post-processing that expects the raw value of a CSV export must remove it.
* GraphQL `display` of sync runs and source zone states no longer names the source or zone.
* Record sets and records are indexed in global search only with `global_search_records = True` (default off); rebuild
  the search cache afterwards (`manage.py reindex`) when you switch it on.
* Secret references are restricted deny-by-default (`secret_env_prefix`, `secret_dirs`,
  [ADR-0008](adr/0008-secret-reference-restrictions.md)): existing `env:` references must use the prefix `DNSINV_` (or
  set `secret_env_prefix`), and `file:` references need `secret_dirs`. A source with a reference outside the policy fails
  validation when it is saved, and its sync fails.
* The target allow-list is deny-by-default for ports as well (`allowed_ports`); more special address ranges need an
  explicit entry.
* A source's provider configuration is checked when the source is saved; a source with an invalid configuration can no
  longer be saved.

## Settings added or renamed

No setting has been renamed. Settings added since the first skeleton, all with safe defaults:

| Release area | Settings |
| --- | --- |
| Search and import | `global_search_records`, `import_roots`, `max_import_bytes` |
| Security | `allowed_targets`, `allowed_ports`, `allowed_target_suffixes`, `secret_env_prefix`, `secret_dirs` |
| Sync engine | `mass_delete_threshold`, `forced_full_refresh_runs`, `max_events_per_run`, `retry_attempts`, `retry_backoff_seconds`, `failure_finding_after`, `require_soa`, `dnssec_drop_types`, `staging_chunk_size` |
| Correlation | `correlate_after_sync`, `correlation_interval`, `correlation_prefer_vip_role`, `lb_mapping` |
| Reports and retention | `reports_after_correlation`, `reports_interval`, `unused_rules`, `consistency_rules`, `ttl_low`, `ttl_high`, `naming_policies`, `change_retention_days`, `finding_retention_days`, `syncrun_retention_days`, `prune_batch_size`, `prune_interval`, `digest_enabled` |

Every setting is described in [Configuration](configuration.md). Unknown keys in `PLUGINS_CONFIG` are ignored.

Retention is enabled by default: after the upgrade that introduced it, the housekeeping job deletes record changes older
than 365 days, resolved findings older than 365 days and sync runs older than 90 days
([ADR-0012](adr/0012-change-retention.md)). Set the retention settings (or `prune_interval = 0`) before the first run
if you need longer history, and use `manage.py dnsinv_prune --dry-run` to see the effect.

## Rolling back

1. Stop the NetBox services and workers.
2. Restore the database backup taken before the upgrade (preferred), or reverse the migrations down to the target state
   with `manage.py migrate netbox_dns_inventory 0003` (for example) **while the newer package is still installed**
   (reversing needs the migration files), then install the older package.
3. Reinstall the previous package version and restart.

Reversing migrations does not undo data changes made by newer code (for example findings or changes created in the
meantime); `pg_trgm` stays installed. The plugin never writes to DNS servers, so rolling back needs no action there.
