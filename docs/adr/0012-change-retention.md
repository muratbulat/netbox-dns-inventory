# 0012. Retention of changes, findings, staging rows and sync runs

- Status: Accepted
- Date: 2026-12-06

## Context
The sync engine writes one `DNSRecordChange` per detected change, the reports open and resolve `DNSFinding` rows,
every run stages its snapshot in `SyncStagedRecord` (ADR-0007), and every run leaves a `SyncRun` row. Without a
retention policy these tables grow without bound. A large DNS estate changes thousands of dynamic records a day.

The project brief asks for 365 days of change history. The architecture report (decision D12) proposed 90 days. Sync
runs are referenced by sightings (`last_run`, `ON DELETE RESTRICT`) and by `SourceZoneState.last_complete_run`, which
the mass-deletion guard and the completeness marker use. Deleting such a run would break those guarantees.

## Decision
1. **Record changes** are kept for `change_retention_days` (default **365**, following the brief rather than D12).
2. **Resolved findings** are deleted when their `last_seen` is older than `finding_retention_days` (default 365).
   Open, acknowledged and suppressed findings are never pruned: their workflow state (comment, keep-until date,
   assignee) must survive.
3. **Staging rows** of finished runs are deleted. Rows of runs that are still `running` or `held` stay, because a held
   run can still be approved.
4. **Sync runs** older than `syncrun_retention_days` (default **90**) are deleted, except:
   - runs that are `running` or `held`;
   - the latest complete run (`ok` or `partial`) of each source;
   - runs referenced by `SourceZoneState.last_complete_run`;
   - runs still referenced by a sighting.
5. Deletion is set-based and batched (`prune_batch_size`, default 5000 rows per statement, one transaction per batch).
   Record changes and staging rows use plain SQL `DELETE ... WHERE id IN (SELECT ... LIMIT n)`. Findings and runs go
   through the ORM so that Django handles related rows.
6. `manage.py dnsinv_prune [--dry-run]` applies the policy; `--dry-run` only counts. The system job
   `DNS inventory housekeeping` runs it every `prune_interval` minutes (default 1440, daily; `0` disables the
   schedule).
7. None of these deletions writes ObjectChange rows. The pruned models are sync-owned or derived (ADR-0006).

## Consequences
- The change feed, per-object history tabs and the daily digest show at most `change_retention_days` of history.
- The query count of a prune is proportional to the number of batches, not to the number of rows.
- A source that has not completed a run for longer than the retention period keeps its last complete run and the
  zone states that refer to it, so the mass-deletion guard still has a baseline.
- Operators who need longer history raise the settings. Database size grows roughly linearly with the change rate.

## Alternatives considered
- **90 days for changes (report D12).** Rejected: the brief requires a year of DNS change history for audits.
- **Partitioning `DNSRecordChange` by month.** Faster deletes, but needs raw DDL that NetBox migrations do not
  manage portably. Can be revisited if batched deletes become too slow.
- **Deleting through the ORM only.** Simple, but one query per related collector and per batch. Raw SQL is used where
  no related rows exist.
