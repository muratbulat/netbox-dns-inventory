# Operations runbook

This page is for the people who run the plugin day to day. It links to the reference pages for details. All
host names and addresses are reserved examples.

## Scheduling

| What | Schedule | How to change it |
| --- | --- | --- |
| Source synchronization | One periodic job per enabled source with a `sync_interval` (minutes). Disabling the source removes the job. | The source's `sync_interval` and `enabled` fields |
| `DNS correlation` (system job) | Every `correlation_interval` minutes (default 60) | Setting, read at start-up; `0` disables it |
| `DNS reports` (system job) | Every `reports_interval` minutes (default 1440) | Setting, read at start-up; `0` disables it |
| `DNS inventory housekeeping` (system job) | Every `prune_interval` minutes (default 1440) | Setting, read at start-up; `0` disables it |
| `DNS daily digest` (system job) | Daily, only with `digest_enabled = True` | Setting, read at start-up |

System jobs and source jobs run on the NetBox RQ workers and appear under **System > Background Tasks** (Jobs). Scheduled
runs are *serial-gated*: a zone whose SOA serial is unchanged is not fetched again, except every
`forced_full_refresh_runs` runs ([Synchronization](sync.md#run-lifecycle)). A manual **Sync now** always fetches.

Shell equivalents (run as the NetBox service user from `/opt/netbox/netbox`, `--inline` runs in the shell process
instead of a worker):

```bash
python3 manage.py dnsinv_sync ns1-internal --dry-run --wait
python3 manage.py dnsinv_correlate --all --wait
python3 manage.py dnsinv_report all --zone example.com.
python3 manage.py dnsinv_prune --dry-run
```

Only one run per source can be active: a second run is recorded with status `skipped` while the first holds the lock.
Stagger long-running sources instead of shortening intervals.

## Held runs and approval

A unit (source, zone, scope) whose new snapshot has more than `mass_delete_threshold` (default 30 %) fewer records than
the last complete snapshot is **held**: nothing is deleted, the run gets status `held` and a `mass_deletion_held`
finding is opened.

1. Open the run (**DNS Inventory > Sync Runs**) and look at the held unit: how many records the snapshot has against the
   last complete one.
2. Decide whether the deletion is real (a zone was cleaned up, a server was re-provisioned) or a source problem
   (server answering from an empty zone, truncated transfer).
3. Real: **Approve and apply** (needs the `approve` permission on sync runs; `POST .../sync-runs/{id}/approve/`). The
   job applies exactly the staged snapshot and records who approved it. A snapshot superseded by a newer complete or
   held one cannot be approved: run the sync again.
4. A source problem: fix the source and run the sync again. The held snapshot is replaced by the new one.

The guard exists so that a broken source cannot empty the inventory; do not raise `mass_delete_threshold` to 1.0 to make
the finding go away.

## Replica divergence

Sources in one zone group are replicas. When some replicas serve a record that others do not, a `replica_divergence`
finding opens (and a `dns_replica_divergence` event is sent). It resolves by itself when the replicas agree.

1. Open the finding and note the zone, scope and record.
2. Compare the sightings of the record: the record's page lists which server served it and when.
3. Typical causes: replication delay (wait one more sync), a failed zone transfer to a secondary, an AD replication
   problem, or a record that was created on one server of a non-replicated zone.
4. Windows DNS does not tell who made the change. Use Windows auditing if you need the author
   ([Events](events.md#who-changed-a-record)).

## Stale and absent records

A record that no source confirms within the source's `stale_after` hours (for example because the source is
unreachable) becomes `stale` (change `became_stale`); a record whose last sighting disappeared from a complete snapshot
is `removed`. Stale or absent records stay in the inventory and are reported by the `not_seen` rule of the
[unused-record report](reports.md#unused-dns-records). They become `present` again, with a `reappeared` change, when a
source serves them again. An unreachable source never deletes anything: after `failure_finding_after` consecutive
failed runs a `source_unreachable` finding opens.

## Re-correlation

The correlation links A/AAAA/PTR records to NetBox IP addresses. It runs after each reconciled zone and on schedule. Run it
by hand after you changed NetBox data in bulk (imported IP addresses, retagged prefixes, changed VRFs) and do not want to
wait for the schedule:

```bash
python3 manage.py dnsinv_correlate --all --wait
python3 manage.py dnsinv_correlate --source ns1-internal --wait
```

Pinned and rejected associations are kept. Reports follow the correlation, so run `dnsinv_report all` afterwards if you
disabled `reports_after_correlation`. See [Correlation](correlation.md).

## Reports schedule

Report rules run after each zone's correlation (`reports_after_correlation`) and in the daily `DNS reports` job. The job
is also what reopens **keep** decisions whose date passed. For a one-off evaluation use
`manage.py dnsinv_report unused|consistency|all [--zone <name or ID>]`. See [Reports](reports.md).

## Pruning and retention

The daily housekeeping job (and `manage.py dnsinv_prune`) deletes in batches of `prune_batch_size`:

| Data | Kept for |
| --- | --- |
| Record changes | `change_retention_days` (365) |
| Resolved findings | `finding_retention_days` (365), counted from `last_seen`; open, acknowledged and suppressed findings are kept |
| Sync runs | `syncrun_retention_days` (90); running and held runs, the last complete run of each source and runs still referenced are kept |
| Staging rows of finished runs | removed with the housekeeping |

Run `dnsinv_prune --dry-run` first to see the counts. Retention is a trade-off: a shorter change history means the
change feed and the "DNS changes" tabs show less. See [ADR-0012](adr/0012-change-retention.md).

## Events and webhooks

Every change becomes a NetBox event after the transaction commits. Create an **Event rule** for the type you need (for
example `dns_record_added`) and a webhook, script or notification as its action. A run is bounded by
`max_events_per_run`; above it you get one summary event per type. Dry runs and held runs emit nothing. Details,
payloads and an example are in [Events and change feed](events.md).

## Troubleshooting by symptom

First look at the run: **DNS Inventory > Sync Runs**, then the run's counters (a failed run stores an `error` entry with
the error class) and the job log under **System > Background Tasks**. Error messages are deliberately generic and
never contain secrets or text the server sent; the error class names the cause.

| Symptom | Likely cause and action |
| --- | --- |
| A source is `failed` and a `source_unreachable` finding exists | Network, firewall, server down. The finding resolves after the next successful run. Use the source's **Dry run**; check the worker host can reach the server on the provider's port. |
| `ConfigError` | Invalid source configuration, a missing provider package (`pypsrp` for `windows_dns`: install the `windows` extra), an unknown provider key, a secret reference that is outside the policy (`secret_env_prefix`, `secret_dirs`) or cannot be read, or a missing JEA endpoint. Fix the source; no data was changed. |
| `AuthError` | Wrong or expired TSIG key or WinRM credentials, Kerberos ticket missing, clock skew above five minutes, collector account not in the endpoint's AD group. Check the secret and the key name on the server. |
| `TargetNotAllowed` | The host or port is not in the allow-list. Add the server to `allowed_targets` (or its suffix to `allowed_target_suffixes`) and, for ports other than the provider's default, to `allowed_ports`. Special address ranges (loopback, link-local, CGNAT, metadata) need an explicit IP or CIDR entry. |
| `ProviderPermissionError` | The server refused the read: AXFR `REFUSED` or `NOTAUTH` (the key or the client address is not allowed to transfer the zone), or the Windows read DACL is missing ([Windows DNS](providers/windows-dns.md#least-privilege-setup-step-by-step)). |
| `TransientError` | Timeout or connection reset. Retried `retry_attempts` times with backoff. If it persists, treat as "source unreachable". |
| `ZoneError` / `LimitExceeded` | A malformed or hostile zone, a record outside its zone, or more records, bytes or seconds than the limits allow. The zone is skipped; other zones continue. |
| Run status `held` | The mass-deletion guard fired; see [Held runs](#held-runs-and-approval). |
| Run status `skipped` | Another run of the source was active. Normal; check for runs that never finish. |
| Findings `unmapped_view` or `unmapped_zone` | The provider returned a view or zone that is not configured in NetBox. Create the DNS view or zone, or remove the zone from the source's zone list or exclusions. Not an error of the source. |
| Zones are fetched but a record never shows up | Its type is not supported (Windows DNS skips and counts them: see `skipped_types` in the run) or the record lies outside the zone. |
| PTR or A links to IP addresses are missing | The correlation has not run yet (run `dnsinv_correlate`), the IP address is in another scope (VRF or environment tag) than the source, or the view/source has no scope. The record's **Association** shows the state and the reason (`unresolved`). Remember that `IPAddress.dns_name` is never used for the link. |
| Associations are `ambiguous` | Several IP addresses match in the same scope (duplicate addresses, anycast). An administrator can pin the right association ([Correlation](correlation.md)), or tag the IP address with the environment tag so it wins over the prefix tag. An `ambiguous_association` finding lists them. |
| "DNS" tab or a panel is missing for a user | The user lacks `view` on records, record sets or IP associations ([permissions](configuration.md#permissions)). |
| Search returns no records | `global_search_records` is off (the default). |
| Scheduled jobs never run | No RQ worker, or the interval is `0`, or NetBox was not restarted after changing it. |

## Logs

The plugin uses Python's standard `logging`; it does not write its own log files and it does not emit JSON by itself.
Records go wherever NetBox's `LOGGING` setting sends them (the lab and the standard installation write
`/var/log/netbox/netbox.log` and the systemd journal of the `netbox` and `netbox-rq` units). To change the verbosity,
add a logger in `configuration.py`:

```python
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "handlers": {"console": {"class": "logging.StreamHandler"}},
    "loggers": {"netbox_dns_inventory": {"handlers": ["console"], "level": "INFO"}},
}
```

Messages carry the job context in text form: the source name and the run ID (`source ns1-internal: run 42 finished
with status ok`, `source ns1-internal: zone example.com. failed (TransientError); nothing reconciled`). The logger
names are `netbox_dns_inventory.sync.engine`, `netbox_dns_inventory.providers.<key>` (one per provider; messages pass
through a filter that removes known secret values), `netbox_dns_inventory.correlation.*`,
`netbox_dns_inventory.reports.*` and `netbox_dns_inventory.retention`. The same text is added to the **log** of the
NetBox job, which you read in the job's page. Do not enable DEBUG logging for `pypsrp` or `urllib3`: they print DNS data.

## Backup and restore

* Everything the plugin stores is in the NetBox PostgreSQL database (tables whose names start with
  `netbox_dns_inventory_`), so a normal NetBox database backup (`pg_dump`) covers it. Take the backup before each upgrade.
* **Secrets are not in the database.** Source records hold only references (`env:` variables, `file:` paths). Back up the
  environment definitions of the NetBox services and the secret directory separately, with the same care as other
  credentials, and restore them with the database.
* After restoring a database that is older than the data on the DNS servers, run a full (manual) sync of each source;
  scheduled runs skip zones whose serial matches the stored one.
* The `pg_trgm` extension must exist in the target database before the restore (or the restoring role must be
  allowed to create it).
* Held runs keep their staged snapshot in the database; a restored held run can still be approved if it was not
  superseded.

## Upgrade procedure

1. Read the [upgrade notes](upgrading.md) and the changelog; check [COMPATIBILITY.md](https://github.com/muratbulat/netbox-dns-inventory/blob/main/COMPATIBILITY.md) for the NetBox version.
2. Back up the database and the secrets.
3. Upgrade NetBox first if needed (the plugin only loads on its supported NetBox versions).
4. Install the new version into the NetBox virtual environment: `pip install --upgrade "netbox-dns-inventory==<version>"`
   (add `[windows]` if used; `pip install --upgrade --pre netbox-dns-inventory` takes the newest version including
   release candidates). Update the pin in `local_requirements.txt`.
5. `manage.py migrate`, `manage.py collectstatic --no-input`.
6. Restart `netbox` and the RQ workers.
7. Run a **Dry run** of one source and check the run, then let the schedule continue.
