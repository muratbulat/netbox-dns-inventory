# Dashboards, source health and metrics

## Dashboard widgets

Add the widgets from the NetBox dashboard (**Add widget**, choose *DNS Inventory*). All widgets show only what the
user may view and say so when a permission is missing.

| Widget | Shows | Needs |
| --- | --- | --- |
| DNS source health | Per source: status, last success, last run duration, records, failed or partial runs among the newest N runs (`health_recent_runs`, default 10); link to the health page | `view_dnssource` (runs, zone states: their own `view`) |
| DNS changes (last 24 hours) | Number of record changes per action (added, removed, value changed, TTL changed, became stale, reappeared) with links to the change feed | `view_dnsrecordchange` |
| Unused DNS records | Open unused-record candidates per reason and per zone | `view_dnsfinding` |

## Source health page

`/plugins/dns-inventory/health/` (menu: *DNS Inventory > Sources > Source health*, needs `view_dnssource`).

**Sources table**: status, last success, last run (status and start), its duration, records (sum of the record counts
of the source's zone states), zones failing out of zones, and failed or partial runs among the newest N runs.

**Servers table**: for every server a visible sighting names, per source: the number of sightings, when a sighting
last changed, and the number of **open replica divergences** in which the server lacks a record that other servers have.
Divergences are counted from open `replica_divergence` findings the user may view (at most 20 000 are scanned; the page
says when the counts are lower bounds). Server names come from sightings, so the table needs `view` on sightings.

Both tables have a caption and column scopes, and a **CSV export** (`?export=sources`, `?export=servers`). Exports pass
every cell through the formula neutralizer (a leading `'` before `=`, `+`, `-`, `@`, tab or carriage return).

Sources, runs, zone states, sightings and findings are restricted per user: a constrained permission shows only the
matching sources and the numbers computed from visible rows.

## Metrics endpoint (optional)

Off by default. Enable it with the plugin setting `metrics_enabled`:

```python
PLUGINS_CONFIG = {"netbox_dns_inventory": {"metrics_enabled": True}}
```

`GET /api/plugins/dns-inventory/metrics/` returns the Prometheus text exposition format (version 0.0.4) written without
a dependency. While disabled the endpoint answers `404` for everybody. When enabled it needs a NetBox API token (or
session) of a user with `netbox_dns_inventory.view_dnssource`; there is no anonymous access. The data is restricted to
what that user may view.

| Metric (type gauge) | Labels | Meaning |
| --- | --- | --- |
| `dnsinv_source_status` | `source`, `status` | 1 for the current status of the source, 0 for the others |
| `dnsinv_source_enabled` | `source` | 1 when enabled |
| `dnsinv_source_last_success_timestamp_seconds` | `source` | Unix time of the last success (0: never) |
| `dnsinv_source_last_run_duration_seconds` | `source` | Duration of the newest run (0: none or running) |
| `dnsinv_source_records` | `source` | Records of the source (sum over zone states) |
| `dnsinv_source_recent_runs_failed` | `source` | Failed or partial runs among the newest N runs |
| `dnsinv_findings_open` | `kind` | Open findings per kind |
| `dnsinv_record_changes_24h` | `action` | Record changes per action in the last 24 hours |

The endpoint is cheap on purpose: it does not compute the per-server figures of the health page, it reads only runs of
the last 30 days (the last run duration of a source that was quiet for longer is 0), and the rendered text is cached for
30 seconds per user and permission set (`metrics_cache_seconds`; a changed permission or another user never receives
another user's text).

Only aggregate numbers and source names leave the system: no record names, addresses, record data or secrets. Label
values are escaped as the format requires.

### Example scrape configuration

Create a dedicated, read-only user with only `view` on DNS sources, sync runs, zone states, findings and record changes
(and sightings if you want server data counted), give it an API token, and store the token in a file readable only by
Prometheus. Placeholder names are used below; never put a real token in a repository.

```yaml
scrape_configs:
  - job_name: netbox-dns-inventory
    metrics_path: /api/plugins/dns-inventory/metrics/
    scheme: https
    authorization:
      type: Token
      credentials_file: /etc/prometheus/secrets/netbox_dnsinv_token   # placeholder path
    static_configs:
      - targets: ["netbox.example.com"]
```

NetBox accepts `Authorization: Token <token>` (v1 tokens) or `Authorization: Bearer <key>.<token>` (v2 tokens); the
`authorization` block above sends `Token`, so for a v2 token use `type: Bearer` and the combined value. Example alert expressions:

```text
time() - dnsinv_source_last_success_timestamp_seconds > 86400
dnsinv_source_status{status="failed"} == 1
```
