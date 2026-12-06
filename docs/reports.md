# Reports

The plugin evaluates report rules on the inventoried DNS data and on its correlation with NetBox, and stores every
hit as a finding (`DNSFinding`). Reports never change DNS: they help you decide what to clean up and give you the
evidence for a change request.

**DNS Inventory → Reports** (`/plugins/dns-inventory/reports/`) shows the number of open findings per report and the
unused-record candidates per reason.

## When rules run

- Right after each zone is correlated (setting `reports_after_correlation`, on by default). The evaluation runs in a
  savepoint: if a rule fails, the correlation and the sync are kept and the failure is logged.
- Every `reports_interval` minutes (default 1440, daily) as the system job `DNS reports`. The schedule catches the
  time-based rules (`stale_dynamic`, `not_seen`) and changes of NetBox data, and reopens suppressions whose keep-until
  date has passed.
- On demand: `manage.py dnsinv_report unused|consistency|all [--zone <name or ID>]`. A zone name matches that zone in
  every view.

Each zone is evaluated in its own transaction with a constant number of SQL statements (two for the unused rules, at
most four for the consistency rules), whatever the zone size. Evaluating unchanged data changes no finding and writes
no ObjectChange row; `last_seen` of an unchanged finding is refreshed at most once a day.

## Unused DNS records

One `unused_candidate` finding per record (per zone for `empty_zone`), scored by the reasons that fired:

| Reason | Label | Fires when | Score |
| --- | --- | --- | --- |
| `no_netbox_ip` | No IP address in NetBox | An A, AAAA or PTR address was correlated and matched no IP address in scope (`unresolved`, or only a prefix). Ambiguous matches do not count. | 40 |
| `ip_deprecated` | IP address or host retired | The linked IP address is `deprecated` or `reserved`, or its device or virtual machine is `offline`, `decommissioning` or `planned`. | 50 |
| `ip_unassigned` | IP address not in use | The linked IP address has no assigned object, no NAT partner and no service, is not a load balancer VIP or member and has no `vip` or `anycast` role. VIP addresses never fire this rule. | 30 |
| `orphan_ptr` | Orphan PTR | A PTR whose target has no A or AAAA record with the PTR's address in the same view. | 40 |
| `orphan_forward` | No PTR | An A or AAAA address has no PTR record in any inventoried zone (informational). | 5 |
| `dangling_cname` | Dangling alias | A CNAME target lies in an inventoried, synchronized zone of the same view, but no such name (or covering wildcard) exists. Targets outside the inventory are not judged. | 60 |
| `cname_loop` | Alias loop | The CNAME chain inside the view returns to a name already visited. | 70 |
| `stale_dynamic` | Stale dynamic record | A dynamic record (Windows `Timestamp` other than 0) was last refreshed more than `stale_dynamic_days` (30) ago. Static records never fire. | 50 |
| `not_seen` | Not seen | The record is stale or absent, and no complete snapshot has held it for more than `not_seen_days` (14). | 60 |
| `name_mismatch` | Name does not match host | The linked IP address belongs to a device or virtual machine whose name matches neither the first label nor the full record name. VIP addresses are skipped. | 20 |
| `empty_zone` | Empty zone | The zone holds only SOA and NS records (one finding for the zone). | 30 |

- **Score**: the sum of the scores of every reason that fired, capped at 100. **Severity**: high from 70, medium from
  40, low from 20, otherwise info. The reason with the highest score is the finding's `reason_code`.
- **Why**: every finding lists each reason with its facts (address, IP status, host, timestamp, alias chain and so
  on), in the reader's language. The record and record set pages show these in a **Report findings** panel.
- **Correlation first**: rules that depend on NetBox data only judge records the correlation has processed. Records
  whose address is ambiguous are never called unused.
- **Lifecycle**: findings are identified by a fingerprint (zone and record). A re-run updates the same finding. When no
  reason fires any more, the finding is resolved automatically; if a reason fires again later, it reopens.

### Workflow

| Action | Effect | Needs |
| --- | --- | --- |
| **Mark as keep** | Status `suppressed`, disposition `keep`, keep-until date and comment (both required, date in the future). Re-syncs and re-evaluations keep the suppression; when the date passes, the finding reopens with the comment kept. | `change` on findings |
| **Mark as removal candidate** | Status `acknowledged`, disposition `removal candidate`, optional comment, suppression cleared. Export these for your change request. | `change` on findings |
| **Assign to user** | Sets or clears the assignee. | `change` on findings |

Each action is saved through NetBox and appears in the finding's change log (ObjectChange). The same actions are
available per finding in the REST API and in the finding edit and bulk edit forms (field **Disposition**).

### Filters

`q` (name, data, comment), `reason`, `score_min` / `score_max`, `severity`, `zone_id`, `view_id`,
`environment_tag_id` (environment tag of the view), `rrtype` (A, AAAA, PTR and so on), `age_min_days`, `status`
(default: open and acknowledged), `disposition`, `assigned_to_id`.

### Export

**Export CSV** and **Export XLSX** download the filtered list (up to 100,000 rows) with name, type, data, zone, view,
reasons, score, severity, status, disposition, assignee, dates, comment and the explanation. Every text cell that
starts with `=`, `+`, `-`, `@`, tab or carriage return gets a leading `'`, so spreadsheet programs do not evaluate it as
a formula. The XLSX file is written without third-party libraries and stores every value as an inline string or a
number. Exports are built within the request; on very large estates, narrow the filters first.

## Consistency reports

Each kind has its own finding kind and page (`/plugins/dns-inventory/reports/kind/<kind>/`), with the same filters,
workflow and exports.

| Kind | Fires when | Severity |
| --- | --- | --- |
| `fwd_rev_mismatch` | The PTR records of an A or AAAA address name other names, not this one. | low |
| `ip_multi_name` | An address has several forward names that are not aliases of each other, and it is not a VIP (role, FHRP, load balancer VIP or NAT outside address). | low |
| `name_multi_env` | The addresses of one name lie in different environments (environment tag of the IP address, else of the most specific tagged prefix). | medium |
| `ttl_low` | A record set's TTL is below `ttl_low` (60 s). | info |
| `ttl_high` | A record set's TTL is above `ttl_high` (604800 s). | info |
| `ttl_inconsistent` | The records of one set have different TTLs. | low |
| `naming_policy` | A name (relative to its zone) does not fully match the zone's regular expression in `naming_policies`. Off unless configured. | info |

`consistency_rules` limits which kinds run (`None` = all). The **Replica divergence** report of the sync engine is
listed on the reports page and links to the findings list filtered by kind.

## Permissions (A15)

- Report pages, exports, the widget and the report API need `view` on findings.
- A finding is listed only when the user may also view its target: a record (and its record set), a record set or a
  zone. A user with `view` on findings but not on records sees no unused-record candidates. Findings with any other
  target are listed for superusers only.
- Workflow actions need `change` on findings, and apply only to findings the user may view together with their target.

The generic findings list (`/plugins/dns-inventory/findings/`) follows ADR-0009 for its target column, but it shows
the stored `details` (which contain record names) to every user with `view` on findings. Grant `view` on findings
only together with `view` on records.

## REST API

| Method and path | Purpose |
| --- | --- |
| `GET /api/plugins/dns-inventory/reports/unused/` | Candidates visible to the user, paginated, same filters, `why` per finding. Read-only. |
| `GET /api/plugins/dns-inventory/reports/unused/<id>/` | One candidate. |
| `POST /api/plugins/dns-inventory/findings/<id>/keep/` | `{"comment": "...", "suppressed_until": "2027-01-31T00:00:00Z"}`, both required. |
| `POST /api/plugins/dns-inventory/findings/<id>/removal-candidate/` | `{"comment": "..."}` (optional). |
| `POST /api/plugins/dns-inventory/findings/<id>/assign/` | `{"assigned_to": <user ID or null>}`. |
| `PATCH /api/plugins/dns-inventory/findings/` | Bulk update of workflow fields, including `disposition` (`""`, `keep`, `remove`). |

Actions return the updated finding; they answer `400` for invalid input, `403` without `change` on findings and `404`
when the finding or its target is not visible. Consistency findings: `GET /api/plugins/dns-inventory/findings/?kind=<kind>`.
GraphQL exposes `disposition` on findings and `is_vip` on record changes, with filters.

## Dashboard widget

**Unused DNS records** shows open candidates per reason and the ten zones with the most candidates, counting only
findings the user may view.

## Settings

See [Configuration](configuration.md#reports-and-retention). Example:

```python
PLUGINS_CONFIG = {
    "netbox_dns_inventory": {
        "unused_rules": {
            "enabled": ["no_netbox_ip", "orphan_ptr", "stale_dynamic", "not_seen", "dangling_cname", "cname_loop"],
            "stale_dynamic_days": 45,
            "not_seen_days": 21,
            "scores": {"no_netbox_ip": 60},
        },
        "naming_policies": {"example.com.": r"[a-z0-9]+(-[a-z0-9]+)*", "*": r"[a-z0-9-]+"},
    }
}
```
