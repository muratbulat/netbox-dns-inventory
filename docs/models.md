# Data model

The plugin stores a vendor-independent view of DNS data. Models fall into two kinds.

| Kind | Edited by | Change logging | Web UI | REST API | GraphQL |
| --- | --- | --- | --- | --- | --- |
| Configuration | People | Yes, with tags and custom fields | List, detail, add, edit, delete, bulk import, bulk edit, bulk delete | Full create, read, update, delete | Read |
| Inventory (sync-owned) | The synchronization engine only | No (see [ADR-0006](adr/0006-change-logging-of-sync-owned-models.md)) | List and detail | Read-only | Read |

Every query is restricted by object permissions. A user needs the `view` permission of a model to see its objects in
any interface: web UI, REST API and GraphQL. All models are offered when you create an object permission.

## Configuration models

### DNS source

A configured origin of DNS data (for example a Windows DNS server group).

| Field | Description |
| --- | --- |
| `name` | Unique name. |
| `provider` | Key of the provider implementation that collects the data. |
| `config` | Provider settings as a JSON object. It must not contain secrets. Keys whose names look like secrets (`password`, `token`, `secret`, `key`, and similar) are rejected. |
| `secret_ref` | A reference to a secret, never the secret itself: `env:NAME` (an environment variable) or `file:/absolute/path`. Anything else is rejected in the UI, the API and bulk import. |
| `view` | The DNS view the source serves. |
| `zone_group`, `vrf`, `environment_tag`, `tenant` | Optional scoping and ownership. |
| `enabled`, `sync_interval`, `priority`, `stale_after` | Scheduling and precedence. Lower `priority` values win when sources disagree. `stale_after` is in hours. |
| `status`, `last_success` | Maintained by the synchronization engine. Read-only in the API. |

### DNS view

A namespace in which zone names are unique (internal, external, a server scope or an instance).

### Zone group

Groups zones that are replicated across servers or belong together.

### DNS zone

A zone inside a view. Names are stored absolute, in A-label form, with a trailing dot (`example.com.`). The
case-folded `name_ci` and the `is_reverse` flag (names under `in-addr.arpa.` or `ip6.arpa.`) are derived from the name
and read-only. The name is validated as a DNS name. A zone name is unique per view, ignoring case.

### Finding

A result of an analysis, such as a stale record or a dangling CNAME. A finding is identified by `kind` and
`fingerprint`, so a repeated detection updates the same finding. It has a severity, a workflow status, an assignee and
an optional suppression date.

Findings are created by the synchronization engine and by the report rules. Users change only the workflow fields:
status, disposition, assignee, suppression date, acknowledgement comment, tags and custom fields. `disposition`
records the decision on the finding's object: empty (none), `keep` (set by **Mark as keep** together with a
suppression date and comment) or `remove` (removal candidate). Report findings also carry a `score` (0 to 100) and,
in `details`, a copy of the record's identity and the facts of every rule that fired. There is no "add" in the UI or the API, bulk import
only updates existing findings, and what was detected (kind, fingerprint, severity, target object, details,
timestamps) is read-only. The target object is shown only to users who may view it.

### Load balancer, VIP and member

Load balancers (F5, HAProxy, NGINX, other), their VIPs (a NetBox IP address with protocol, port and host names) and the
members behind each VIP (an IP address, virtual machine or device, or an address only). They are entered by hand,
imported, or maintained by the mapping adapter; the `origin` field tells which. See
[Load balancers](load-balancers.md) and [ADR-0010](adr/0010-load-balancer-models.md).

## Inventory models

These models are written by the synchronization engine. The plugin offers no way to add, edit or delete them by hand.

| Model | Purpose |
| --- | --- |
| Sync run | One execution of a source, with mode, status and counters. |
| Source zone state | Per source and zone: last serial, last complete run, record count. |
| Record set (`DNSRRset`) | Records with the same name and type inside a zone. Holds a content hash, TTL range and a reversed-label name for fast suffix search. |
| Record (`DNSRecord`) | One record in presentation form. `rdata_digest` is a SHA-256 digest, shown as 64 hexadecimal characters. Address, target, port and priority are extracted for search. |
| Sighting | Which server of which source reported a record, and when. |
| IP association | The correlation of a record's address with NetBox IP addresses and prefixes, with a state (confirmed, inferred, ambiguous, unresolved), a reason, and a pin or reject flag. See [Correlation](correlation.md). |
| Record change | The history of record changes (added, removed, value or TTL changed, became stale, reappeared). `is_vip` ("VIP when changed") is set when the record set reached a VIP at the time of the change. Kept for `change_retention_days` ([ADR-0012](adr/0012-change-retention.md)). |

## Search and filters

- The list views, the REST API and GraphQL share the same filter sets. `q` searches the main text fields. On name
  columns the input is lower-cased and IDNA-encoded (partial input is accepted), so the search uses the trigram and
  prefix indexes instead of `UPPER(...) LIKE`; the free-text search of record data (`rdata_text`) has no index.
- Records and IP associations can be filtered by exact `address` or by CIDR containment (`within`). The containment
  filter uses a GiST index.
- Record sets can be filtered with `under`, which returns everything at or below a domain.
- Global search indexes DNS sources, views, zones, load balancers, VIPs, record sets (name) and records (data and
  target). It can be turned
  off with the `global_search` setting, see [Configuration](configuration.md).

## REST API

Base path: `/api/plugins/dns-inventory/`.

| Endpoint | Methods |
| --- | --- |
| `sources/`, `views/`, `zone-groups/`, `zones/` | GET, POST, PUT, PATCH, DELETE |
| `load-balancers/`, `lb-vips/`, `lb-members/` | GET, POST, PUT, PATCH, DELETE |
| `findings/` | GET, PUT, PATCH, DELETE (workflow fields only; no POST) |
| `sync-runs/`, `zone-states/`, `rrsets/`, `records/`, `sightings/`, `ip-associations/`, `record-changes/` | GET only |

Binary digests are returned as lower-case hexadecimal strings. `secret_ref` is returned as the reference text; it is
not a secret.

## GraphQL

Each model has a single-object field and a list field, for example `dns_record` and `dns_record_list`. Related
objects are nullable. Records, sightings, IP associations and change records are returned only if you may view the
record and its record set ([ADR-0009](adr/0009-visibility-of-derived-inventory-rows.md), see the permission model in
[Security](security.md)).

Query field names are prefixed with `dns_`: `dns_view`, `dns_source`, `dns_zone_group`, `dns_zone`, `dns_finding`,
`dns_sync_run`, `dns_source_zone_state`, `dns_rrset`, `dns_record`, `dns_record_sighting`, `dns_ip_association`,
`dns_record_change`, `dns_load_balancer`, `dns_lb_vip` and `dns_lb_member`, each with a `_list` variant. The `host` of
a load balancer and the `target` of a member are unions (device or virtual machine; IP address, virtual machine or
device) and are `null` when you may not view the object. The `display` field of sync runs and source zone states is built
from the row's own columns and does not name the source or zone.
