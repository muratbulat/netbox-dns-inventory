# API

The plugin extends NetBox's REST API and GraphQL API. Both follow NetBox conventions, so the NetBox documentation on
[REST](https://netboxlabs.com/docs/netbox/integrations/rest-api/) and
[GraphQL](https://netboxlabs.com/docs/netbox/integrations/graphql-api/) applies. The interactive OpenAPI documents are
at `/api/docs/` (Swagger UI) and `/api/schema/` of your NetBox; the plugin's endpoints are part of them and the
generated schema is validated in CI.

## Authentication and permissions

Send an API token in the `Authorization` header (NetBox 4.7 token formats; the examples use `Bearer` and a placeholder):

```bash
export NETBOX_TOKEN='<your API token>'
curl -s -H "Authorization: Bearer $NETBOX_TOKEN" -H "Accept: application/json" \
  "https://netbox.example.com/api/plugins/dns-inventory/zones/?limit=10"
```

The token's user needs the NetBox object permissions of the models it reads or changes (`view`, `add`, `change`,
`delete`). Querysets are always restricted to what the user may view, including derived rows: records, sightings, IP
associations and record changes are returned only for records (and record sets) the user may view
([ADR-0009](adr/0009-visibility-of-derived-inventory-rows.md), [Security](security.md#permission-model)). Two custom
actions need their own permission:

| Action | Permission |
| --- | --- |
| `POST sources/{id}/sync/` | `run_sync` on DNS sources |
| `POST sync-runs/{id}/approve/` | `approve` on sync runs |
| `POST findings/{id}/keep/`, `removal-candidate/`, `assign/` | `change` on findings |

## REST endpoints

Base path `/api/plugins/dns-inventory/`.

| Endpoint | Model | Methods |
| --- | --- | --- |
| `sources/` | DNS source | GET, POST, PUT, PATCH, DELETE; action `POST {id}/sync/` |
| `views/` | DNS view | GET, POST, PUT, PATCH, DELETE |
| `zone-groups/` | Zone group | GET, POST, PUT, PATCH, DELETE |
| `zones/` | DNS zone | GET, POST, PUT, PATCH, DELETE |
| `findings/` | Finding | GET, PUT, PATCH, DELETE (workflow fields only; POST to the list returns 405); actions `POST {id}/keep/`, `POST {id}/removal-candidate/`, `POST {id}/assign/` |
| `load-balancers/` | Load balancer | GET, POST, PUT, PATCH, DELETE |
| `lb-vips/` | Load balancer VIP | GET, POST, PUT, PATCH, DELETE |
| `lb-members/` | Load balancer member | GET, POST, PUT, PATCH, DELETE |
| `sync-runs/` | Sync run | GET; action `POST {id}/approve/` |
| `zone-states/` | Source zone state | GET |
| `rrsets/` | Record set | GET |
| `records/` | Record | GET |
| `sightings/` | Record sighting | GET |
| `ip-associations/` | IP association | GET |
| `record-changes/` | Record change | GET |
| `reports/unused/` | Unused-record candidates (findings of kind `unused_candidate`, with `why`) | GET |

Inventory data (sync runs, zone states, record sets, records, sightings, IP associations, record changes) is written
only by the sync engine, so it is read-only in the API. Endpoints added by later features are documented on their own
pages.

Bulk update and bulk delete (`PUT`/`PATCH`/`DELETE` on the list endpoint with a list of objects that carry `id`) are
available on the writable endpoints, as in NetBox core.

### Filtering, search and pagination

* Every list accepts the filters of the corresponding UI list: field names, `id`, `<field>__n`, `__gte`/`__lte` and
  similar lookups, `q` for free text, `tag`, `created`/`last_updated`, and related IDs such as `zone_id`, `view_id`,
  `source_id`, `rrset_id`. Choice filters take several values (`?severity=high&severity=medium`). Records and IP
  associations accept `address` (exact) and `within` (CIDR containment); record sets accept `under` (a domain and
  everything below it); record changes accept `action`, `rrtype` (number), `server`, `is_vip` and `at__gte`/`at__lte`. The authoritative
  list is the OpenAPI document.
* `reports/unused/` accepts the filters of the report page (`reason`, `score_min`, `score_max`, `zone_id`,
  `environment_tag_id` and the usual finding filters). Invalid filters return 400.
* Pagination: `limit` and `offset` query parameters; the response has `count`, `next`, `previous` and `results`. The
  default page size is NetBox's `PAGINATE_COUNT`; the maximum is `MAX_PAGE_SIZE`.
* `?brief=true` returns the brief representation, `?fields=` and `?omit=` select properties, as in NetBox.
* Names are returned in canonical form (lower-case-folded `name_ci`, absolute names with a trailing dot, A-labels).
  Binary digests are lower-case hexadecimal strings.

### Examples

```bash
# Zones of kind primary
curl -s -H "Authorization: Bearer $NETBOX_TOKEN" \
  "https://netbox.example.com/api/plugins/dns-inventory/zones/?kind=primary&limit=50"

# Records whose address lies inside a network
curl -s -H "Authorization: Bearer $NETBOX_TOKEN" \
  "https://netbox.example.com/api/plugins/dns-inventory/records/?within=192.0.2.0/24"

# Start a dry run of source 3 (needs the run_sync permission); answers 202 with the queued job
curl -s -X POST -H "Authorization: Bearer $NETBOX_TOKEN" -H "Content-Type: application/json" \
  -d '{"dry_run": true}' \
  "https://netbox.example.com/api/plugins/dns-inventory/sources/3/sync/"

# Approve a held run (needs the approve permission); 409 if the run is not held
curl -s -X POST -H "Authorization: Bearer $NETBOX_TOKEN" \
  "https://netbox.example.com/api/plugins/dns-inventory/sync-runs/42/approve/"

# Mark a finding as keep until a date (comment and a future date are required)
curl -s -X POST -H "Authorization: Bearer $NETBOX_TOKEN" -H "Content-Type: application/json" \
  -d '{"comment": "Used by the monitoring system", "suppressed_until": "2027-06-30T00:00:00Z"}' \
  "https://netbox.example.com/api/plugins/dns-inventory/findings/17/keep/"

# Unused record candidates with a score of at least 60
curl -s -H "Authorization: Bearer $NETBOX_TOKEN" \
  "https://netbox.example.com/api/plugins/dns-inventory/reports/unused/?score_min=60"
```

The `sync` and `approve` actions return `{"job": <id>, "job_id": "<uuid>", "status": "..."}` with HTTP 202. Follow the job
at `/api/core/jobs/<id>/`; its `data` holds the ID of the sync run.

### Errors

| Status | Meaning |
| --- | --- |
| 400 | invalid input or filter |
| 403 | missing object permission (for actions: `run_sync`, `approve` or `change`) |
| 404 | the object does not exist **or the user may not view it** |
| 405 | method not allowed (for example POST to `findings/`, or any write to an inventory endpoint) |
| 409 | `approve` on a run that is not held |

Secrets never appear in responses: a source returns its `secret_ref` (a reference such as `env:DNSINV_TRANSFER_KEY`),
never the secret.

## GraphQL

Endpoint `/graphql/`. Each model has a single-object field and a list field:

| Object field | List field | Model |
| --- | --- | --- |
| `dns_view` | `dns_view_list` | DNS view |
| `dns_source` | `dns_source_list` | DNS source |
| `dns_zone_group` | `dns_zone_group_list` | Zone group |
| `dns_zone` | `dns_zone_list` | DNS zone |
| `dns_finding` | `dns_finding_list` | Finding |
| `dns_sync_run` | `dns_sync_run_list` | Sync run |
| `dns_source_zone_state` | `dns_source_zone_state_list` | Source zone state |
| `dns_rrset` | `dns_rrset_list` | Record set |
| `dns_record` | `dns_record_list` | Record |
| `dns_record_sighting` | `dns_record_sighting_list` | Record sighting |
| `dns_ip_association` | `dns_ip_association_list` | IP association |
| `dns_record_change` | `dns_record_change_list` | Record change |
| `dns_load_balancer` | `dns_load_balancer_list` | Load balancer |
| `dns_lb_vip` | `dns_lb_vip_list` | Load balancer VIP |
| `dns_lb_member` | `dns_lb_member_list` | Load balancer member |

```graphql
{
  dns_zone_list(pagination: {limit: 10}) {
    id
    name
    kind
    view { name }
  }
}
```

```bash
curl -s -X POST -H "Authorization: Bearer $NETBOX_TOKEN" -H "Content-Type: application/json" \
  -d '{"query": "{ dns_zone_list(pagination: {limit: 10}) { id name kind } }"}' \
  https://netbox.example.com/graphql/
```

GraphQL is read-only for sync-owned data and applies the same visibility rules as REST. Filters follow NetBox's
GraphQL filter syntax (see the NetBox documentation); the filter types are generated from the same filter sets as the
REST API. The query fields were renamed in the 0.1 development line: see [Upgrading](upgrading.md#graphql-field-names).

## Events

Record changes and failures are also delivered as NetBox events to event rules (webhooks, scripts, notifications):

| Event type | Object | Emitted |
| --- | --- | --- |
| `dns_record_added` | DNS zone | per added record |
| `dns_record_removed` | DNS zone | per removed record |
| `dns_record_changed` | DNS zone | per value or TTL change, record that became stale, record that reappeared |
| `dns_vip_record_changed` | DNS zone | per change of a name that reaches a VIP |
| `dns_sync_failed` | DNS source | per failed run |
| `dns_replica_divergence` | DNS zone | per new divergence finding |

Webhook body for `dns_record_added` (NetBox wraps the payload; the plugin's fields are in `data`):

```json
{
  "event": "dns_record_added",
  "timestamp": "2027-01-15T09:30:00.000000+00:00",
  "object_type": "netbox_dns_inventory.dnszone",
  "username": "service-dnsinv",
  "request_id": "6f0f6f0e-0000-4000-8000-000000000000",
  "data": {
    "id": 5,
    "display": "example.com.",
    "change_id": 981,
    "action": "added",
    "rrset_id": 1204,
    "record_id": 3310,
    "fqdn": "www.example.com.",
    "type": "A",
    "zone": "example.com.",
    "view": "default",
    "server": "ns1.internal.example:53",
    "before": null,
    "after": {"fqdn": "www.example.com.", "type": "A", "rdata": "192.0.2.10", "ttl": 3600}
  }
}
```

The exact envelope depends on your NetBox webhook template; see [Events and change feed](events.md) for the fields of
each event type, the per-run limit and the summary events.
