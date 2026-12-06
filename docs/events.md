# Events and change feed

Every synchronization compares the new snapshot of a zone with the stored one. Each difference becomes one
`DNSRecordChange` row and, after the transaction commits, one NetBox event that event rules (webhooks, scripts,
notifications) can act on. An unchanged snapshot creates no change row, no event and no ObjectChange row.

## Who changed a record?

Windows DNS does not record who added, changed or deleted a record. The DNS Server management interface (WMI/CIM
and PowerShell) only returns the record and, for dynamic records, the time of the last dynamic update. The plugin
therefore shows **what** changed and **when the sync saw it**, never **by whom**. If you need the author, use
Windows auditing on the DNS servers or domain controllers (for AD-integrated zones, directory service change auditing)
and match the Windows event log with the change feed by name and time.

The `server` of a change is the DNS server that served the snapshot, not the server where the change was made.

## Event types

| Event type | Object | Emitted |
| --- | --- | --- |
| `dns_record_added` | DNS zone | per `added` change |
| `dns_record_removed` | DNS zone | per `removed` change |
| `dns_record_changed` | DNS zone | per `value_changed`, `ttl_changed`, `became_stale` and `reappeared` change |
| `dns_vip_record_changed` | DNS zone | per change of a record set that reaches a VIP (in addition to the event above) |
| `dns_sync_failed` | DNS source | per failed run |
| `dns_replica_divergence` | DNS zone | per newly opened divergence finding |

`dns_daily_digest` is also registered, as the type of the [daily digest](#daily-digest) notifications. The plugin
never sends it to event rules.

### Payload

Record events carry these fields in `data`:

| Field | Content |
| --- | --- |
| `change_id` | ID of the `DNSRecordChange` row |
| `action` | `added`, `removed`, `value_changed`, `ttl_changed`, `became_stale` or `reappeared` |
| `rrset_id`, `record_id` | IDs of the record set and record (the record may be gone) |
| `fqdn`, `type`, `zone`, `view` | identity of the record |
| `server` | DNS server that served the snapshot |
| `before`, `after` | record data and TTL before and after the change |

`dns_vip_record_changed` adds:

| Field | Content |
| --- | --- |
| `source` | `{"id": ..., "name": ...}` of the DNS source |
| `run` | ID of the sync run |
| `vips` | list of `{load_balancer, kind, origin, vip, via_nat, through_cname}`, one per VIP the name reaches |

A name reaches a VIP when its address is a `LoadBalancerVIP` address, an IP address with role VIP or anycast, an FHRP
group address, or the outside address of such an address (NAT); `through_cname` is set when the name is an alias of
such a name. The changed row is flagged `is_vip` ("VIP when changed"), so the change feed can filter VIP changes later
even when the VIP is gone.

### Limits

A run emits at most `max_events_per_run` events (default 100). Above the limit, it emits one summary event per event
type, attached to the source, with `summary`, `count` and `run`. VIP events count against the same limit. Dry runs and
held runs emit nothing.

### Example: webhook for new records

1. **Operations → Webhooks → Add**: name `dns-added`, URL of your receiver (for example
   `https://hooks.example.com/dns`), method POST.
2. **Operations → Event rules → Add**: object type **DNS Inventory > DNS zone**, event type **DNS record added**,
   action **Webhook** `dns-added`. Optionally add conditions on `data.zone` or `data.type`.
3. Run a sync of a source whose zone gained a record. The receiver gets one request with `event` =
   `dns_record_added`, `object_type` = `netbox_dns_inventory.dnszone` and the payload above.

## Change feed

**DNS Inventory → Reports → Change feed** (`/plugins/dns-inventory/changes/`) lists every change, newest first. Filters:

| Filter | Parameter |
| --- | --- |
| Zone | `zone_id` |
| View | `view_id` |
| Source | `source_id` |
| Action | `action` |
| Record type | `type` (for example `A`, `AAAA`, `PTR`) |
| VIP only | `vip=true` (changes flagged "VIP when changed") |
| Time range | `at_after`, `at_before` (ISO 8601) |

The page needs `view` on record changes. Rows follow record visibility (ADR-0009): a change is listed only when the
user may view its record and record set. The table can be exported like any NetBox table; exported cells are protected
against spreadsheet formulas.

The REST endpoint `GET /api/plugins/dns-inventory/record-changes/` accepts the same fields (`is_vip`, `rrset_id`,
`source_id`, `action`, `at__gte`, `at__lte`, ...) and returns `is_vip` for each change.

## History tabs

A **DNS changes** tab is added to:

- record sets (changes of that record set);
- IP addresses, virtual machines and devices (changes of every name that reaches the object: direct names, PTR
  records, names through NAT and names through a VIP the object is a member of).

The tab needs `view` on record changes and on records; it is hidden otherwise. Which names reach an object is decided
with the user's own permissions, so the tab never shows changes of names the user cannot see.

## Daily digest

With `digest_enabled = True` the plugin registers a daily system job, `DNS daily digest`. For every NetBox
subscription (the **Subscribe** button on a zone or source page) it counts, over the last 24 hours:

- record changes in the subscribed zone, or in the zones the subscribed source synchronizes;
- newly opened report findings in the same zones.

Only what the subscribing user may view is counted. When something happened, the user gets one NetBox notification
(bell icon) of type **DNS daily digest** linking to the zone or source; an earlier digest notification for the same
object is replaced. NetBox notifications carry no text, so the counts are in the job's data and log. Users without an
active account, and subscriptions to objects the user can no longer view, are skipped.

## Retention

Change rows are kept for `change_retention_days` (365 by default) and then deleted by the daily housekeeping job; see
[ADR-0012](adr/0012-change-retention.md) and [Configuration](configuration.md#reports-and-retention).
