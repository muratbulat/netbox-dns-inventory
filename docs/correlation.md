# Correlation

Correlation links the addresses in DNS records to NetBox. It answers two questions:

- **Forward:** where does a name end up? Name, CNAME chain, address, NetBox IP address, interface, device or virtual
  machine, NAT inside address, VIP and its members.
- **Reverse:** which names reach an IP address, virtual machine, device or service? Directly, through NAT, or through
  a VIP the object is a member of.

The plugin never writes NetBox `ipam`, `dcim` or `virtualization` objects. `IPAddress.dns_name` is not touched
([ADR-0004](adr/0004-no-dns-name-writes-by-default.md)).

## IP associations

Each A, AAAA and PTR record gets one `IPAssociation` row (the record's address, matched to NetBox). CNAME and other
types get none. The decision rules are [ADR-0003](adr/0003-correlation-scope-vrf-or-prefix-tag.md):

**Scope.** The scope of a record is taken from:

1. the DNS source that reported it (if several did, the one with the lowest priority, then the lowest ID), if that
   source sets a VRF or an environment tag;
2. otherwise the DNS view's VRF or environment tag;
3. otherwise the record is unscoped and every IP address in NetBox is a candidate.

With a VRF scope, candidates are the IP addresses in that VRF. With a tag scope, candidates are IP addresses that
carry the tag themselves, or lie in a prefix with the tag (same VRF). If both kinds of candidates exist, the IP
addresses tagged directly win: NetBox may hold the same address twice inside identical prefixes, and the tag on the IP
address is the only way to tell them apart. Matching ignores the mask length (`10.1.2.3/24` matches `10.1.2.3`) and
compares IPv6 in canonical form. Correlation never links across scopes.

**States and reasons.**

| State | Reason | When |
| --- | --- | --- |
| confirmed | `single_match` | One candidate in an explicit scope; the PTR of the address (if any) agrees. |
| inferred | `ptr_mismatch` | One candidate in an explicit scope, but the PTR names another host. |
| inferred | `unscoped_single_match` | One candidate, no scope declared. |
| inferred | `role_preference` | Several candidates, exactly one has role `vip` or `anycast` (A/AAAA only; `correlation_prefer_vip_role`). |
| inferred | `prefix_only` | No IP address, but a prefix in scope contains the address (the smallest one is stored). |
| ambiguous | `multiple_matches` | Several candidates; none is linked, the number is stored. Raises an `ambiguous_association` finding. |
| unresolved | `exists_in_other_scope` | No candidate in the scope, but the address exists elsewhere (a hint only). |
| unresolved | `not_in_netbox` | No candidate at all. |

**Pins.** An administrator can pin a link or reject it. Pinned and rejected rows are never changed by a recompute.

**Idempotency.** One SQL statement per zone computes all associations, writes only rows whose result changed and
deletes the rows of records that no longer exist. An unchanged zone writes nothing (no `ObjectChange`, no
`DNSRecordChange`), and the number of statements does not depend on the zone size.

### When correlation runs

- After each reconciled zone of a sync (`correlate_after_sync`), in its own transaction. A failure is logged and never
  fails the sync; the scheduled job retries.
- On a schedule: the `DNS correlation` system job runs every `correlation_interval` minutes (NetBox data changes too:
  new IP addresses, moved tags). The full run also applies the load balancer mapping and refreshes the load balancer
  findings.
- On demand: `manage.py dnsinv_correlate --all` or `--source <name|id>` (`--inline` runs in the current process,
  `--wait` waits for the queued job).

Each zone is serialized with an advisory lock, so a sync and the job never interleave on the same zone.

## VIPs

An IP address is a VIP when it is:

- the address of a [load balancer VIP](load-balancers.md) (origin `manual`, `import` or `netbox_mapping`);
- an IP address with role `vip` or `anycast` (origin `netbox_native`);
- an IP address assigned to an FHRP group; its members are the devices and virtual machines whose interfaces belong to
  the group (origin `netbox_native`).

The NAT outside address of a VIP (an IP address whose `nat_inside` is the VIP) is treated as reaching the VIP.

## Findings

| Kind | Severity | Fingerprint | Meaning |
| --- | --- | --- | --- |
| `ambiguous_association` | low | `aa:<zone>:<record>` | A record matches several IP addresses in its scope. |
| `vip_without_dns` | info | `vnd:<vip>` | No A/AAAA record reaches a VIP (directly or through its NAT outside address). |
| `dns_to_vip_without_members` | medium | `dvm:<vip>` | Names reach a VIP that has no members. |
| `member_ip_not_in_netbox` | medium | `mnn:<vip>:<address>` | A member given by address only, and no IP address in NetBox has it. |

Findings are refreshed while detected and resolved automatically when they are not (and reopen if detected again).

## Split horizon

The same name may have different answers in an internal and an external view. That is expected; it is shown side by
side (on the record set page, see [user interface](ui.md#record-set-detail-page)) and raises no finding.

## Python API

The [user interface](ui.md) (DNS tabs, panels, VIP badges) uses these functions; plugins and scripts may too. Every function takes the requesting user and only uses rows
the user may view (`restrict(user, 'view')`). Results are plain dataclasses, sizes are bounded, and the number of
queries does not depend on the number of results.

```python
from netbox_dns_inventory.correlation import (
    resolve_rrset,  # (rrset or id, user, *, max_depth=8, max_addresses=100) -> ResolutionChain | None
    names_for_object,  # (IPAddress | VirtualMachine | Device | Service, user, *, limit=500, max_depth=8) -> ReverseResult
    vip_marks_for_rrsets,  # (rrset_ids, user) -> {rrset_id: [(VipMark, through_cname), ...]}
    vip_marks_for_records,  # (record_ids, user) -> {record_id: [(VipMark, through_cname), ...]}
    vip_marks_for_ips,  # (ip_ids, user) -> {ip_id: [VipMark, ...]}
    vip_hops_for_ips,  # (ip_ids, user, *, member_limit=100) -> {ip_id: [VipHop, ...]}
    compare_views,  # (fqdn, user) -> [ViewAnswer, ...]
    views_differ,  # ([ViewAnswer, ...]) -> bool
)
```

- `ResolutionChain.status` is `resolved`, `no_address`, `dangling` (the CNAME target is missing in a zone of the view),
  `external` (outside the view's zones), `loop`, `depth_exceeded` or `not_address_type`. CNAMEs are followed within the
  same view only.
- `AddressHop` carries the record, the association state, the IP address, its interface and host, the NAT inside
  address (as another `AddressHop`), the NAT outside addresses, and the VIPs (`VipHop`) with their members
  (`MemberHop`).
- `ReverseResult` has `direct`, `ptr`, `via_nat`, `via_vip` (groups per load balancer `lb:<id>` or FHRP group
  `fhrp:<id>`) and `vips` (VIPs the object's own addresses are). CNAMEs pointing at a found name are added to the same
  bucket with `alias_of` set.
- A user who may view a record but not the IP address sees the address without the IP object; a user who may not view
  load balancers sees no VIPs; a hidden member target is shown as its address or ID only.
