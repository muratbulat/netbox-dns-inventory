# 0001. Independent, vendor-neutral NetBox plugin

- Status: Proposed
- Date: 2026-12-06

## Context
NetBox stores one `dns_name` per IP address. Real environments publish several names per address (multiple PTRs,
CNAME chains, split-horizon views), on several servers that may disagree. Existing options either *manage* DNS
(e.g. `netbox-plugin-dns`, where NetBox is the source of truth) or overwrite `dns_name` from a single reverse
lookup (e.g. netbox-sync, which keeps only the first PTR and can flap between runs).

We need an *inventory*: an observed, provenance-tracked view of what DNS servers actually serve, linked to NetBox
objects, without NetBox becoming authoritative for DNS.

## Decision
Build a separate NetBox plugin, `netbox_dns_inventory`, that:
- reads DNS data only (no provider has a code path that writes to a DNS server);
- keeps all data in its own tables and uses only documented NetBox plugin APIs (no core changes, no monkey patches);
- abstracts sources behind a provider interface with declared capability flags (Windows DNS, AXFR, file import,
  resolver probe), so no feature depends on one vendor;
- targets NetBox 4.7 (`min_version` 4.7.0, `max_version` 4.7.99).

## Consequences
- Coexists with `netbox-plugin-dns` and netbox-sync; operators can disable netbox-sync's DNS lookup.
- Upgrades follow NetBox minor releases; the version window must be widened deliberately after testing.
- More tables and sync jobs to operate than a single-field approach.

## Alternatives considered
- Extend `netbox-plugin-dns`: its model is authoritative zone management, not multi-source observation.
- Custom fields on IPAddress: cannot hold provenance, multiple views or history.
- Fork netbox-sync: does not solve multi-server, multi-view inventory.
