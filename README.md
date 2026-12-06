# NetBox DNS Inventory

Read-only, vendor-independent DNS inventory for [NetBox](https://github.com/netbox-community/netbox).

> **Status: pre-release (0.1.x, under development).** Not published yet. The Windows DNS provider has **not** been
> validated against a real Windows server.

The plugin collects DNS records from your DNS servers, keeps where and when each record was seen, and shows them
next to the NetBox objects they belong to. It never changes a DNS server, and it never changes core NetBox objects
(`IPAddress.dns_name` stays untouched unless an administrator explicitly enables such a feature in a future release).

## Features

- **Sources**: AXFR (with TSIG), Windows DNS over WinRM and a JEA endpoint (zone scopes included), and file import of
  zone files, CSV and a documented JSON format (also produced by the read-only Windows exporter).
- **Inventory**: views, zones, record sets, records, per-server sightings and a change history with retention.
- **Synchronization**: scheduled or manual runs, dry runs, serial gating, set-based reconciliation, a mass-deletion
  guard with approval of held runs, replica-divergence findings, stale/absent lifecycle.
- **Correlation**: links A, AAAA and PTR records to NetBox IP addresses within a VRF or tag scope, follows CNAME
  chains, NAT and load balancer VIPs (manual, imported, or from NetBox roles and FHRP groups).
- **User interface**: a DNS tab on IP addresses, virtual machines and devices, panels, VIP badges, change feed,
  global search, dashboard widget.
- **Reports**: unused-record candidates with reasons and scores, consistency reports, a keep/removal workflow, exports.
- **Events**: record added, removed or changed, sync failed and replica divergence as NetBox events for webhooks and
  scripts; an optional daily digest.
- **API**: REST and GraphQL for every model, object permissions on every path.
- **Languages**: English and Turkish (the Turkish catalog is checked for completeness in CI).

Known limits: Windows DNS does not report who changed a record, so the change history shows what changed and when the
plugin saw it, never by whom. Providers read data; no code path writes to DNS.

## Compatibility

| Plugin | NetBox | Python | PostgreSQL |
| --- | --- | --- | --- |
| 0.1.x | 4.7.0 - 4.7.99 | 3.12 or later | 15 or later, with `pg_trgm` |

See [COMPATIBILITY.md](COMPATIBILITY.md).

## Installation

```bash
source /opt/netbox/venv/bin/activate
pip install netbox_dns_inventory-<version>-py3-none-any.whl     # add '[windows]' for the Windows DNS provider
```

Add `"netbox_dns_inventory"` to `PLUGINS` in `configuration.py`, run `manage.py migrate` and
`manage.py collectstatic --no-input`, then restart NetBox and the workers. The full guide, including a first source,
is [docs/installation.md](docs/installation.md).

## Documentation

The documentation is in [docs/](docs/) and built with MkDocs (`mkdocs serve`): installation, configuration reference,
provider guides, operator runbook, reports, API, upgrade notes, security model and the architecture decision records
([docs/adr/](docs/adr/)).

## License

Apache-2.0. See [LICENSE](LICENSE).
