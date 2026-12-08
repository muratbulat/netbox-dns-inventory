# NetBox DNS Inventory

[![PyPI](https://img.shields.io/pypi/v/netbox-dns-inventory?include_prereleases&label=PyPI)](https://pypi.org/project/netbox-dns-inventory/)
[![Python](https://img.shields.io/pypi/pyversions/netbox-dns-inventory?label=Python)](https://pypi.org/project/netbox-dns-inventory/)
[![NetBox](https://img.shields.io/badge/NetBox-4.7.x-blue)](https://github.com/muratbulat/netbox-dns-inventory/blob/main/COMPATIBILITY.md)
[![CI](https://github.com/muratbulat/netbox-dns-inventory/actions/workflows/ci.yaml/badge.svg?branch=main)](https://github.com/muratbulat/netbox-dns-inventory/actions/workflows/ci.yaml)

Read-only, vendor-independent DNS inventory for [NetBox](https://github.com/netbox-community/netbox).

> **Status: release candidate (`1.0.0rc1`).** Published on PyPI as a pre-release for evaluation; test it on a
> non-production NetBox first. The Windows DNS provider has **not** been validated against a real Windows server yet
> (its tests use recorded and simulated responses).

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
| 1.0.0rc1 | 4.7.0 - 4.7.99 (CI: 4.7.7 and 4.7.6) | 3.12 or later | 15 or later, with `pg_trgm` |

The plugin refuses to load outside NetBox 4.7.x. See [COMPATIBILITY.md](https://github.com/muratbulat/netbox-dns-inventory/blob/main/COMPATIBILITY.md).

## Installation

Install into the virtual environment NetBox runs in. While only release candidates are published, `pip` needs `--pre`:

```bash
source /opt/netbox/venv/bin/activate
pip install --pre netbox-dns-inventory
# with the Windows DNS provider (adds pypsrp):
pip install --pre "netbox-dns-inventory[windows]"
```

Once a stable release is out, install it without `--pre` (stable releases are preferred over release candidates):

```bash
pip install netbox-dns-inventory
pip install "netbox-dns-inventory[windows]"
```

To pin a version, use for example `pip install "netbox-dns-inventory==1.0.0rc1"`, and add the same line to NetBox's
`local_requirements.txt` so NetBox's `upgrade.sh` reinstalls the plugin.

Add `"netbox_dns_inventory"` to `PLUGINS` in `configuration.py`, run `manage.py migrate` and
`manage.py collectstatic --no-input`, then restart NetBox and the workers. The full guide, including a first source,
is the [installation guide](https://github.com/muratbulat/netbox-dns-inventory/blob/main/docs/installation.md); the Windows DNS server side (WinRM, JEA endpoint,
service account) is in the [Windows DNS provider guide](https://github.com/muratbulat/netbox-dns-inventory/blob/main/docs/providers/windows-dns.md).

## Upgrading

```bash
source /opt/netbox/venv/bin/activate
pip install --upgrade --pre netbox-dns-inventory      # without --pre once you only want stable releases
cd /opt/netbox/netbox
python3 manage.py migrate
python3 manage.py collectstatic --no-input
sudo systemctl restart netbox netbox-rq
```

Back up the database first and read the [changelog](https://github.com/muratbulat/netbox-dns-inventory/blob/main/CHANGELOG.md) and the
[upgrade notes](https://github.com/muratbulat/netbox-dns-inventory/blob/main/docs/upgrading.md).

## Documentation and links

The documentation is in [docs/](https://github.com/muratbulat/netbox-dns-inventory/tree/main/docs) and built with MkDocs (`mkdocs serve`): installation,
configuration reference, provider guides, operator runbook, reports, API, upgrade notes, security model and the
architecture decision records.

- PyPI: <https://pypi.org/project/netbox-dns-inventory/>
- Releases: <https://github.com/muratbulat/netbox-dns-inventory/releases>
- Changelog: [CHANGELOG.md](https://github.com/muratbulat/netbox-dns-inventory/blob/main/CHANGELOG.md)
- Compatibility: [COMPATIBILITY.md](https://github.com/muratbulat/netbox-dns-inventory/blob/main/COMPATIBILITY.md)
- Security policy: [SECURITY.md](https://github.com/muratbulat/netbox-dns-inventory/blob/main/SECURITY.md)

Releases are built and published by GitHub Actions with PyPI Trusted Publishing; each upload carries PEP 740
attestations, and the GitHub release has the CycloneDX SBOM and SHA-256 checksums attached.

## License

Apache-2.0. See [LICENSE](https://github.com/muratbulat/netbox-dns-inventory/blob/main/LICENSE).
