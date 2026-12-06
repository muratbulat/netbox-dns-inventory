# NetBox DNS Inventory

Read-only, vendor-independent DNS inventory for [NetBox](https://github.com/netbox-community/netbox).

> **Status: pre-alpha (0.1.0.dev).** Only the plugin skeleton exists. No DNS sources, models or reports yet.

## Goals

- Collect DNS records **read-only** from several DNS servers (Microsoft Windows DNS, AXFR, file imports).
- Store every record with provenance (source, server, view/scope, zone, first/last seen, sync run).
- Correlate records with NetBox objects (IP address → interface → VM/device, prefix, service, NAT) without guessing.
- Show DNS data where NetBox users already look, plus dedicated lists, reports, search and topology.
- Never modify DNS servers. Never modify core NetBox objects (including `IPAddress.dns_name`) unless an
  administrator explicitly enables that feature.

## Compatibility

| Plugin | NetBox | Python |
| --- | --- | --- |
| 0.1.x | 4.7.0 – 4.7.99 | ≥ 3.12 |

PostgreSQL 15 or later is required (as for NetBox 4.7). See [COMPATIBILITY.md](COMPATIBILITY.md).

## Installation (development)

```bash
source /opt/netbox/venv/bin/activate
pip install -e /path/to/netbox-dns-inventory
```

Enable it in `configuration.py`:

```python
PLUGINS = ["netbox_dns_inventory"]
PLUGINS_CONFIG = {"netbox_dns_inventory": {}}
```

Then run `manage.py migrate` and `manage.py collectstatic --no-input`, and restart the NetBox services.

## Documentation

Docs are built with MkDocs (`mkdocs serve`). Architecture decisions are in [docs/adr/](docs/adr/).

## License

Apache-2.0. See [LICENSE](LICENSE).
