# NetBox DNS Inventory

Read-only, vendor-independent DNS inventory for NetBox 4.7.

!!! warning "Pre-release"
    The plugin is under development (version 0.1.x, not released). The Windows DNS provider has not yet been validated
    against a real Windows server. Test every upgrade on a non-production instance first.

The plugin collects DNS records **read-only** from several DNS servers, keeps each record's provenance (source,
server, view, zone, first/last seen) and links records to NetBox objects such as IP addresses, virtual machines,
devices and services. It never modifies DNS servers and, by default, never modifies core NetBox objects (including
`IPAddress.dns_name`).

## Where to start

| I want to... | Read |
| --- | --- |
| install the plugin and add a first source | [Installation](installation.md) |
| look up a setting | [Configuration](configuration.md) |
| connect a DNS server | [Providers](providers/index.md): [AXFR](providers/axfr.md), [Windows DNS](providers/windows-dns.md), [file import](providers/file-import.md) |
| run it day to day, or fix a problem | [Operations runbook](operations.md) |
| understand sync, correlation, load balancers | [Synchronization](sync.md), [Correlation](correlation.md), [Load balancers](load-balancers.md) |
| find unused records | [Reports](reports.md) |
| react to DNS changes | [Events and change feed](events.md) |
| script against it | [API](api.md) |
| upgrade | [Upgrading](upgrading.md) |
| review security | [Security](security.md) |
| translate or extend | [Translation](i18n.md), [Contributing](contributing.md), [Releasing](releasing.md) |
| see why it is built this way | [Architecture decision records](adr/index.md) |
