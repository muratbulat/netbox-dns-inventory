# NetBox DNS Inventory

Read-only, vendor-independent DNS inventory for NetBox 4.7.

!!! warning "Pre-alpha"
    Only the plugin skeleton exists. DNS sources, models and reports arrive in later phases.

The plugin collects DNS records **read-only** from several DNS servers, keeps each record's provenance
(source, server, view, zone, first/last seen) and links records to NetBox objects such as IP addresses,
virtual machines, devices and services. It never modifies DNS servers and, by default, never modifies core NetBox
objects.

- [Architecture decision records](adr/index.md)
- [Contributing](contributing.md)
- [Changelog](changelog.md)
