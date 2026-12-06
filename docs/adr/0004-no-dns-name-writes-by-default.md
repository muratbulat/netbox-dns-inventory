# 0004. No writes to `IPAddress.dns_name` by default

- Status: Accepted
- Date: 2026-12-06

## Context
`IPAddress.dns_name` holds one value. Other tools (for example netbox-sync) may write it. If two writers disagree,
the field flaps and creates change-log noise.

## Decision
- The plugin never writes `IPAddress.dns_name`, or any other core NetBox object, by default.
- An optional, administrator-enabled feature may write a **primary name** chosen by deterministic, documented rules.
  It refuses to enable while another writer appears to be active (e.g. recent `dns_name` changes by a sync user).
- DNS names are displayed through the plugin's own tabs and panels on core object pages.

## Consequences
- Acceptance criterion A1: `dns_name` stays unchanged across syncs.
- Users who rely on `dns_name` in exports or scripts must opt in or use the plugin API.

## Alternatives considered
- Always write the first PTR: reproduces the flapping problem.
- Write a joined list into `dns_name`: breaks the field's meaning and validation.
