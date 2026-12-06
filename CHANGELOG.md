# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Plugin skeleton for NetBox 4.7 (`min_version` 4.7.0, `max_version` 4.7.99), base URL `dns-inventory`.
- Navigation menu and an overview page.
- Architecture decision records 0001–0005.
- DNS normalization library (`netbox_dns_inventory.normalize`): IDNA 2008 names, RDATA digests, RRset content hash, DNSSEC record policy.
- Provider framework (`netbox_dns_inventory.providers`): capability flags, typed errors, SSRF target allow-list with address pinning, secret references (`env:` and `file:`), registry with entry-point discovery (`netbox_dns_inventory.providers`), and a core guard that enforces limits and the completeness marker.
- Read-only `axfr` provider (AXFR with optional TSIG, TSIG-signed SOA serial check) and `file_import` provider (zone files with `$INCLUDE` disabled, CSV, plugin JSON schema v1).
- Documentation for providers, the plugin JSON schema and a first security page.
- Development tooling: ruff, mypy (strict), pre-commit with gitleaks and a commit-message attribution check, CI workflow.
