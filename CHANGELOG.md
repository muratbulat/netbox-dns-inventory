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
- Phase 1 data model: DNS sources, views, zone groups, zones and findings (configuration models, change-logged) and
  sync runs, source zone states, record sets, records, sightings, IP associations and record changes (sync-owned
  inventory models), with a single initial migration that enables `pg_trgm`.
- Web UI for all models: list and detail views, plus add, edit, delete and bulk operations for configuration models;
  grouped navigation menu with per-model permission checks.
- REST API (read-only for inventory models) and GraphQL types, filters and query fields for all models.
- Filters for exact address, CIDR containment and domain-suffix search.
- Global search indexes behind the `global_search` setting.
- `secret_ref` accepts only `env:NAME` or `file:/absolute/path` references; secret-like keys in `config` are rejected.
- Turkish translation.
- Documentation of the data model and configuration.
- Development tooling: ruff, mypy (strict), pre-commit with gitleaks and a commit-message attribution check, CI workflow.
