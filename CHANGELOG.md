# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0] - 2026-12-09

First stable release, and the first release published on PyPI: `pip install netbox-dns-inventory` installs every
built-in DNS provider. Git tag `v1.0.0`. It supersedes the release candidate `1.0.0rc1`, which was prepared but never
published.

### Packaging and release
- One installation command for every built-in provider: `pypsrp` (the WinRM library of the Windows DNS provider) is a
  regular dependency, and the optional extra `windows` is removed. `pip install netbox-dns-inventory` is enough for
  AXFR, file import and Windows DNS; the library is still imported only when a Windows DNS source runs. Kerberos
  authentication keeps its separate system requirements (see the Windows DNS provider guide). Installations that used
  `netbox-dns-inventory[windows]` keep working: pip warns that the extra no longer exists and installs the package
  with all dependencies.
- Releases are published to PyPI by GitHub Actions with Trusted Publishing (OIDC, no API token) and PEP 740
  attestations when a GitHub release is published (`publish-pypi.yml`). Before anything is uploaded the workflow
  requires the tag to be on `main`, checks tag, package version, changelog and pre-release flag (PEP 440), builds the
  wheel and sdist once, verifies their contents and runs the complete CI workflow against that exact wheel; the GitHub
  release gets the SBOM (CycloneDX) and SHA-256 checksums.
- The compiled Turkish catalog (`django.mo`) is now committed and shipped. Before, a wheel built from a clean checkout
  had no compiled catalog and the interface stayed English after a `pip install` (NetBox's `compilemessages` does not
  reach site-packages). A test keeps `django.mo` in sync with `django.po`; `compilemessages` is no longer an
  installation step.
- CI tests the two most recent stable NetBox releases, 4.7.7 (PostgreSQL 15 and 17) and 4.7.6 (PostgreSQL 17), instead
  of only the latest 4.7.x, and checks the GraphQL schema export.
- Package metadata: project URLs, development status "Production/Stable".

### Security
- Findings: `details` entries about objects other than the target (other names of an address, PTR names of reverse
  zones, device or VM name and status, IP status, source names, CNAME chains, load balancer names) are removed per
  user unless the user may view that object; only a count (`hidden_count`) remains. One function
  (`reports.visibility.details_for_user`) serves REST, GraphQL, the UI, report tables, exports and the "why" text;
  event payloads carry target-only data. New unused-record findings store the IDs of the IP address and host.
- Findings of sources, views, runs, VIPs and members are visible to operators with `view` on those objects (they were
  superuser-only); unknown target types stay hidden. Report pages now honour object permission constraints on findings.
- The change log of findings omits `fingerprint` as well as `details`, and a finding's text no longer contains a
  fragment of the fingerprint.
- Findings are visible only together with their target (ADR-0009 amendment): `details` (FQDN, record data, addresses,
  zone) no longer reach users who may view findings but not the underlying records, in REST, GraphQL, the UI, exports,
  search and workflow edits; the change log no longer stores `details` of findings.
- Windows DNS sources cannot disable TLS (`ssl: false`, `insecure_skip_verify: true`) unless the operator sets
  `allow_insecure_winrm`, and `ca_bundle` must be inside the new `ca_dirs` setting (empty: denied). Both checks run
  when the source is saved and at run time.
- Topology and VIP labels use only data the user may view; the metrics endpoint no longer runs the server aggregation,
  bounds the runs it reads and caches its output for 30 s per user and permission set.
- `pip-audit` in CI also audits the installed dependency tree of the wheel (including `pypsrp`).
- Saving a source no longer hides unexpected errors of the provider configuration check; they surface as a generic
  validation error and are logged.
- Derived inventory rows follow record visibility: sightings, IP associations, change records and records are listed,
  searched, exported and returned by REST and GraphQL only when the user may view the record and its record set
  (ADR-0009; permission model in the security page). Existing permission sets for these models also need `view` on
  records and record sets.
- Findings cannot be created or forged through the UI or API: only workflow fields are writable, the target type is
  limited to plugin objects, IP addresses, prefixes, devices and virtual machines, and the target is shown only to
  users who may view it.
- Table exports neutralize spreadsheet formulas (cells starting with `=`, `+`, `-`, `@`, tab or carriage return get a
  leading `'`), for buffered and streaming CSV exports.
- GraphQL `display` of sync runs and source zone states no longer names the source or zone.
- Zone-file imports are bounded while parsing (record limit and deadline through a transaction hook), closing a
  `$GENERATE` bypass (quoted or parenthesized ranges); imports default to a 32 MiB cap.
- AXFR is applied to a bounded zone and aborts at the record and byte limits instead of collecting the whole transfer.
- `secret_ref` is restricted deny-by-default (`secret_env_prefix`, `secret_dirs`, ADR-0008); resolution failures return
  one generic error; FIFOs no longer block secret reads; structured secrets for providers with several secret fields.
- Target allow-list: ports are deny-by-default with provider defaults, host names are resolved only if listed or under
  `allowed_target_suffixes`, and more special address ranges are denied (CGNAT, reserved, NAT64, 6to4, Teredo, cloud
  metadata). `test_connection` no longer reveals error classes.
- Configuration secret-key detection covers more names, bounds nesting and rejects base64 key material.
- Records outside their zone are rejected and TTLs above 2^31-1 become 0; zone names are canonicalized in JSON and CSV;
  WINS and WINS-R import correctly; AXFR sightings keep a stable server identity across failover.
- Windows JEA role: explicit cmdlet parameters without `-ComputerName`/`-CimSession`, protected transcript ACL.
- CI: actions and pre-commit hooks pinned by commit, integration images by digest, Dependabot, provider coverage gate.

### Added
- Benchmark suite (Phase 7): a deterministic synthetic dataset generator (`tests/fixtures/generate.py`, reserved names
  and addresses only), an opt-in harness for 10k to 1M records (`make bench`, `DNSINV_BENCH=1`) and the measured
  results with hardware and versions in `docs/benchmarks.md`.
- Documentation: installation guide (with a first AXFR source and a file import), complete settings reference with
  types and defaults, operator runbook (scheduling, held runs, replica divergence, stale and absent records,
  re-correlation, retention, troubleshooting by symptom, logging, backup and restore, upgrade procedure), REST and
  GraphQL guide with examples, upgrade notes, translation guide with glossary, and release notes for maintainers.
  The Windows DNS guide has a step-by-step least-privilege setup (read DACL, JEA endpoint, verification); the AXFR guide
  covers TSIG key generation for BIND, Knot and NSD, allow-listing, and states that Windows DNS has no TSIG for zone
  transfers.
- CI gates: the Turkish catalog must contain every translatable string of the source and have no empty, fuzzy,
  obsolete or unused entry and valid placeholders (`netbox_dns_inventory.tests.test_i18n`, `msgfmt --check`); NetBox's
  OpenAPI schema must validate without warnings (`manage.py spectacular --validate --fail-on-warn`, and
  `netbox_dns_inventory.tests.test_openapi` for the plugin's own endpoints); a package job builds the wheel and sdist,
  runs `twine check` and `check-manifest`, generates a CycloneDX SBOM and checks that the build is reproducible.
- Makefile targets `i18n`, `openapi`, `build`, `check-dist`, `check-manifest`, `sbom`, `reproducible` and
  `release-checks`; release tools (`build`, `twine`, `cyclonedx-bom`) in the `dev` extras.
- Topology view (Phase 7): a Topology tab on record sets, IP addresses, virtual machines, devices and load balancer VIPs
  (name, CNAME chain, IP address, NAT, VIP, members, host). Cytoscape.js 3.35.0 is vendored (MIT, no CDN), nodes load
  lazily on click, and every graph has an equivalent server-rendered table of nodes and relationships with Expand
  buttons. Bounded REST endpoint `topology/` (depth 3, `topology_max_nodes`, `truncated` flag, constant query count);
  objects a user may not view are omitted. See `docs/topology.md` and `docs/third-party.md`.
- Dashboard widgets "DNS source health" and "DNS changes (last 24 hours)", and the source health page
  (`health/`: per source and per server last success, duration, records, failures, replica divergence) with a
  formula-safe CSV export.
- Optional Prometheus metrics endpoint `metrics/` (`metrics_enabled`, default off; `view_dnssource`), hand-written
  exposition format, aggregate numbers only. See `docs/dashboards.md`.
- Reports (Phase 6): unused DNS record candidates with eleven reasons (`no_netbox_ip`, `ip_deprecated`,
  `ip_unassigned`, `orphan_ptr`, `orphan_forward`, `dangling_cname`, `cname_loop`, `stale_dynamic`, `not_seen`,
  `name_mismatch`, `empty_zone`), scores, severities and a translated "why"; consistency reports `fwd_rev_mismatch`,
  `ip_multi_name`, `name_multi_env`, `ttl_low`, `ttl_high`, `ttl_inconsistent` and `naming_policy`. Rules run after
  each zone's correlation, as the `DNS reports` system job and with `manage.py dnsinv_report`, set-based per zone.
- Report pages ("Unused DNS Records", one page per consistency report, an overview), filters, bulk actions "Mark as
  keep" (comment and expiry required), "Mark as removal candidate" and "Assign to user", CSV and XLSX exports that
  neutralize formulas, a "Report findings" panel on record and record set pages and an "Unused DNS records" dashboard
  widget. Report data is shown only with the finding's target (A15).
- REST: `GET reports/unused/` (read-only, filters, `why`) and `POST findings/{id}/keep/`, `.../removal-candidate/`,
  `.../assign/`; `disposition` on findings and `is_vip` on record changes (REST, GraphQL, filters, forms).
- Change feed page with zone, view, source, action, type, VIP and time filters, and "DNS changes" tabs on record
  sets, IP addresses, virtual machines and devices.
- `dns_vip_record_changed` events for changes of names that reach a VIP; such changes are flagged `is_vip`.
- Optional daily digest (`digest_enabled`): NetBox notifications for users subscribed to DNS zones or sources.
- Retention (ADR-0012): `dnsinv_prune [--dry-run]` and the daily `DNS inventory housekeeping` job delete old record
  changes, resolved findings, staging rows of finished runs and old sync runs in batches.
- New settings `reports_after_correlation`, `reports_interval`, `unused_rules`, `consistency_rules`, `ttl_low`,
  `ttl_high`, `naming_policies`, `change_retention_days`, `finding_retention_days`, `syncrun_retention_days`,
  `prune_batch_size`, `prune_interval`, `digest_enabled`. Migration `0004_reports_workflow`.
- Load balancing (ADR-0010): `LoadBalancer`, `LoadBalancerVIP` and `LoadBalancerMember` models (F5, HAProxy, NGINX,
  other) with origin `manual`, `import` or `netbox_mapping`; list, detail, edit, bulk edit/delete and CSV/JSON/YAML
  import views (members importable by VIP name or address and target address or name), REST (`load-balancers/`,
  `lb-vips/`, `lb-members/`), GraphQL (`dns_load_balancer`, `dns_lb_vip`, `dns_lb_member`), filters, global search and
  a "Load balancing" menu group. Migration `0003_load_balancing`.
- Correlation engine: set-based computation of IP associations per zone (one statement, constant per zone, writes only
  changes, keeps pinned and rejected rows) after each reconciled zone, on a schedule (`DNS correlation` system job,
  `correlation_interval`) and with `manage.py dnsinv_correlate --all | --source`. Scope from the source, else the view
  (VRF or environment tag; IP addresses tagged directly win over prefix tags); states confirmed, inferred, ambiguous
  and unresolved with a reason; never links across scopes and never writes `ipam` objects.
- Read-only resolution service for the UI and API (`netbox_dns_inventory.correlation`): forward chains (CNAME with
  loop, dangling and depth detection, IP, interface, host, NAT, VIP and members), reverse lookups for IP addresses,
  virtual machines, devices and services (direct, via NAT, via VIP grouped by load balancer or FHRP group), VIP badges
  for record sets, records and IP addresses, and split-horizon comparison of a name across views. Every lookup is
  restricted to what the user may view, sizes are bounded and query counts do not grow with the result.
- User interface (Phase 5, `docs/ui.md`): a **DNS** tab with a name count on IP addresses, virtual machines and devices
  (direct names, PTR, names through NAT, "via VIP" grouped by load balancer with members), a DNS names panel on
  services, a resolution chain panel (CNAME chain, addresses, NAT hop, VIP hop with members, status) and a split-horizon
  comparison panel on record sets, VIP badges ("VIP <load balancer> (<kind>)", "via CNAME", "via NAT", "via VIP") in the
  record set, record, sighting, association and change lists, on their detail pages, in the IP tab and on the VIP and
  load balancer pages, and a DNS names column on VIP lists. Everything is hidden for users without `view_dnsrecord`
  and restricted per object. Badges have text, a title and meet the 4.5:1 contrast ratio in light and dark mode; the
  Turkish catalog is complete.
- Opt-in browser tests (`DNSINV_UI_TESTS=1`, Playwright for Python in the `dev` extras): tabs and badges in English
  and Turkish, light and dark mode, with basic accessibility and contrast checks.
- NetBox-native VIP signals: IP role `vip`/`anycast` and FHRP group addresses (origin `netbox_native`).
- Findings `ambiguous_association`, `vip_without_dns`, `dns_to_vip_without_members` and `member_ip_not_in_netbox`, with
  stable fingerprints and automatic resolution.
- Settings `correlate_after_sync`, `correlation_interval`, `correlation_prefer_vip_role` and `lb_mapping` (a read-only
  mapping adapter for load balancer data written into NetBox by another tool; disabled by default).
- `windows_dns` provider (built on `pypsrp`): read-only collection of zones, zone scopes, record
  timestamps and the types A, AAAA, CNAME, DNAME, MX, NS, PTR, SOA, SRV, TXT, WINS and WINS-R from Windows DNS through a
  WinRM JEA endpoint, with the target allow-list and address pinning, HTTPS with certificate verification, Kerberos
  (keytab or ticket cache) or NTLM, limits enforced while converting and typed errors. Not yet tested against a real
  Windows server (see `docs/providers/windows-dns.md`).
- Shared JSON-to-record conversion (`providers.json_records`) used by the file import and Windows DNS providers.
- Read-only Windows DNS exporter and JEA endpoint templates (`exporters/windows`) that produce plugin JSON for the
  `file_import` provider.
- Sync engine (`netbox_dns_inventory.sync`, see the Synchronization docs): per (source, zone, scope) units, persistent staging,
  completeness and SOA validation, mass-deletion guard with held runs and approval, set-based reconciliation with a
  constant number of statements per zone and no writes for unchanged data, stale/absent/reappeared handling, TTL per
  sighting, serial gating with forced full refresh, retries with backoff and jitter, advisory locks, dry runs,
  replica-divergence, unmapped view/zone, mass-deletion and source-unreachable findings (ADR-0007).
- Event types `dns_record_added`, `dns_record_removed`, `dns_record_changed`, `dns_vip_record_changed`,
  `dns_sync_failed` and `dns_replica_divergence`, emitted after commit and bounded per run.
- Scheduled sync jobs from `sync_interval`, "Sync now"/"Dry run" and "Approve and apply" buttons,
  `POST .../sources/{id}/sync/` and `POST .../sync-runs/{id}/approve/` API actions, permissions `run_sync` and
  `approve`, management commands `dnsinv_sync` and `dnsinv_import`.
- New settings for the sync engine and `global_search_records`.

### Changed
- Documentation: the installation guide states that file imports need an SOA record (`require_soa`), the REST field
  `config`, version 2 API tokens and `runserver --insecure` for evaluation; the upgrade guide lists the verified
  upgrade path and what each migration loses when reversed.
- A DNS source's provider configuration is checked when the source is saved (form, REST, bulk import), not only
  at its first run. Secrets are not resolved for the check, and uploaded files are expected at run time.
- `Export-DnsInventory.ps1` no longer prints a class name for record types without a supported text form: such records
  are skipped and counted in the zone `meta.skipped_types`; TXT strings longer than 255 bytes are split and control
  characters escaped; WINS and WINS-R timeouts and the replicate flag go to the record `meta`; zone scopes carry no serial.
- GraphQL query fields are prefixed with `dns_` (`dns_zone_group`, `dns_sync_run`, `dns_source_zone_state`,
  `dns_ip_association` and their `_list` variants).
- Search filters (`q`, `under`) lower-case and IDNA-encode their input and use trigram and prefix indexes.
- Zones: the name is validated as a DNS name and `is_reverse` is derived from it; a source's `provider` must be an
  installed provider (form choices and validation).
- Detail pages use plugin-owned tags and custom field panels instead of NetBox's `extras.ui.panels`.
- Migration 0002: staging model, `SyncRun.approved_by`/`approved_at`, `SourceZoneState.scope`/`last_complete_at`/
  `skipped_runs`, `DNSRecord.stale_since`, `DNSRecordSighting.ttl`; change rows keep FQDN, type, zone and view and
  survive record-set deletion; names up to 1024 characters; `fqdn_rev` index with `text_pattern_ops`;
  `IPAssociation.vrf` is protected.
- Record sets and records are indexed in global search only with `global_search_records` (default off).
- Migration 0001 creates `pg_trgm` with `CREATE EXTENSION IF NOT EXISTS` and never drops it on reverse.

- Plugin skeleton for NetBox 4.7 (`min_version` 4.7.0, `max_version` 4.7.99), base URL `dns-inventory`.
- Navigation menu and an overview page.
- Architecture decision records 0001–0012.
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

### Fixed
- Providers written against the documented constructor and `check_source_config` signatures work again: the new
  `operator` keyword is passed only to providers that declare it (documented, `api_version` stays 1).
- The "why" column of the report tables no longer raises with Django 6.
- The GraphQL `object_type` of a finding resolves (it failed for findings that point at an object).
