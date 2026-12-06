# Security

This page records the threat model and the controls that exist today. It grows with each phase; controls that
belong to later phases (permissions, encrypted secret storage, exports) are listed as planned and marked as such.

The plugin concentrates three sensitive things: credentials for DNS infrastructure, a complete internal DNS map, and
the ability to make NetBox workers open outbound connections.

**Assets:** source credentials (TSIG keys, later WinRM accounts and API tokens); internal and DMZ DNS data; NetBox
integrity; the network position of the workers.
**Actors:** authenticated NetBox users with limited permissions; a malicious or compromised DNS source or import file;
a network attacker between workers and sources.
**Trust boundaries:** browser and NetBox; NetBox worker and DNS sources; import files and parsers.

## Controls in place

| Threat | Control |
| --- | --- |
| Providers changing DNS data | Providers are read-only. The AXFR provider uses only AXFR and SOA queries; there is no UPDATE or NOTIFY code path, and the provider contract tests check the provider modules for such operations. |
| SSRF and unauthorized outbound connections | `TargetPolicy`: an allow-list of host names, IPs and CIDRs that is empty by default (deny everything). The check runs before any connection; a denied target raises `TargetNotAllowed` with a generic message, so it cannot be used to scan the network. Ports are deny-by-default: each provider declares `DEFAULT_PORTS` (AXFR: 53, Windows DNS: 5986 and 5985) and the setting `allowed_ports` replaces them. A host name is resolved only if it is listed or lies under an operator-configured `allowed_target_suffixes` entry, so user input cannot trigger arbitrary lookups. Loopback, link-local, multicast, unspecified, reserved, "this network" (0.0.0.0/8), carrier-grade NAT (100.64.0.0/10), site-local, NAT64, 6to4, Teredo addresses and the cloud metadata endpoints (169.254.169.254, 168.63.129.16, fd00:ec2::254) need an explicit IP or CIDR entry. |
| DNS rebinding | The host is resolved once per check, every resolved address is verified, and the provider connects to those pinned addresses without resolving again. |
| Secret reference abuse | A `secret_ref` is restricted deny-by-default ([ADR-0008](adr/0008-secret-reference-restrictions.md)): `env:` names must start with `secret_env_prefix` (default `DNSINV_`), `file:` paths must resolve (realpath) inside one of `secret_dirs` (default none, so files are denied). The model validator and `resolve_secret_ref` enforce the same policy. Every resolution failure returns one generic error, so a user cannot probe which variables or files exist or how large they are; details go to the server-side debug log without the value. |
| Credential leakage | Secrets are referenced as `env:NAME` or `file:/absolute/path` and wrapped in `Secret` (`repr` and `str` are `***`). Errors and provider log output are scrubbed of known secret values; error messages built from dnspython or socket errors are generic. Secret files must be regular files, at most 64 KiB, and the final path component must not be a symbolic link (`O_NOFOLLOW` covers only that component; the `secret_dirs` real-path check covers the rest of the path); they are opened non-blocking so a FIFO cannot stall a worker; a world-readable file triggers a warning. Configuration keys such as `tsig_key`, `key`, `pwd`, `passphrase`, `auth`, `bearer`, `psk` and `keytab`, and base64 key material under key-like names, are rejected in `config`; nesting deeper than 8 levels is refused. Planned: encrypted storage and write-only API fields. |
| Malicious zone files | `$INCLUDE` is disabled; the size is checked before parsing (default 32 MiB for imports); the record limit and a wall-clock deadline are enforced *while* parsing through a counting hook on the dnspython transaction, so no `$GENERATE` spelling (quoted, parenthesized, multi-line, commented) can expand past the limit; line length and line count are limited; NUL bytes and invalid UTF-8 are refused; parser messages are sanitized and bounded. Parsing runs in the worker. |
| Malicious JSON | Size limit before parsing (default 32 MiB for imports; `json.loads` still builds the whole document, so the byte cap is the memory bound), non-finite numbers rejected, excessive nesting rejected, strict validation with unknown properties refused, string and number bounds, a bound on `meta` depth. |
| Local file disclosure through import paths | Path imports are disabled unless the deployment configures import directories; resolved paths must stay inside them and the final component must not be a symbolic link. Import directories must be writable only by root/administrators: there is an unavoidable window between the real-path check and the `open` call in which a writer to the directory could swap a path component for a symbolic link (TOCTOU). |
| Resource exhaustion | Limits for records, bytes and wall time per zone, enforced by `guarded_fetch` and not left to providers; per-request timeouts. AXFR is applied through a bounded zone: the record count and byte budget are checked for every rdataset before it is stored, so a hostile server is cut off after the message that crosses the limit; the lifetime limit applies to the whole transfer. Residual risk: one DNS message is at most 64 KiB, and a server that sends only empty messages is bounded by the lifetime only. Zone-file and JSON parsing cannot be interrupted inside dnspython and `json.loads`; their memory is bounded by the byte cap and their duration is checked between phases and every 1024 records. |
| Record integrity | The guard rejects records whose owner is outside the zone and clamps TTLs above 2^31-1 to 0 (RFC 2181 section 8). Zone names in JSON and CSV are canonicalized, so `example.test` and `Example.Test.` are one zone. |
| Incomplete data causing deletions | A stream without a valid completeness marker, or any exception, means the zone is incomplete and must not be reconciled. |
| Windows DNS (WinRM) | The provider issues only `Get-DnsServerZone`, `Get-DnsServerZoneScope` and `Get-DnsServerResourceRecord` with named parameters (never script text); the parameters are checked against the JEA role patterns before they are sent and `-ComputerName`/`-CimSession` are never used, so even a compromised worker cannot use the endpoint to write or to pivot. The endpoint runs as a group managed service account that holds only read access (never `DnsAdmins`; no virtual account on domain controllers). Transport: HTTPS (5986) with certificate verification on by default (`ca_bundle` for a private CA, limited to the operator setting `ca_dirs`; `ssl: false` and `insecure_skip_verify` are refused unless the operator sets `allow_insecure_winrm`, and log a warning), message encryption required on HTTP, no environment proxy. The target is allow-listed, resolved once and pinned: the socket goes to the checked address while the host name is kept for the certificate check and the Kerberos service name, and the runner refuses to connect if that cannot be applied. Kerberos uses the worker's keytab or ticket cache (no password stored); NTLM credentials come from `secret_ref` and are never logged, returned by the API or included in errors. Limits for records, bytes and time apply while converting and stop the remote pipeline. Residual risks: the code uses one private `pypsrp` method to pin the TLS name (version range pinned, tested against the real library); `pypsrp` debug logging prints DNS data (do not enable it); the provider has not been run against a real Windows server. |
| Untrusted provider packages | Providers loaded through entry points with an unsupported `api_version` major are refused and logged; a provider that fails to load does not stop the others. Entry-point providers run with the worker's privileges, so install only trusted packages. |
| Reading hidden DNS data through derived models | Sightings, IP associations, change records and records follow the visibility of the records they expose ([ADR-0009](adr/0009-visibility-of-derived-inventory-rows.md), see "Permission model" below). |
| Forged or leaking findings | Findings are created by the sync engine only; the API and UI change workflow fields only. A finding's target must be a plugin object, an IP address, a prefix, a device or a virtual machine, and is shown only to users who may view it; `details` about other objects are redacted per user. |
| TSIG and AXFR exposure | Use a dedicated key limited to the required zones. Address-only transfer ACLs expose data to anyone who can spoof or share that address. Windows DNS has no TSIG: use a dedicated collector address with IPsec, or the offline exporter. |

## Permission model

Every list, detail, REST, GraphQL, export, filter and search path restricts its queryset with
`restrict(user, 'view')`. DNS data is sensitive per record, so the derived models are restricted together with the
records they expose: a sighting, IP association or change record is visible only if the user may view its record (and
record set). Rows whose record was deleted (a change keeps a copy of the FQDN) are visible only to users who are not
constrained on records.

A user therefore needs the `view` permission on the derived model and on `DNSRecord` and `DNSRRset`. Constraints
on records and record sets then apply to all of them. Examples (object permissions, JSON constraints):

| Goal | Permissions |
| --- | --- |
| Operators see everything | `view` on all inventory models, no constraints. |
| A team sees one zone's records, sightings, associations and changes | `view` on `DNSRRset` with `{"zone__name_ci": "example.com."}`; `view` on `DNSRecord` with `{"rrset__zone__name_ci": "example.com."}`; `view` on `DNSRecordSighting`, `IPAssociation` and `DNSRecordChange` without constraints. |
| A team sees one domain tree | `view` on `DNSRRset` with `{"fqdn_ci__endswith": ".example.com."}`; `view` on `DNSRecord` with `{"rrset__fqdn_ci__endswith": ".example.com."}`; the derived models without constraints. |
| Auditors see sync history but no DNS data | `view` on `SyncRun`, `SourceZoneState` and `DNSSource` only. Change records, sightings and associations stay empty without `view` on records. |

Change-history `before` and `after` documents and the FQDN copy of a change are covered by the same rule.

Findings follow the same rule (ADR-0009, amendment), in two steps.

1. **Target gate.** A finding is listed, retrieved, searched, filtered, exported, edited and returned by GraphQL only
   when the user has `view` on findings **and** `view` on its target, each through the target type's own restricted
   queryset (with the constraints of that permission): record, record set, zone, view, source, sync run, load
   balancer VIP and load balancer member. A finding on any other target type (for example a prefix) or without a
   target is listed for superusers only (fail closed). `DNSFinding.objects.restrict()` applies the gate through
   `visible_findings`, so REST, GraphQL, UI, exports, bulk edit and search all inherit it. The report pages build on
   the restricted queryset of the view, so object permission constraints on findings apply there too.
2. **Redaction of `details`.** Besides the target's own FQDN, data, address and zone, `details` name other objects.
   Each such entry is kept only if the user may view that object, and is otherwise removed:

    | Kind | Entries about other objects | Kept when the user may view |
    | --- | --- | --- |
    | `ip_multi_name` | `other_names` | a record set with that name in the same view |
    | `fwd_rev_mismatch` | `ptr_names` | a PTR record with that target for that address in the same view |
    | `unused_candidate` | `ip_status`; `host`, `host_status` | the IP address (by key); the device or virtual machine (by key, rows written before the keys existed by name) |
    | `unused_candidate` | `target_zone` (dangling CNAME); `chain` (CNAME loop) | the zone; every record set of the chain |
    | `replica_divergence` | `present_on`, `missing_on` | the source |
    | `mass_deletion_held` | `source`, `zone` | the source; the zone |
    | LB kinds | `load_balancer`; `vip` (member findings) | the load balancer; the VIP |

    Removed entries are counted in `details.hidden_count` (a number, never a name). `other_count` (number of other
    names of an address) is kept: the finding itself already states that the address has other names, and a count
    reveals no name. A missing IP-address key (old rows) hides `ip_status` unless the user may view every IP address.
    Redaction is one function, `reports.visibility.details_for_user` (batched as `redact_findings`: one query per
    object type per page, none for a superuser or a user without constraints on that type). It runs whenever findings
    are loaded through `restrict()`, which covers REST, GraphQL, the detail panel, tables, the "why" text, CSV and
    XLSX exports, bulk actions and the dashboard widget. A finding loaded this way never writes the redacted copy
    back (`save()` leaves `details` out). The daily digest only counts findings the recipient may see; it names none.
    Event rule payloads and webhooks are rendered once without a request user, so they carry target-only data: every
    entry about another object is removed. Receivers of such payloads should still be trusted staff.

The change log keeps an entry for each workflow edit of a finding, but its snapshots leave out `details` and
`fingerprint` (the fingerprint of some kinds contains an address), and the finding's text (`object_repr`) is only the
kind and the ID. Entries written before this change can still hold `details`: prune them with `dnsinv_prune` or
restrict `view` on object changes to trusted staff.

## Supply chain

GitHub Actions are pinned by commit SHA (with the version in a comment), checkouts do not persist credentials,
pre-commit hooks are pinned by commit, the integration containers by image digest, and Dependabot proposes weekly
updates for Actions and Python dependencies.

## Output safety notes

* **XSS.** Record values (TXT, CAA, comments) are attacker-controllable text. Templates must rely on Django
  auto-escaping and never call `mark_safe` on DNS data; graph labels are set as text, not HTML. Provider error messages
  that quote untrusted text pass through a sanitizer that replaces control characters. The Phase 5 pages (DNS tabs,
  panels, badges) build badges with `format_html` only and no template uses `|safe` or `autoescape off`; tests
  enforce both and check that markup in record data and load balancer names is rendered escaped.
* **CSV and formula injection.** The CSV importer keeps cells such as `=1+1` or `@SUM(1)` as plain data and never
  evaluates them. Every table export of the plugin (`?export=table`, buffered or streaming) prefixes cells that start
  with `=`, `+`, `-`, `@`, a tab or a carriage return with `'`, so a TXT or WINS value such as `=cmd|' /C calc'!A0`
  is shown as text in a spreadsheet. The REST API and GraphQL return the raw values. Export templates are written by
  administrators; they are not changed, so review them before use with spreadsheets.
* **Terminal escapes in logs.** Provider error messages are sanitized; the sync layer (a later phase) must escape control characters in any log line that contains record data.

## Operator checklist

1. Set the target allow-list to the addresses of your DNS servers only. Leave it empty until sources are configured.
2. Keep TSIG secrets in the environment or in files with mode 0600 outside the repository and outside web roots.
3. Give the transfer key access only to the zones the plugin should read.
4. Run workers in a management network and allow only the required DNS ports (53/TCP for AXFR) towards DNS servers.
5. Do not import files from untrusted sources into a production NetBox without reviewing the source.
6. Make import directories and secret directories writable only by root/administrators.
7. Treat `test_connection` output as deliberately vague: details are in the worker log, not in the UI.

## Reporting vulnerabilities

See `SECURITY.md` in the repository.
