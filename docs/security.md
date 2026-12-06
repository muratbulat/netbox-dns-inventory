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
| SSRF and unauthorized outbound connections | `TargetPolicy`: an allow-list of host names, IPs and CIDRs that is empty by default (deny everything). The check runs before any connection; a denied target raises `TargetNotAllowed` with a generic message, so it cannot be used to scan the network. Loopback, link-local, multicast and unspecified addresses need an explicit IP or CIDR entry. |
| DNS rebinding | The host is resolved once per check, every resolved address is verified, and the provider connects to those pinned addresses without resolving again. |
| Credential leakage | Secrets are referenced as `env:NAME` or `file:/absolute/path` and wrapped in `Secret` (`repr` and `str` are `***`). Errors and provider log output are scrubbed of known secret values; error messages built from dnspython or socket errors are generic. Secret files must be regular files, not symbolic links, at most 64 KiB; a world-readable file triggers a warning. Planned: encrypted storage and write-only API fields. |
| Malicious zone files | `$INCLUDE` is disabled; `$GENERATE` is bounded by the record limit before expansion; the size is checked before parsing; line length, line count and record count are limited; NUL bytes and invalid UTF-8 are refused; parser messages are sanitized and bounded. Parsing runs in the worker. |
| Malicious JSON | Size limit before parsing, non-finite numbers rejected, excessive nesting rejected, strict validation with unknown properties refused, string and number bounds, a bound on `meta` depth. |
| Local file disclosure through import paths | Path imports are disabled unless the deployment configures import directories; resolved paths must stay inside them and the final component must not be a symbolic link. |
| Resource exhaustion | Limits for records, bytes and wall time per zone, enforced by `guarded_fetch` and not left to providers; per-request timeouts. dnspython receives a whole AXFR before the provider can count it, so records and bytes are checked afterwards while the time limit applies during the transfer. |
| Incomplete data causing deletions | A stream without a valid completeness marker, or any exception, means the zone is incomplete and must not be reconciled. |
| Untrusted provider packages | Providers loaded through entry points with an unsupported `api_version` major are refused and logged; a provider that fails to load does not stop the others. Entry-point providers run with the worker's privileges, so install only trusted packages. |
| TSIG and AXFR exposure | Use a dedicated key limited to the required zones. Address-only transfer ACLs expose data to anyone who can spoof or share that address. Windows DNS has no TSIG: use a dedicated collector address with IPsec, or the offline exporter. |

## Output safety notes

* **XSS.** Record values (TXT, CAA, comments) are attacker-controllable text. Templates must rely on Django
  auto-escaping and never call `mark_safe` on DNS data; graph labels are set as text, not HTML. Provider error messages
  that quote untrusted text pass through a sanitizer that replaces control characters.
* **CSV and formula injection.** The CSV importer keeps cells such as `=1+1` or `@SUM(1)` as plain data and never
  evaluates them. Exports must prefix cells that start with `=`, `+`, `-` or `@` with `'`; this applies to the plugin's
  CSV exports (a later phase) and should be mentioned to users of NetBox's own export templates.
* **Terminal escapes in logs.** Provider error messages are sanitized; the sync layer (a later phase) must escape control characters in any log line that contains record data.

## Operator checklist

1. Set the target allow-list to the addresses of your DNS servers only. Leave it empty until sources are configured.
2. Keep TSIG secrets in the environment or in files with mode 0600 outside the repository and outside web roots.
3. Give the transfer key access only to the zones the plugin should read.
4. Run workers in a management network and allow only the required DNS ports (53/TCP for AXFR) towards DNS servers.
5. Do not import files from untrusted sources into a production NetBox without reviewing the source.

## Reporting vulnerabilities

See `SECURITY.md` in the repository.
