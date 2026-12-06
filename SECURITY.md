# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately to the maintainers using GitHub's
"Report a vulnerability" (private security advisory) feature of this repository. Do not open a public issue.

Include the affected version, a description, reproduction steps with **synthetic data only**
(`example.com`, `192.0.2.0/24`, `2001:db8::/32`), and the impact.

## Design principles

- The plugin is read-only towards DNS servers. No provider contains a code path that writes to a DNS server.
- Outbound connections are allowed only to targets in an explicit allow-list (deny by default).
- Credentials are never returned by the API, written to logs or recorded in the change log.

The threat model is maintained in `docs/security.md`.
