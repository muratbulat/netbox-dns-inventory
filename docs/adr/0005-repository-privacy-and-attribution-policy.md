# 0005. Repository privacy and attribution policy

- Status: Accepted
- Date: 2026-12-06

## Context
The plugin is developed against real environments, but the repository must never reveal any organisation's
hostnames, domains, addresses, accounts or credentials.

## Decision
- Code, tests, fixtures, docs and screenshots use only documentation-reserved data: `example.com`, `example.net`,
  `example.org`, `*.test`, `*.internal.example`, `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`,
  `2001:db8::/32`, and synthetic hosts in `10.0.0.0/8` / `172.16.0.0/12`.
- gitleaks runs in pre-commit and in CI on the full history. Developers may add local, untracked rule files for
  organisation-specific patterns.
- Commit messages, pull requests, code and docs carry no tool or AI attribution lines; a `commit-msg` hook and a
  CI check enforce this. Commits use the developer's own identity and Conventional Commits.
- Generated datasets, zone exports and screenshots of real data are never committed (`.gitignore` covers
  `exports/` and similar paths).

## Consequences
- Bug reports must be reproduced with synthetic data before filing.
- Occasional false positives from the scanners must be fixed by changing the data, not by weakening the rules.

## Alternatives considered
- Allow-listing real data in a private repository: one accidental visibility change would expose it.
