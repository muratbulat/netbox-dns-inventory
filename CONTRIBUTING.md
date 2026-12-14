# Contributing

## Ground rules

- **Synthetic data only.** Code, tests, fixtures, docs, issues and screenshots may contain only
  documentation-reserved names and addresses: `example.com`, `example.net`, `example.org`, `*.test`,
  `*.internal.example`, `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`
  (synthetic hosts in `10.0.0.0/8` and `172.16.0.0/12` are allowed for private-space tests).
  Never paste real zone exports, hostnames, IP addresses, usernames or credentials.
- The plugin is **read-only** towards DNS servers. Changes that add a write path to a DNS server are not accepted.
- Use only documented NetBox plugin APIs. No NetBox core modifications or monkey patches.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`,
  `test:`, `refactor:`, `chore:`, `ci:`).
- Every feature ships with tests, English docs, Turkish translations, permissions, API and a changelog entry.

## Development setup

1. Install NetBox 4.7 for development (see the NetBox docs, *Getting Started* for developers).
2. Install this plugin in NetBox's virtual environment in editable mode: `pip install -e .`
3. Add `netbox_dns_inventory` to `PLUGINS` in `configuration.py`, then `manage.py migrate`.
4. Create a tooling environment and install the hooks:

   ```bash
   uv venv .venv && uv pip install -p .venv -e '.[dev,docs]' --no-deps && uv pip install -p .venv ruff mypy pre-commit coverage bandit pip-audit
   pre-commit install
   ```

   The hooks need the [gitleaks](https://github.com/gitleaks/gitleaks) binary on `PATH`.

## Checks

```bash
ruff check . && ruff format --check .
mypy
cd /opt/netbox/netbox && python manage.py test netbox_dns_inventory --keepdb
mkdocs build --strict
make i18n openapi          # translation gate and OpenAPI schema (see below)
make release-checks        # lint, types, translations, wheel/sdist, manifest, docs
```

- **Translations**: every new user-facing string needs `gettext_lazy` and an entry in
  `netbox_dns_inventory/locale/tr/LC_MESSAGES/django.po` (no empty or fuzzy entries). The test
  `netbox_dns_inventory.tests.test_i18n` fails when a string is missing; it needs GNU gettext (`apt-get install gettext`).
  Terminology: `docs/i18n.md`.
- **OpenAPI**: `manage.py spectacular --validate` must pass, and `netbox_dns_inventory.tests.test_openapi` fails on any
  schema warning of the plugin's endpoints. Fix them with the documented drf-spectacular decorators
  (`extend_schema`, `extend_schema_field`).

## Pull requests

- One topic per pull request, with tests and documentation.
- CI must be green (lint, types, tests, migrations check, docs build, gitleaks, bandit, pip-audit).
- Do not include generated datasets, zone exports or screenshots of real data.

## Branches

This repository has two branches: `dev` for development and `main` for stable code and releases. Make changes on `dev` and open pull requests from a fork against `dev`, not `main`.
