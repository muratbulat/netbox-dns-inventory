# Compatibility

| Plugin version | Minimum NetBox | Maximum NetBox | Python | PostgreSQL |
| --- | --- | --- | --- | --- |
| 1.0.0 | 4.7.0 | 4.7.99 | ≥ 3.12 | ≥ 15 |

Tested in CI against the two most recent stable NetBox releases in the range, **4.7.7** (PostgreSQL 15 and 17) and
**4.7.6** (PostgreSQL 17); NetBox `main` is tested but allowed to fail. The release workflow runs the same matrix on
the exact wheel it publishes. NetBox 4.7.6 is the version used in the development lab. Older 4.7.x releases are in the
declared range but not tested in CI. The plugin refuses to load on a NetBox version outside the range above.

The package dependencies (`dnspython[idna]`, `pypsrp` and their dependencies) resolve together with the pinned
requirements of NetBox 4.7.6 and 4.7.7 without conflicts (the only shared package, `requests`, is satisfied by
NetBox's pin).

Upgrade and rollback checks (2026-12-06, commit f20a45d of the development branch) were run outside the lab on a
throwaway NetBox v4.7.6 (Python 3.12, PostgreSQL 17, Redis 7 in containers): clean install from the wheel, upgrade from
the 0002-migration build on a populated database, and migration reversal. Details are in
[Upgrading](docs/upgrading.md#verified-upgrade-and-rollback-paths). PostgreSQL 15 is covered by the CI matrix only.

## Upgrading

1. Read the NetBox and plugin release notes for breaking changes.
2. Test the upgrade on a non-production instance first.
3. Back up the database.
4. `pip install --upgrade "netbox-dns-inventory==<version>"`, then `manage.py migrate` and
   `manage.py collectstatic --no-input`, then restart NetBox and its workers.

See `docs/upgrading.md` for migrations, breaking changes and rollback notes.

## Dependencies and external components

| Component | Version | Needed for |
| --- | --- | --- |
| `dnspython[idna]` (installed with the package) | 2.9 to 2.x | AXFR, file import, name handling |
| `pypsrp` (installed with the package) | 0.9.1 to 0.9.x | the Windows DNS provider (WinRM/PSRP; works from Linux NetBox hosts) |
| System Kerberos libraries and `pyspnego[kerberos]` | distribution packages | only Kerberos authentication of the Windows DNS provider |
| Windows Server DNS | 2016 or later (zone scopes) | the Windows DNS provider (not yet validated on a real server) |
| GNU gettext | any | only for development: the translation checks and recompiling `django.mo` (the compiled Turkish catalog is shipped) |
