# Compatibility

| Plugin version | Minimum NetBox | Maximum NetBox | Python | PostgreSQL |
| --- | --- | --- | --- | --- |
| 1.0.0-rc1 (`1.0.0rc1`) | 4.7.0 | 4.7.99 | ≥ 3.12 | ≥ 15 |

Tested in CI against the latest NetBox 4.7.x release (NetBox `main` is tested but allowed to fail)
with PostgreSQL 15 and 17. NetBox 4.7.6 is the version used in the development lab. The plugin
refuses to load on a NetBox version outside the range above.

Release-candidate checks (2026-12-06, commit f20a45d of the development branch) were run outside the lab on a
throwaway NetBox v4.7.6 (Python 3.12, PostgreSQL 17, Redis 7 in containers): clean install from the wheel, upgrade from
the 0002-migration build on a populated database, and migration reversal. Details are in
[Upgrading](docs/upgrading.md#verified-upgrade-and-rollback-paths). PostgreSQL 15 is covered by the CI matrix only.

## Upgrading

1. Read the NetBox and plugin release notes for breaking changes.
2. Test the upgrade on a non-production instance first.
3. Back up the database.
4. Run `manage.py migrate`, `manage.py collectstatic --no-input` and `manage.py compilemessages`, then restart NetBox
   and its workers.

See `docs/upgrading.md` for migrations, breaking changes and rollback notes.

## Optional components

| Component | Version | Needed for |
| --- | --- | --- |
| `pypsrp` (extra `windows`) | 0.9.1 to 0.9.x | the Windows DNS provider |
| Windows Server DNS | 2016 or later (zone scopes); 2019 assumed | the Windows DNS provider (not yet validated on a real server) |
| GNU gettext | any | `compilemessages` (Turkish) and the translation checks in CI |
