# Compatibility

| Plugin version | Minimum NetBox | Maximum NetBox | Python | PostgreSQL |
| --- | --- | --- | --- | --- |
| 0.1.x (unreleased) | 4.7.0 | 4.7.99 | ≥ 3.12 | ≥ 15 |

Tested in CI against the latest NetBox 4.7.x release (NetBox `main` is tested but allowed to fail)
with PostgreSQL 15 and 17.

## Upgrading

1. Read the NetBox and plugin release notes for breaking changes.
2. Test the upgrade on a non-production instance first.
3. Back up the database.
4. Run `manage.py migrate` and `manage.py collectstatic --no-input`, then restart NetBox and its workers.
