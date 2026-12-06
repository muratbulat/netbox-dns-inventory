# Configuration

Enable the plugin in NetBox's `configuration.py`:

```python
PLUGINS = ["netbox_dns_inventory"]

PLUGINS_CONFIG = {
    "netbox_dns_inventory": {
        "global_search": True,
    },
}
```

Compatible with NetBox 4.7.0 to 4.7.99. The plugin requires PostgreSQL with the `pg_trgm` extension available; the first
migration runs `CREATE EXTENSION IF NOT EXISTS pg_trgm`, which needs a database role that is allowed to create
extensions (or the extension created beforehand by an administrator).

## Settings

| Setting | Default | Description |
| --- | --- | --- |
| `global_search` | `True` | Index DNS sources, views, zones, record sets and records in NetBox global search. Set to `False` to register no search indexes, for example if record data must not appear in search results. Takes effect after a restart. |

## Secrets

The plugin never stores a secret in the database or returns one through an interface. A DNS source holds only a
reference in `secret_ref`:

- `env:NAME` reads the environment variable `NAME` of the NetBox process.
- `file:/absolute/path` reads a file, for example one mounted by a container runtime.

## Permissions

Standard NetBox object permissions apply, one set per model (`view`, `add`, `change`, `delete`). Inventory models only
need `view`, because no interface writes them. Grant `view` on the record models carefully: records can reveal
internal host names and addresses.
