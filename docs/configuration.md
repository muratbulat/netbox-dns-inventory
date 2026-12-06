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
| `secret_env_prefix` | `"DNSINV_"` | `env:NAME` secret references may only read variables whose name starts with this prefix. An empty value denies all `env:` references. |
| `secret_dirs` | `[]` | Directories that `file:/path` secret references may point into (resolved with `realpath`; the file must lie inside). An empty list denies all `file:` references. |
| `allowed_ports` | `None` | Destination ports providers may connect to. `None` means each provider's own default (AXFR: 53). |
| `allowed_target_suffixes` | `[]` | Domain suffixes (for example `internal.example`) whose host names may be resolved and matched against CIDR entries of the target allow-list. Host names that are neither listed nor under a suffix are denied without being resolved. |

## Secrets

The plugin never stores a secret in the database or returns one through an interface. A DNS source holds only a
reference in `secret_ref`:

- `env:NAME` reads the environment variable `NAME` of the NetBox process.
- `file:/absolute/path` reads a file, for example one mounted by a container runtime.

Both forms are restricted and deny by default ([ADR-0008](adr/0008-secret-reference-restrictions.md)): the variable
name must start with `secret_env_prefix` and the file must lie inside one of `secret_dirs`. A reference outside the
policy is rejected when a source is saved, and again when it is resolved. Use a dedicated prefix such as `DNSINV_` and
a dedicated directory such as `/etc/netbox-dns-inventory/secrets` that is readable only by the NetBox service user.

A provider with several secret fields (for example a TSIG secret and an API token) reads them from one reference whose
value is a JSON object mapping field names to values, such as `{"tsig_secret": "..."}`; providers with one secret
field keep using the raw value.

## Permissions

Standard NetBox object permissions apply, one set per model (`view`, `add`, `change`, `delete`). Inventory models only
need `view`, because no interface writes them. Grant `view` on the record models carefully: records can reveal
internal host names and addresses.
