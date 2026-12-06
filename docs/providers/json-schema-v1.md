# Plugin JSON schema v1

The plugin's own interchange format: the offline exporter (a later phase) produces it and the
[file import provider](file-import.md) reads it. It carries views, Windows zone scopes and record timestamps.

Identifier: `netbox-dns-inventory/v1`. The machine-readable JSON Schema (draft 2020-12) is
`netbox_dns_inventory/providers/schemas/plugin-json-v1.schema.json` (also available through
`netbox_dns_inventory.providers.plugin_json.load_schema()`). The Python validator
`validate_plugin_json(document)` is the authoritative implementation; it needs no extra dependencies and reports
errors with a path.

## Shape

```json
{
  "schema": "netbox-dns-inventory/v1",
  "generated": "2026-12-06T10:00:00+00:00",
  "source": {"server": "dns1.internal.example", "provider": "windows_dns"},
  "views": [
    {
      "name": "default",
      "zones": [
        {
          "name": "example.test.",
          "serial": 2026120601,
          "kind": "primary",
          "scope": null,
          "dynamic_update": true,
          "records": [
            {
              "name": "www.example.test.",
              "type": "A",
              "ttl": 300,
              "data": "192.0.2.10",
              "timestamp": "2026-12-05T08:00:00+00:00",
              "meta": {"static": false}
            }
          ]
        },
        {
          "name": "example.test.",
          "serial": 7,
          "kind": "primary",
          "scope": "branch-a",
          "dynamic_update": null,
          "records": [
            {"name": "www.example.test.", "type": "A", "ttl": 60, "data": "192.0.2.77"}
          ]
        }
      ]
    }
  ]
}
```

## Fields

| Path | Type | Required | Notes |
| --- | --- | --- | --- |
| `schema` | string | yes | must be exactly `netbox-dns-inventory/v1`; other versions are rejected |
| `generated` | string | yes | ISO 8601 timestamp |
| `source.server` | string | yes | server the export came from; recorded as `RawRecord.server` |
| `source.provider` | string | yes | provider that produced it |
| `views[].name` | string | yes | view name, 1 to 255 characters |
| `views[].zones[]` | array | yes | |
| `zone.name` | string | yes | zone name, up to 1024 characters |
| `zone.serial` | integer or null | no | 0 to 4294967295 |
| `zone.kind` | string or null | no | for example `primary`, `secondary`, `stub`, `forwarder` |
| `zone.scope` | string or null | no | Windows zone scope; zones with the same name and different scopes are distinct |
| `zone.dynamic_update` | boolean or null | no | |
| `zone.meta` | object | no | provider metadata about the zone, e.g. Windows `is_ds_integrated`, `replication_scope`, `is_reverse` (same depth limit as record `meta`) |
| `zone.records[]` | array | yes | |
| `record.name` | string | yes | owner name, not empty, up to 1024 characters |
| `record.type` | string | yes | a DNS record type mnemonic (or `TYPEnnn`); case-insensitive, stored upper-case |
| `record.ttl` | integer | yes | 0 to 2147483647 |
| `record.data` | string | yes | RDATA in presentation format, 1 to 65535 characters |
| `record.timestamp` | string or null | no | ISO 8601; kept in `RawRecord.meta["timestamp"]` |
| `record.meta` | object | no | free-form, nested at most 8 levels; merged into `RawRecord.meta` |

Unknown properties are rejected. Additions require a new schema version. Booleans are not accepted where integers are
expected. Strings must not contain NUL characters. The total number of records is limited by
`max_records_per_zone` of the provider limits.

## Errors

Validation reports at most 20 errors, each with its path, for example
`views[0].zones[1].records[0].ttl: must be an integer between 0 and 2147483647`. An unknown schema version reports
`schema: unsupported schema version 'netbox-dns-inventory/v2'; this plugin reads 'netbox-dns-inventory/v1'`.
