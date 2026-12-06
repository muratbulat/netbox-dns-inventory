# File import provider

Key: `file_import`. Capabilities: `OFFLINE_IMPORT`, `RECORD_ENUMERATION`, `FULL_SNAPSHOT`, `VIEWS`, `ZONE_SCOPES`.

The provider reads data that is already on hand: a zone file, a document in the [plugin JSON format](json-schema-v1.md)
or a CSV file. It makes no network connections. It does not declare `SERIAL`, so `zone_serial` returns `None`; the
zone serial that the file contains (SOA or JSON `serial`) is reported in `ZoneComplete`.

The input is untrusted. Parsing happens in the worker, never in the web process.

## Configuration

| Key | Description |
| --- | --- |
| `format` | `zone`, `json` or `csv` (required) |
| `path` | absolute path of the file (see below); alternatively the caller passes the content as a payload |
| `origin` | zone origin for zone files that have no `$ORIGIN` |
| `view` | view name for zone files and for CSV rows without a `view` column (default `default`) |
| `zone` | default zone name for CSV rows without a `zone` column |
| `server` | server name recorded on the records of zone files and CSV rows |

Exactly one of a payload and `path` must be given. Path imports are disabled unless the caller configures import
directories (`import_roots`); the path is resolved (symbolic links followed) and must lie inside one of them, and the
file itself must not be a symbolic link. Users who can create sources could otherwise read arbitrary files of the
worker host. Uploads are passed as a payload.

## Zone files

Parsed with dnspython (`dns.zone.from_text`, `relativize=False`).

* `$INCLUDE` is disabled: the allowed directives are `$ORIGIN`, `$TTL` and `$GENERATE`, and a `$INCLUDE` is reported
  as an error. No file is ever opened by the parser.
* The record limit is enforced while parsing: a hook on the dnspython transaction counts every stored rdataset and
  aborts at `max_records_per_zone`, whatever the `$GENERATE` spelling (quoted, parenthesized, multi-line, commented),
  so a range such as `1-4000000000` stops after the limit instead of expanding. A wall-clock deadline
  (`max_seconds_per_zone`) is checked as well, also for `list_views` and `list_zones`.
* The file size is checked against `max_bytes_per_zone` before parsing. Imports default to **32 MiB** (pass `Limits` to
  change it); lines longer than 64 KiB and files with more
  than `4 * max_records_per_zone + 10000` lines are refused. The record count is limited too.
* The content must be valid UTF-8 without NUL characters. A leading byte order mark is accepted.
* The zone name comes from `origin` or `$ORIGIN`. SOA and NS records are not required.

Error messages carry a short, sanitized excerpt of the parser message and never the file content.

Record types in JSON and CSV may be mnemonics, `TYPEnnn` or the pseudo-types `WINS` and `WINS-R` (also written
`WINSR`) that the Windows exporter emits. Zone names are canonicalized (`example.test`, `Example.Test.` and
`example.test.` are one zone); every owner name must be at or below its zone. TTLs above 2147483647 are replaced by 0
(RFC 2181 section 8) by the core guard.

## CSV

A header row is required. Columns: `name,type,ttl,data` and optionally `view,zone,scope,server`. Unknown or duplicate
columns, a wrong number of cells, an empty required cell, an unknown record type or a TTL outside 0 to 2147483647
are errors. The number of data rows is limited by `max_records_per_zone`. Cells are kept verbatim as data, so values
that start with `=`, `+`, `-` or `@` are never interpreted; escaping for spreadsheets is a concern of exports (see
[Security](../security.md)).

## JSON

See [Plugin JSON schema v1](json-schema-v1.md). The document is validated completely before any record is accepted.
Unknown schema versions, unknown properties, non-finite numbers (`NaN`, `Infinity`) and excessive nesting are
rejected. Zones with the same name but different `scope` are separate zones (Windows zone scopes).

## Errors

Content problems raise `ZoneError`, size and count problems `LimitExceeded`, configuration problems `ConfigError`.
`test_connection` returns a generic failure message without details; the class is logged on the worker.

Residual risk: `json.loads` and the dnspython tokenizer cannot be interrupted, so a hostile file can still use CPU
up to the byte cap (32 MiB by default) before the deadline is checked.
