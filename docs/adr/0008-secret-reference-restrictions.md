# 0008. Secret reference restrictions

- Status: Accepted
- Date: 2026-12-06

## Context
A source stores `secret_ref` (`env:NAME` or `file:/path`). Anyone who may create or edit a source can point it at any
environment variable of the NetBox process (for example the Django secret key or database password) or at any file the
service user can read, and the resolution errors reveal whether a variable or file exists and how large it is. A
provider can also declare several secret fields although a source has one reference.

## Decision
- **Deny by default.** `env:` references must name a variable that starts with `secret_env_prefix` (default
  `DNSINV_`; an empty prefix denies all). `file:` references must resolve (`realpath`, so every symbolic link in the
  path is followed) to a path inside one of `secret_dirs` (default empty, so file references are denied).
- **One policy, two enforcement points.** The same function (`providers.secrets.reference_permitted`) is used by the
  model validator (`SecretRefValidator`, serialized as a plain `RegexValidator`, so no migration is needed) and by
  `resolve_secret_ref`/`resolve_secret_fields`. Settings are read with `get_plugin_config` in the NetBox layer; the
  pure-Python provider layer receives them as arguments and defaults to deny.
- **One generic error.** Every resolution failure raises `ConfigError("the secret reference could not be resolved")`.
  The reason (missing variable, not permitted, size, encoding) is logged at debug level on the server, never with a
  value.
- **File hygiene.** Files are opened with `O_NOFOLLOW` (final component only), `O_CLOEXEC` and `O_NONBLOCK` (a FIFO
  cannot block a worker); only regular files up to 64 KiB are read.
- **Structured secrets.** A provider that declares more than one secret field reads them from the single reference:
  the value is a JSON object mapping field name to string value. A provider with one field keeps the raw value. Unknown
  fields and non-string values are refused with the generic error. `resolve_secret_fields` implements this.
- Configuration keys that look like credentials are rejected in `config` (extended list, bounded depth, base64 key
  material under key-like names).

## Consequences
- Operators must name secret variables with the prefix and mount secret files into a dedicated directory.
- Existing references that do not follow the policy stop validating and resolving; this is intended.
- Users cannot use the plugin to probe the process environment or the file system.
- The check of a path is not atomic with the open (TOCTOU); secret directories must be writable only by root.

## Alternatives considered
- Allow any variable and rely on permissions: lets any source editor read database credentials.
- A separate secret store: planned later (encrypted storage), this ADR covers references only.
- Several references per source: more UI and API surface; one JSON object is enough for the known providers.
