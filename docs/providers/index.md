# Providers

A provider reads DNS data from one kind of source and yields it as a stream of raw records. Providers are pure
Python on dnspython (the package `netbox_dns_inventory.providers` has no Django or NetBox imports), they never touch
the database, and they never write to a DNS server. The core normalizes and reconciles what they return.

| Provider | Key | Capabilities | Use |
| --- | --- | --- | --- |
| [AXFR](axfr.md) | `axfr` | `RECORD_ENUMERATION`, `FULL_SNAPSHOT`, `SERIAL` | BIND, Knot, NSD and other servers that allow zone transfers |
| [Windows DNS](windows-dns.md) | `windows_dns` | `ZONE_ENUMERATION`, `RECORD_ENUMERATION`, `FULL_SNAPSHOT`, `SERIAL`, `ZONE_SCOPES` | Windows Server DNS over WinRM and a JEA endpoint (optional extra `windows`; not yet tested on a real server) |
| [File import](file-import.md) | `file_import` | `OFFLINE_IMPORT`, `RECORD_ENUMERATION`, `FULL_SNAPSHOT`, `VIEWS`, `ZONE_SCOPES` | Zone files, [plugin JSON](json-schema-v1.md), CSV |

## Interface

```python
class BaseProvider(abc.ABC):
    key: ClassVar[str]
    capabilities: ClassVar[Capability]
    secret_fields: ClassVar[tuple[str, ...]] = ()
    api_version: ClassVar[int] = 1

    def validate_config(self) -> list[str]: ...
    def test_connection(self) -> ConnectionResult: ...
    def list_views(self) -> Sequence[ViewRef]: ...  # default: one view named "default"
    def list_zones(self, view) -> Sequence[ZoneRef]: ...
    def zone_serial(self, view, zone) -> int | None: ...  # None unless the SERIAL capability is declared
    def fetch_zone(self, view, zone) -> Iterator[RawRecord | ZoneComplete]: ...
```

A provider is constructed with its configuration, its secrets (a mapping of name to `Secret` or string), `Limits`,
an optional logger and a `TargetPolicy`. Settings always come from the caller.

**Operator settings (additive keyword).** A provider that needs operator settings (for example the Windows provider's
`allow_insecure_winrm` and `ca_dirs`) can declare an optional keyword argument `operator: Mapping[str, Any] | None =
None` on `__init__` and on `check_source_config`. The plugin passes it only to providers that declare it (or accept
`**kwargs`); it inspects the signature once per class. Providers written against the signature above keep working
unchanged, and `api_version` stays 1 because the keyword is additive. `BaseProvider` already stores it as
`self.operator`.

`RawRecord(owner, rrtype, ttl, rdata_text, scope=None, server=None, meta={})` carries one record as text.
Providers do not normalize: the core does that for every vendor in the same way
(see [Normalization library](../normalization.md)). Provider-specific fields belong in `meta`.

**Checking a source.** When a DNS source is saved (form, REST API or bulk import), the plugin calls the classmethod
`check_source_config(config, *, secret_supplied, import_roots=())` (plus `operator=` for providers that declare it) and refuses the source if it returns problems. The
default builds the provider with a placeholder for each declared secret field when the source has a secret reference
(the real secret is never resolved) and returns `validate_config()`. A provider whose configuration depends on
run-time inputs overrides it; `file_import` expects an uploaded file at run time when its configuration has no `path`.

## Capabilities

Capability flags are declared honestly: a flag is set only when the implementation backs it, and the shared
contract test suite checks this.

| Flag | Meaning |
| --- | --- |
| `ZONE_ENUMERATION` | the provider can list the zones of the remote system itself (AXFR cannot, so it uses a configured list) |
| `RECORD_ENUMERATION` | authoritative full zone content |
| `POINT_QUERY` | resolver-style lookups only (observations) |
| `FULL_SNAPSHOT` | every fetch is a complete snapshot of the zone |
| `INCREMENTAL` | IXFR or API deltas (no provider implements this yet) |
| `SERIAL` | a cheap "has it changed?" check through `zone_serial` |
| `VIEWS` | the source distinguishes views |
| `ZONE_SCOPES` | the source distinguishes zone scopes (Windows DNS) |
| `OFFLINE_IMPORT` | data comes from a file, not a live server |

## Completeness marker

`fetch_zone` must end with exactly one `ZoneComplete(serial, count)`, where `count` is the number of records
yielded. A stream that ends without it, has a wrong count, continues after it, raises an exception or exceeds a limit
is incomplete and must never be reconciled. The core enforces this with `guarded_fetch(provider, view, zone, limits)`;
providers are not trusted to do it. Callers treat any exception from the guarded stream as "incomplete, do not
reconcile".

## Limits

`Limits` are enforced by `guarded_fetch` and, where possible, earlier by the provider itself.

| Limit | Default | Applies to |
| --- | --- | --- |
| `max_records_per_zone` | 1,000,000 | records per zone; rows of a CSV; `$GENERATE` expansion |
| `max_bytes_per_zone` | 128 MiB | approximate size of owner, type and rdata text; the size of an import file |
| `max_seconds_per_zone` | 300 s | wall time of one zone fetch; the lifetime of an AXFR |
| `timeout` | 10 s | each network request |

An AXFR is received by dnspython as a whole before the provider can look at it, so the record and byte limits are
checked after the transfer, while the time limit stops it during the transfer. Keep `max_seconds_per_zone` modest and
limit transfers to servers you control.

## Errors

All errors derive from `ProviderError`. Messages never contain secret values.

| Error | Meaning |
| --- | --- |
| `ConfigError` | invalid configuration |
| `AuthError` | authentication failed (for example a bad TSIG key or signature) |
| `ProviderPermissionError` | the server refused the request (REFUSED, NOTAUTH) |
| `TransientError` | temporary failure such as a timeout; may be retried |
| `ZoneError` | one zone failed (malformed data, broken stream); other zones can continue |
| `LimitExceeded` | a configured limit was exceeded |
| `TargetNotAllowed` | the target is not in the allow-list |

## Target allow-list

Every network target passes `TargetPolicy.resolve_and_check(host, port)` before any connection. The list is empty by
default, which denies everything. Entries are host names, exact IPs or CIDRs:

* A CIDR or IP entry allows addresses inside it. Only an explicit IP or CIDR entry can allow loopback, link-local,
  multicast or unspecified addresses.
* A host name entry allows that exact name. The host is resolved once, every resolved address is checked, and the
  provider connects to the returned addresses (pinning). It never resolves the name again, so DNS rebinding cannot
  redirect the connection.
* Ports are deny-by-default. Each provider exposes `DEFAULT_PORTS` (AXFR: `{53}`, Windows DNS: `{5986, 5985}`) and passes them to the check;
  the setting `allowed_ports` replaces them.
* A host name is resolved only if it is on the host allow-list or under an `allowed_target_suffixes` entry;
  otherwise it is denied without a lookup.
* Also denied unless an explicit IP or CIDR entry allows them: 0.0.0.0/8, 100.64.0.0/10, reserved and site-local
  ranges, NAT64 (64:ff9b::/96), 6to4 (2002::/16), Teredo (2001::/32) and the cloud metadata addresses.
* A denied target raises `TargetNotAllowed` with a generic message, before any socket is opened.

See [Security](../security.md).

## Secrets

Secrets are never part of the configuration. A source stores a reference, resolved by `resolve_secret_ref`:

* `env:NAME` reads the environment variable `NAME`; the name must start with the configured prefix (default `DNSINV_`).
* `file:/absolute/path` reads a regular file inside a configured secret directory (final component not a symbolic
  link, at most 64 KiB, trailing newline removed). A world-readable file produces a warning.
* Without `secret_dirs`, `file:` references are denied. Every failure raises the same generic `ConfigError`.
* `resolve_secret_fields(ref, provider.secret_fields)` maps one reference onto the provider's secret fields: a single
  field takes the raw value, several fields need a JSON object `{field: value}`.

The result is a `Secret`; its `repr` and `str` are `***`. Providers scrub known secret values from error messages and
from their log output.

## Discovery and third-party providers

Built-in providers are always available. Other packages register providers through the entry point group
`netbox_dns_inventory.providers`:

```toml
[project.entry-points."netbox_dns_inventory.providers"]
bluecat = "my_package.bluecat:BluecatProvider"
```

A provider whose `api_version` major differs from the supported one (currently 1) is refused with a log message; it
does not stop the other providers from loading. Use `available_providers()` and `get_provider(key)`.

## Testing a provider

`netbox_dns_inventory.providers.testing.MockProvider` is an in-memory provider with fault injection (missing marker,
wrong count, exceptions mid-stream). The repository's `tests/unit/providers/contract.py` is a reusable contract
suite (capabilities match the implementation, the stream ends with a correct marker, secrets never appear in
`repr`, logs or errors, no write operations). Subclass `ProviderContract` and provide a `case` fixture.
