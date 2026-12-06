# AXFR provider

Key: `axfr`. Capabilities: `RECORD_ENUMERATION`, `FULL_SNAPSHOT`, `SERIAL`.

The provider transfers zones with AXFR (dnspython `dns.xfr.make_query` and `dns.query.inbound_xfr`) over TCP and reads
the SOA serial with a TSIG-signed SOA query over TCP. It is strictly read-only: there is no UPDATE or NOTIFY code
path. AXFR cannot list zones, so the zones to read are configured and `ZONE_ENUMERATION` is not declared.

## Configuration

| Key | Required | Description |
| --- | --- | --- |
| `servers` | yes | list of `{host, port}` (`port` defaults to 53); tried in order |
| `zones` | yes | list of zone names |
| `view` | no | name of the view the data belongs to (default `default`) |
| `tsig_key_name` | no | TSIG key name, for example `transfer-key.example.test.` |
| `tsig_algorithm` | no | `hmac-sha256` (default), `hmac-sha1`, `hmac-sha224`, `hmac-sha384`, `hmac-sha512` |
| `tsig_secret` | with a key name | base64 secret, passed as a secret (see `env:` and `file:` references) |

Every server is checked against the [target allow-list](index.md#target-allow-list) and the transfer connects to the
pinned address. If a server fails with a temporary error, the next server is tried. A refusal or an authentication
failure is reported in preference to a timeout when all servers fail. A target that is not allowed stops the run.

Error mapping: REFUSED and NOTAUTH answers become `ProviderPermissionError`; a bad TSIG key or signature becomes
`AuthError`; timeouts and connection errors become `TransientError`; other failures become `ZoneError`.

## Views

BIND selects a view by the key that signs the request. Create one source per view, each with its own key and `view`
name. The same zone name can then have different content in different views.

## Server setup

Use a dedicated key that is allowed to transfer only the zones the plugin needs, and prefer TSIG over address-only
ACLs. The following examples use reserved names; generate your own secret (for example with
`tsig-keygen -a hmac-sha256 transfer-key.example.test.` or `keymgr -t`) and never commit it.

### BIND 9

```text
key "transfer-key.example.test." {
    algorithm hmac-sha256;
    secret "<base64 secret generated for this key>";
};

zone "example.test" {
    type primary;
    file "example.test.zone";
    allow-transfer { key "transfer-key.example.test."; };
};
```

With views, put the key in the `match-clients` of the view that should be served and keep `allow-transfer` per zone:

```text
view "internal" {
    match-clients { key "transfer-key.example.test."; };
    zone "example.test" { type primary; file "internal/example.test.zone";
                          allow-transfer { key "transfer-key.example.test."; }; };
};
```

### Knot DNS

```yaml
key:
  - id: transfer-key.example.test.
    algorithm: hmac-sha256
    secret: <base64 secret generated for this key>

acl:
  - id: plugin-transfer
    key: transfer-key.example.test.
    action: transfer

zone:
  - domain: example.net
    acl: plugin-transfer
```

### NSD

```text
key:
    name: "transfer-key.example.test."
    algorithm: hmac-sha256
    secret: "<base64 secret generated for this key>"

zone:
    name: "example.net"
    zonefile: "example.net.zone"
    provide-xfr: 198.51.100.10 transfer-key.example.test.
```

`198.51.100.10` stands for the address of the NetBox worker as the DNS server sees it. The plugin's own allow-list is a separate setting: it names the DNS servers that workers may contact.

## Windows DNS

Windows DNS does not support TSIG. Do not expose zone transfers to a broad address range. Use a dedicated collector
address together with IPsec, or use the offline exporter and the [file import](file-import.md) provider.

## Limits and caveats

* The transfer is applied to a bounded zone: `max_records_per_zone` and `max_bytes_per_zone` are checked for every
  rdataset before it is stored and abort the transfer with `LimitExceeded`; the transport receives both limits.
  `max_seconds_per_zone` is the total transfer lifetime. A server that only sends empty messages is bounded by the
  lifetime alone.
* Sightings carry a stable server identity, the first entry of `servers` exactly as configured (`host:port`). If that
  server is down and another answers, the records keep the same identity; the server that answered is in the
  `ZoneComplete.meta["answered_by"]` value and in the log.
* Only port 53 is allowed unless the `allowed_ports` setting says otherwise.
* `test_connection` reports a generic failure and no error class, so it cannot be used to scan hosts or ports; the
  class is logged on the worker.
* `zone_serial` sends a signed SOA query when a key is configured and otherwise an unsigned one. Servers that restrict
  SOA queries by key reject an unsigned query.
* Some servers do not maintain serial numbers reliably, so the core also refreshes zones periodically even when the
  serial is unchanged.
