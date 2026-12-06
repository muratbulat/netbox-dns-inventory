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

## Generating a TSIG key

A TSIG key is a name, an algorithm and a shared secret known to the DNS server and to NetBox. Use one key per
purpose (for example one for this plugin) and name it with a reserved example such as `transfer-key.example.test.`
in documentation only.

| Server | Command | Notes |
| --- | --- | --- |
| BIND 9 | `tsig-keygen -a hmac-sha256 transfer-key.example.test.` | Prints a ready `key` statement for `named.conf`. |
| Knot DNS | `keymgr -t transfer-key.example.test. hmac-sha256` | Prints a `key:` section for `knot.conf`. |
| NSD | `openssl rand -base64 32`, then write the `key:` section by hand | NSD has no key generator; the secret is base64 of random bytes (32 bytes for HMAC-SHA256). |
| Any | `openssl rand -base64 32` | Works for every server that accepts a base64 secret. |

Put the secret into an environment variable or a file that the NetBox services can read and reference it from the source
(`secret_ref`, for example `env:DNSINV_TRANSFER_KEY`; see [Secrets](index.md#secrets)). The key **name** and the
algorithm go into the source configuration (`tsig_key_name`, `tsig_algorithm`); the secret never does. Never commit a
secret, paste it into tickets or reuse it for other purposes. To rotate a key, add the new key on the server, change the
secret and key name of the source, run a dry run, then remove the old key.

HMAC-SHA1 is accepted for old servers but weak; prefer `hmac-sha256` or better.

## Allow-listing

Two separate allow-lists apply and both must permit the transfer:

1. **On the DNS server**: `allow-transfer` (BIND), the `acl:` of the zone (Knot) or `provide-xfr` (NSD) names the key
   and, where the server supports it, the address of the NetBox worker. Prefer key-based rules to address-only rules.
2. **In NetBox**: the server's host name or address must be in `allowed_targets` (and port 53 is the default allowed
   port; `allowed_ports` changes it). A target outside the list is refused before a socket is opened
   ([target allow-list](index.md#target-allow-list)).

## Windows DNS

Windows DNS does not support TSIG for zone transfers: its zone transfer access control is based on IP addresses
(none, any server, name servers of the zone, or a list of servers). GSS-TSIG is used by Windows for secure *dynamic
updates*, not for AXFR. An AXFR from Windows to the plugin is therefore unauthenticated and unencrypted, and the
data of every zone you allow is readable by anyone who can use the allowed address. Prefer the
[Windows DNS provider](windows-dns.md) (WinRM, JEA and Kerberos, or HTTPS with certificate verification) or the offline
exporter with the [file import](file-import.md) provider. If you must transfer from Windows with AXFR:

* restrict the zone's transfer list to the single collector address, on the zone's **Zone Transfers** tab or with
  `Set-DnsServerPrimaryZone -Name example.test -SecureSecondaries TransferToSecureServers -SecondaryServers 198.51.100.10`
  (an administrator runs this on the Windows server; the plugin never changes DNS);
* protect the path between the server and the worker with IPsec or a dedicated management network;
* do not expose the zone transfer to a broad address range.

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
