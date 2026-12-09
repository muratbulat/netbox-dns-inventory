# Windows DNS provider

Key: `windows_dns`. Capabilities: `ZONE_ENUMERATION`, `RECORD_ENUMERATION`, `FULL_SNAPSHOT`, `SERIAL`, `ZONE_SCOPES`.

!!! warning "Not yet tested against a real Windows server"
    The provider was written against the documented PowerShell remoting (PSRP) and `DnsServer` module interfaces and
    is tested with recorded and hand-written objects, a fake WinRM runner, the real `pypsrp` library against a local
    TLS server, and the real exporter script running on PowerShell 7 against a stub module. There is no Windows host in
    the development lab. Before you rely on it, validate it on a Windows Server evaluation VM (see
    [What to validate](#what-to-validate-on-a-real-server)). The offline [exporter](#offline-alternative) uses the same
    record format and is the fallback.

The provider reads zones, zone scopes and records from a Windows DNS Server over WinRM, through a Just Enough
Administration (JEA) endpoint that exposes only read-only `Get-DnsServer*` cmdlets. It is strictly read-only: there is
no code path that writes to a DNS server, and it issues only these cmdlets (each with named parameters, never script
text): `Get-DnsServerZone`, `Get-DnsServerZoneScope` and `Get-DnsServerResourceRecord`. The parameters it passes are
checked against the same patterns as the role capability file before anything is sent, and `-ComputerName` and
`-CimSession` are never used.

## Prerequisites

On the plugin side:

* Nothing to install beyond the plugin: `pip install netbox-dns-inventory` brings the WinRM library `pypsrp` (MIT
  licence) as a regular dependency, also on Linux NetBox hosts (the provider connects to Windows over WinRM and needs
  no Windows component on the NetBox side). The library is imported only when a Windows DNS source runs. If an
  installation lacks it anyway, the provider reports a configuration problem with a repair hint; the rest of the
  plugin works.
* For Kerberos (`negotiate` or `kerberos`) the worker needs the system Kerberos libraries and the Python bindings:
  `krb5-user`, `libkrb5-dev` (and a compiler) or the distribution's `python3-gssapi`, then
  `pip install 'pyspnego[kerberos]'`. NTLM works without them.
* Clock skew below five minutes between the worker and the domain controllers (Kerberos).
* The DNS server host name in the [allow-list](index.md#target-allow-list) and the WinRM ports (5986, 5985) allowed.

On each Windows DNS server (Windows Server 2016 or later for zone scopes):

1. A WinRM HTTPS listener (port 5986) with a certificate that is valid for the server's host name and issued by a CA
   the worker trusts. Never enable `AllowUnencrypted`.
2. The JEA endpoint, installed from `exporters/windows/` (run elevated on the DNS server):
   edit the two marked values in `DnsInventory.pssc` (the gMSA and the AD group of collector accounts), then run
   `Install-DnsInventoryJea.ps1`. It registers the endpoint `DnsInventory` with the role capability
   `DnsInventoryReader.psrc` (the five read-only cmdlets with restricted parameters).
3. Read access for the service account on the `MicrosoftDNS` containers: `Grant-DnsInventoryReadAccess.ps1`.
   **Never** add the account to `DnsAdmins` (a known escalation path to domain controllers).

### Group managed service account or service account

The JEA endpoint runs as the account named in `DnsInventory.pssc`. Prefer a **group managed service account**
(`GroupManagedServiceAccount = 'EXAMPLE\gmsa-dnsinv$'`): Windows rotates its password and nobody knows it. Do **not**
use `RunAsVirtualAccount` on domain controllers (the virtual account is a member of Domain Admins there).

The account that the NetBox worker authenticates with (the collector account) is a different, ordinary domain account
that is a member of the AD group named in the `RoleDefinitions` of the session configuration. It needs no rights on the
DNS server itself, only the right to connect to the endpoint.

### Authentication from the worker

| `auth` | Credentials | Notes |
| --- | --- | --- |
| `negotiate` (default) | none stored by the plugin | Kerberos from the worker's credential cache or keytab (see below); falls back to NTLM only if a username and password are configured |
| `kerberos` | none, or username and password | Kerberos only |
| `ntlm` | username and password (secret) | works without Kerberos libraries; message encryption is required without TLS |

Kerberos without a stored password: give the worker's service user a keytab and let the Kerberos library use it, for
example `KRB5_CLIENT_KTNAME=/etc/netbox/dnsinv.keytab` (mode 0600, owned by the service user) and, if you use a
non-default ticket cache, `KRB5CCNAME`. Obtain the ticket before the sync job runs (for example `k5start` or a
`kinit -k -t ...` timer unit) and keep the keytab outside the repository and outside web roots. The service principal
is built from the **host name** you configure, `WSMAN/<host>`, which Active Directory resolves through the `HOST`
alias of the server's computer account; set `service` to `HTTP` if your environment registers that SPN instead.

Username and password (NTLM or Kerberos with a password) are a secret with the fields `username` and `password`: store
a JSON object such as `{"username": "EXAMPLE\\svc-dnsinv", "password": "..."}` in an environment variable that starts
with `DNSINV_` or in a file inside a configured secret directory, and reference it with `env:` or `file:` (see
[Secrets](index.md#secrets) and ADR-0008). They never appear in the API, in logs or in error messages.

## Least-privilege setup, step by step

The following sequence sets up one DNS server and one service account from scratch. Names are reserved examples
(`EXAMPLE` domain, `internal.example`); replace them. A domain administrator runs steps 1 to 3 once per domain, a
server administrator steps 4 to 6 on each DNS server. **These scripts change the Windows side only. The plugin never
writes to DNS.**

1. **Create the accounts.** A group managed service account for the JEA endpoint and an AD group for the collector
   accounts (names as in `DnsInventory.pssc`):

   ```powershell
   New-ADServiceAccount -Name gmsa-dnsinv -DNSHostName dns1.internal.example `
       -PrincipalsAllowedToRetrieveManagedPassword 'DnsServers'
   New-ADGroup -Name DnsInventoryReaders -GroupScope Global
   Add-ADGroupMember -Identity DnsInventoryReaders -Members svc-dnsinv   # the collector account
   ```

   Install the gMSA on every DNS server (`Install-ADServiceAccount gmsa-dnsinv`). Neither account is added to
   `DnsAdmins`, `Domain Admins` or any other privileged group.
2. **Grant the read DACL** (AD-integrated zones; Generic Read, inherited, on the `MicrosoftDNS` containers in the
   DomainDnsZones and ForestDnsZones partitions and in `CN=System`). Check what it would do first:

   ```powershell
   .\Grant-DnsInventoryReadAccess.ps1 -Account 'EXAMPLE\gmsa-dnsinv$' -DomainDN 'DC=internal,DC=example' -WhatIf
   .\Grant-DnsInventoryReadAccess.ps1 -Account 'EXAMPLE\gmsa-dnsinv$' -DomainDN 'DC=internal,DC=example'
   ```

   The script uses `dsacls.exe` (RSAT AD DS tools), warns when a container does not exist (for example when the forest
   partition is not used) and warns when the account is a member of `DnsAdmins`. It grants nothing else: no write, no
   `DnsAdmins`, no administrative rights on the server. For zones that are **not** AD-integrated (file-backed zones) the DACL does not apply; that
   the endpoint reads them without further rights is one of the points to [validate on a real server](#what-to-validate-on-a-real-server).
3. **Check the result** with `dsacls 'CN=MicrosoftDNS,DC=DomainDnsZones,DC=internal,DC=example'`: the account should
   appear with `Generic Read` only, inherited to descendant objects.
4. **Prepare WinRM over HTTPS** on the DNS server (listener on 5986 with a certificate for the server's name, no
   `AllowUnencrypted`).
5. **Edit and install the JEA endpoint** (elevated PowerShell on the DNS server): set `GroupManagedServiceAccount` and
   the `RoleDefinitions` group in `DnsInventory.pssc`, then run `Install-DnsInventoryJea.ps1` (use `-WhatIf` first).
   It copies the role capability, protects the transcript directory and registers the endpoint `DnsInventory`.
   Check it with `Get-PSSessionConfiguration -Name DnsInventory` and `Get-PSSessionCapability -ConfigurationName DnsInventory -Username 'EXAMPLE\svc-dnsinv'`:
   the list must contain only the five `Get-DnsServer*` cmdlets.
6. **Test as the collector account** from a management host:

   ```powershell
   Enter-PSSession -ComputerName dns1.internal.example -ConfigurationName DnsInventory -UseSSL
   Get-DnsServerZone
   ```

   then add the server to `allowed_targets` in NetBox, create a DNS source with provider `windows_dns` and run a
   **Dry run** ([Operations](../operations.md#troubleshooting-by-symptom)).

Review regularly: the members of `DnsInventoryReaders`, that the service account is still absent from `DnsAdmins`, and
the transcript directory (not rotated by Windows, see the exporter README).

## Configuration

| Key | Required | Description |
| --- | --- | --- |
| `host` | yes | host name (preferred) or IP address of the DNS server. The name is used to verify the TLS certificate and to build the Kerberos service name |
| `port` | no | default 5986 (HTTPS) or 5985 when `ssl` is false; must be allowed (see below) |
| `ssl` | no | default `true`. `false` uses HTTP with mandatory WinRM message encryption (no plain text); prefer HTTPS. Refused unless the operator sets `allow_insecure_winrm` |
| `auth` | no | `negotiate` (default), `kerberos` or `ntlm` |
| `configuration_name` | no | JEA endpoint name, default `DnsInventory` |
| `service` | no | Kerberos service class, default `WSMAN` |
| `ca_bundle` | no | absolute path of a PEM CA bundle that signed the server certificates (default: the system trust store). The file must lie inside a directory listed in the operator setting `ca_dirs` (default: none, so the option is denied) |
| `insecure_skip_verify` | no | `true` disables certificate verification. Refused unless the operator sets `allow_insecure_winrm` in `PLUGINS_CONFIG` (default `false`; checked when the source is saved and at every run). Logs a warning on every connection; cannot be combined with `ca_bundle`. Do not use outside a lab |
| `zone_scopes` | no | default `true`: also read named zone scopes (Windows Server 2016+). Set `false` for older servers |
| `zones` | no | only these zones (default: every zone) |
| `exclude_zones` | no | zones to skip, default `TrustAnchors`, `..roothints`, `..cache`; auto-created zones are always skipped |
| `view` | no | name of the view the data belongs to (default `default`) |

Secrets: `username` and `password` (optional, see above).

The server is checked against the [target allow-list](index.md#target-allow-list) before any connection. The default
ports are `{5986, 5985}`; the `allowed_ports` setting replaces them. A denied target raises `TargetNotAllowed` before a
socket is opened, and `test_connection` reports only a generic failure.

### Address pinning and certificate verification

The allow-list check resolves the host name once and returns the addresses; the provider connects to **that address**
and never resolves the name again (so DNS rebinding cannot redirect the connection). The host name stays in use for the
parts of the protocol that need a name:

* TLS: the server name (SNI) and the certificate host name check use the configured host name, while the socket goes to
  the pinned address (urllib3 `server_hostname` and `assert_hostname`). A certificate for another name is refused.
* Kerberos and NTLM: the service name is built from the host name (`negotiate_hostname_override`), not from the IP.

If the TLS settings cannot be applied to the connection pool of the installed `pypsrp`, the runner refuses to connect
(fail closed). The code relies on one private `pypsrp` method (`_build_session`), so the dependency is limited to
`pypsrp>=0.9.1,<0.10`, and a test runs the real library against a local TLS server to catch a change.

## What it reads

| Operation | Cmdlet | Notes |
| --- | --- | --- |
| list zones | `Get-DnsServerZone` | kind (`primary`, `secondary`, `stub`, `forwarder`, `other`), dynamic update, `is_ds_integrated`, `replication_scope`, `is_reverse` go to the zone `meta` |
| list zone scopes | `Get-DnsServerZoneScope -ZoneName` | the scope that carries the zone's own name is the default scope |
| fetch records | `Get-DnsServerResourceRecord -ZoneName [-ZoneScope]` | streamed; the remote pipeline is stopped at a limit |
| serial | `Get-DnsServerResourceRecord -ZoneName -Name @ -RRType SOA` | default scope only |

### Zone scopes

Windows DNS has zone scopes (DNS policies), not views, so the provider declares `ZONE_SCOPES` and **not** `VIEWS`. Each
named scope is a separate unit with the same zone name and `scope` set to the scope name; the default scope has
`scope = None`. Records of a scope carry that scope. Split-brain data held in scopes is therefore visible, which
a plain zone transfer cannot show. Zone scopes have no SOA record of their own: the serial check is not available for
them (`zone_serial` returns `None`) and the completeness marker has no serial.

### Record types

Supported: `A`, `AAAA`, `CNAME`, `DNAME`, `MX`, `NS`, `PTR`, `SOA`, `SRV`, `TXT`, `WINS` and `WINSR` (stored as
`WINS-R`). The record `Timestamp` of dynamic records (null for static records) becomes `meta.timestamp` in UTC. For
WINS and WINS-R the cache and lookup timeouts and the replicate flag go to the record `meta`. Records of other types
(DNSSEC types, CAA, NAPTR, TLSA and so on) are **skipped and counted**: the count per type is logged as a warning and
reported in the `ZoneComplete.meta["skipped_types"]` value. They are not guessed, because the cmdlet output of those
types has no documented text form.

TXT data is written as quoted character-strings, one per line of `DescriptiveText`, with strings longer than 255 bytes
split, and control characters written as `\DDD`.

### How the output is read

The JEA endpoint is `NoLanguage`, so there are no scripts, no pipelines to `ConvertTo-Json` and no `Select-Object`
calculated properties. The provider therefore reads the objects that PowerShell remoting returns: `pypsrp`
deserializes the CIM instances into objects with the same property names (`HostName`, `RecordType`, `TimeToLive`,
`Timestamp`, `RecordData` and the type specific properties `IPv4Address`, `MailExchange` and so on). TimeSpan values
arrive as ISO 8601 durations and DateTime values as ISO 8601 text; both are parsed strictly. The record then goes
through the same conversion as an imported [plugin JSON](json-schema-v1.md) record, so the provider and the exporter
produce identical normalized records for the same data (the unit tests compare the committed output of the real
exporter script, run on PowerShell 7 against a stub module, with the provider's output).

## Limits and errors

Record, byte and time limits are enforced while converting (the runner also stops the remote pipeline), in addition to
the guard of the core.

| Situation | Error |
| --- | --- |
| timeout, connection refused or reset, HTTP 5xx, 408, 425, 429, WinRM operation timeout | `TransientError` |
| HTTP 401 or 403, authentication failure, Kerberos or NTLM failure, WinRM access denied | `AuthError` |
| the DNS server denies the read inside the session (DACL) | `ProviderPermissionError` |
| `pypsrp` missing, a cmdlet or parameter that is not in the JEA role, endpoint (configuration name) not found, TLS certificate verification failed, invalid settings | `ConfigError` (for a missing cmdlet: update `DnsInventoryReader.psrc` and re-run `Install-DnsInventoryJea.ps1`) |
| zone not found (DNS error 9601), malformed or hostile data, record outside its zone | `ZoneError` |
| more records, bytes or seconds than the limits | `LimitExceeded` |

Error messages never contain the text the server sent, usernames or passwords. `test_connection` returns one generic
failure message; the error class is logged on the worker.

Do not enable DEBUG logging for `pypsrp` or `urllib3` in production: they log request and response bodies, which
contain DNS data.

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| "TLS certificate verification failed" | certificate name differs from `host`, or the CA is not trusted: set `ca_bundle` |
| authentication failed with `negotiate` | no ticket or keytab for the worker's user, wrong SPN (try `service: HTTP`), clock skew, or the collector account is not in the endpoint's AD group |
| "cmdlet or parameter is not available in the JEA endpoint" | the installed role capability is older than the plugin; reinstall it from `exporters/windows/` |
| "the JEA endpoint was not found" | `configuration_name` differs from the registered endpoint (`Get-PSSessionConfiguration`) |
| the DNS server denied the read | the service account lacks read access on the `MicrosoftDNS` containers (`Grant-DnsInventoryReadAccess.ps1`) |
| records of a zone are missing | their type is not supported (see the warning and `skipped_types`) |
| a zone is not listed | its name contains characters outside `A-Z a-z 0-9 _ . * -` (for example a non-ASCII name): the JEA role refuses such names; it is skipped with a warning |
| a scope shows no serial | zone scopes have no SOA |

## What is not supported

* Writing anything to a DNS server. There is no such code path.
* Views (`VIEWS` is not declared): Windows has zone scopes, which are supported. Virtualization instances
  (`Get-DnsServerVirtualizationInstance`) are in the role capability but not read.
* DNSSEC and other unlisted record types (skipped and counted).
* Incremental transfers (IXFR) and record-level change times of static records.
* Who changed a record: Windows DNS does not report it.
* Basic, CredSSP and certificate authentication; WinRM through an environment proxy (disabled).
* Non-ASCII zone and scope names.

## What to validate on a real server

The following were derived from documentation and could not be confirmed in the lab:

1. That `pypsrp` deserializes `Get-DnsServerResourceRecord` output with the property names above, including the nested
   `RecordData` (PSRP serialization depth) and IP address values. If an object type is unknown to `pypsrp`, the
   runner reads its XML as a dynamic object.
2. How multi-string TXT records appear in `DescriptiveText` (the exporter and the provider assume one string per line).
3. The properties of WINS and WINS-R record data (`WinsServers`, `CacheTimeout`, `LookupTimeout`, `Replicate`,
   `ResultDomain`).
4. Whether the read DACL alone is enough for every cmdlet used, and whether `Get-DnsServerZoneScope` works through the
   endpoint for zones without scopes.
5. The Kerberos service name (`WSMAN` or `HTTP`) in your domain, and certificate verification through the pinned
   address.
6. The shape of zone scope records and whether records of scopes need `-ZoneScope` only.
7. That static records have a null `Timestamp` and dynamic records a UTC time.

## Offline alternative

`exporters/windows/Export-DnsInventory.ps1` writes the same record format as plugin JSON (see
`exporters/windows/README.md` in the repository) for the
[file import](file-import.md) provider, for servers that WinRM cannot reach. Unsupported record types are skipped and
counted in the zone `meta.skipped_types` there as well.
