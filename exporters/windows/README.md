# Windows DNS: read-only exporter and JEA endpoint

Two ways to collect Windows DNS Server data. Both are strictly read-only and use only `Get-DnsServer*` cmdlets.

| File | Purpose |
| --- | --- |
| `Export-DnsInventory.ps1` | Offline export to the plugin JSON format v1 (zones, zone scopes, records, record timestamps). Run as a scheduled task on a DNS server and import the file into NetBox. |
| `DnsInventoryReader.psrc` | JEA role capability exposing only `Get-DnsServerZone`, `Get-DnsServerResourceRecord`, `Get-DnsServerZoneScope`, `Get-DnsServerVirtualizationInstance`, `Get-DnsServerSetting`. |
| `DnsInventory.pssc` | JEA session configuration (`NoLanguage`, transcripts, runs as a gMSA). Edit the two marked values. |
| `Install-DnsInventoryJea.ps1` | Installs the role capability and registers the `DnsInventory` endpoint (run elevated on each DNS server). |
| `Grant-DnsInventoryReadAccess.ps1` | Grants inherited read on the `CN=MicrosoftDNS` containers to the service account and warns if it is in `DnsAdmins`. |

## Setup order

1. `Grant-DnsInventoryReadAccess.ps1` (once per domain, domain administrator): read DACL for the gMSA, see `-WhatIf`.
2. Edit `DnsInventory.pssc` (gMSA and AD group), then `Install-DnsInventoryJea.ps1` on each DNS server (elevated).
3. Test with `Enter-PSSession -ComputerName <server> -ConfigurationName DnsInventory -UseSSL` as the collector account.

The full walk-through with verification commands is in the documentation page
`docs/providers/windows-dns.md` ("Least-privilege setup, step by step"). `Grant-DnsInventoryReadAccess.ps1` and `Install-DnsInventoryJea.ps1` support `-WhatIf`; the exporter only reads.

## Least privilege

- **Never** add the collector or service account to `DnsAdmins`: membership is a known escalation path to domain
  controllers.
- On domain controllers do **not** use `RunAsVirtualAccount` for the JEA endpoint: there the virtual account is a
  member of Domain Admins. Use a group managed service account that only holds the read DACL.
- Use WinRM over HTTPS (5986) only; never enable `AllowUnencrypted`.

## Output location and transcripts

- The JSON written by `Export-DnsInventory.ps1 -OutFile` is the complete internal DNS map. Write it to a directory
  that only SYSTEM, Administrators and the collecting account can read, for example:
  `icacls C:\DnsInventory /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F"`
  and add the collecting account explicitly. Delete exports after they were imported.
- `Install-DnsInventoryJea.ps1` creates the JEA transcript directory with a protected ACL (SYSTEM and
  Administrators). Transcripts are not rotated by Windows: schedule a clean-up task (for example delete files older
  than 30 days) or forward them to your log platform.
- The role capability lists every cmdlet with an explicit parameter list. `-ComputerName` and `-CimSession` are not
  allowed, so a JEA session can read only the server it runs on.

## Record types and tests

The exporter writes A, AAAA, CNAME, DNAME, MX, NS, PTR, SOA, SRV, TXT, WINS and WINSR. Records of any other type
(DNSSEC types, CAA, NAPTR, ...) are skipped, counted in the zone `meta.skipped_types` and reported with a warning;
nothing is guessed. TXT strings longer than 255 bytes are split and control characters are written as `\DDD`.

The live `windows_dns` provider (WinRM and the JEA endpoint) produces the same records for the same data. The unit
tests compare the committed result of running this script on PowerShell 7 against a stub `DnsServer` module
(`tests/unit/providers/fixtures/windows/exporter_harness/`, regenerate with `run.sh` after changing the script) with the
provider's output for the same synthetic dataset.

## Status

Scripts parse and pass PSScriptAnalyzer (1.22, no findings). They have not yet been run against a Windows DNS
server in this project's lab: the record-type mapping for WINS, WINS-R, multi-string TXT, and whether the read DACL
alone is sufficient for every `Get-DnsServer*` cmdlet, must be confirmed on a Windows Server evaluation VM.
