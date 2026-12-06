<#
.SYNOPSIS
    Read-only export of Windows DNS Server zones and records to the NetBox DNS Inventory JSON format (schema v1).

.DESCRIPTION
    Uses only Get-DnsServer* cmdlets (DnsServer module). Nothing on the DNS server is modified.
    Zone scopes (Windows Server 2016+) are exported per scope; record Timestamps are kept (null = static record).
    Compatible with Windows PowerShell 5.1 (Windows Server 2016/2019/2022).

.PARAMETER ComputerName
    DNS server to read. Default: the local computer.

.PARAMETER OutFile
    Path of the JSON file to write (UTF-8 without BOM). The file lists the complete internal DNS map: write it to a
    directory that only SYSTEM, Administrators and the collecting account can read (see README, "Output location").

.PARAMETER ZoneName
    Optional list of zone names to export. Default: all zones except auto-created and excluded ones.

.PARAMETER ExcludeZone
    Zone names to skip. Default: TrustAnchors, ..roothints, ..cache.

.PARAMETER NoZoneScopes
    Export only the default zone scope.

.EXAMPLE
    .\Export-DnsInventory.ps1 -OutFile C:\DnsInventory\dns01.json

.EXAMPLE
    .\Export-DnsInventory.ps1 -ComputerName dns01.internal.example -ZoneName corp.internal.example -OutFile .\out.json
#>
[CmdletBinding()]
param(
    [string] $ComputerName = $env:COMPUTERNAME,
    [Parameter(Mandatory = $true)] [string] $OutFile,
    [string[]] $ZoneName,
    [string[]] $ExcludeZone = @('TrustAnchors', '..roothints', '..cache'),
    [switch] $NoZoneScopes
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
Import-Module DnsServer -ErrorAction Stop

function ConvertTo-AbsoluteName {
    param([string] $Name, [string] $Zone)
    if ([string]::IsNullOrEmpty($Name) -or $Name -eq '@') { $fq = $Zone }
    elseif ($Name.EndsWith('.')) { return $Name.ToLowerInvariant() }
    else { $fq = "$Name.$Zone" }
    if (-not $fq.EndsWith('.')) { $fq = "$fq." }
    return $fq.ToLowerInvariant()
}

function ConvertTo-HostText {
    param([string] $Name)
    if ([string]::IsNullOrEmpty($Name)) { return '.' }
    if (-not $Name.EndsWith('.')) { return "$Name." }
    return $Name
}

function ConvertTo-QuotedString {
    param([string] $Text)
    # DNS presentation format: escape backslash and double quote, write control characters as \DDD, then quote.
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    foreach ($ch in $Text.ToCharArray()) {
        if ($ch -eq '\' -or $ch -eq '"') { [void]$sb.Append('\').Append($ch) }
        elseif ([int]$ch -lt 32 -or [int]$ch -eq 127) { [void]$sb.Append('\').Append(([int]$ch).ToString('000')) }
        else { [void]$sb.Append($ch) }
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Split-TxtString {
    param([string] $Text)
    # A DNS character-string holds at most 255 bytes: split longer text by UTF-8 size, never inside a character.
    $pieces = New-Object System.Collections.Generic.List[string]
    $chunk = New-Object System.Text.StringBuilder
    $size = 0
    foreach ($ch in $Text.ToCharArray()) {
        $n = [System.Text.Encoding]::UTF8.GetByteCount([string]$ch)
        if ($size + $n -gt 255) {
            $pieces.Add($chunk.ToString())
            [void]$chunk.Clear()
            $size = 0
        }
        [void]$chunk.Append($ch)
        $size += $n
    }
    $pieces.Add($chunk.ToString())
    return , $pieces
}

function ConvertTo-RdataText {
    param($Record)
    $d = $Record.RecordData
    switch ($Record.RecordType) {
        'A'     { return $d.IPv4Address.IPAddressToString }
        'AAAA'  { return $d.IPv6Address.IPAddressToString }
        'CNAME' { return (ConvertTo-HostText $d.HostNameAlias) }
        'DNAME' { return (ConvertTo-HostText $d.DomainNameAlias) }
        'PTR'   { return (ConvertTo-HostText $d.PtrDomainName) }
        'NS'    { return (ConvertTo-HostText $d.NameServer) }
        'MX'    { return ('{0} {1}' -f $d.Preference, (ConvertTo-HostText $d.MailExchange)) }
        'SRV'   { return ('{0} {1} {2} {3}' -f $d.Priority, $d.Weight, $d.Port, (ConvertTo-HostText $d.DomainName)) }
        'SOA'   {
            return ('{0} {1} {2} {3} {4} {5} {6}' -f (ConvertTo-HostText $d.PrimaryServer), (ConvertTo-HostText $d.ResponsiblePerson),
                $d.SerialNumber, [int]$d.RefreshInterval.TotalSeconds, [int]$d.RetryDelay.TotalSeconds,
                [int]$d.ExpireLimit.TotalSeconds, [int]$d.MinimumTimeToLive.TotalSeconds)
        }
        'TXT'   {
            # Windows returns multiple character-strings joined by newlines (to be confirmed on a real server).
            $parts = New-Object System.Collections.Generic.List[string]
            foreach ($line in ([string]$d.DescriptiveText -split "`r?`n")) {
                foreach ($piece in (Split-TxtString $line)) { $parts.Add((ConvertTo-QuotedString $piece)) }
            }
            return ($parts -join ' ')
        }
        'WINS'  { return (@($d.WinsServers | ForEach-Object { [string]$_ }) -join ' ') }
        'WINSR' { return (ConvertTo-HostText $d.ResultDomain) }
        default { return $null }  # no supported presentation form: the caller skips the record and counts it
    }
}

function Get-ZoneKind {
    param($Zone)
    switch ($Zone.ZoneType) {
        'Primary'   { 'primary' }
        'Secondary' { 'secondary' }
        'Stub'      { 'stub' }
        'Forwarder' { 'forwarder' }
        default     { 'other' }
    }
}

function Export-ZoneScope {
    param($Zone, [string] $Scope)
    $params = @{ ComputerName = $ComputerName; ZoneName = $Zone.ZoneName }
    if ($Scope) { $params['ZoneScope'] = $Scope }
    $records = New-Object System.Collections.Generic.List[object]
    $skipped = [ordered]@{}
    $serial = $null
    foreach ($rr in (Get-DnsServerResourceRecord @params)) {
        $data = ConvertTo-RdataText $rr
        if ($null -eq $data) {
            # Types without a supported presentation form (DNSSEC, CAA, NAPTR, ...) are skipped and counted, not guessed.
            $t = [string]$rr.RecordType
            if ($skipped.Contains($t)) { $skipped[$t] = $skipped[$t] + 1 } else { $skipped[$t] = 1 }
            continue
        }
        if ($rr.RecordType -eq 'SOA' -and -not $Scope) { $serial = [long]$rr.RecordData.SerialNumber }
        $ts = $null
        if ($null -ne $rr.Timestamp) { $ts = $rr.Timestamp.ToUniversalTime().ToString('o') }
        $recordMeta = [ordered]@{ windows_class = $rr.RecordData.CimClass.CimClassName }
        if ($rr.RecordType -eq 'WINS' -or $rr.RecordType -eq 'WINSR') {
            $recordMeta['cache_timeout'] = [int]$rr.RecordData.CacheTimeout.TotalSeconds
            $recordMeta['lookup_timeout'] = [int]$rr.RecordData.LookupTimeout.TotalSeconds
            $recordMeta['replicate'] = [bool]$rr.RecordData.Replicate
        }
        $records.Add([ordered]@{
            name      = (ConvertTo-AbsoluteName $rr.HostName $Zone.ZoneName)
            type      = [string]$rr.RecordType
            ttl       = [int]$rr.TimeToLive.TotalSeconds
            data      = $data
            timestamp = $ts
            meta      = $recordMeta
        })
    }
    $zoneMeta = [ordered]@{
        is_ds_integrated  = [bool]$Zone.IsDsIntegrated
        replication_scope = [string]$Zone.ReplicationScope
        is_reverse        = [bool]$Zone.IsReverseLookupZone
        is_auto_created   = [bool]$Zone.IsAutoCreated
    }
    if ($skipped.Count -gt 0) {
        $zoneMeta['skipped_types'] = $skipped
        $summary = ($skipped.GetEnumerator() | ForEach-Object { '{0}={1}' -f $_.Key, $_.Value }) -join ', '
        Write-Warning "Zone $($Zone.ZoneName): skipped records of unsupported types: $summary"
    }
    $scopeName = $null
    if ($Scope) { $scopeName = $Scope }
    return [ordered]@{
        name           = (ConvertTo-AbsoluteName '@' $Zone.ZoneName)
        serial         = $serial
        kind           = (Get-ZoneKind $Zone)
        scope          = $scopeName
        dynamic_update = ([string]$Zone.DynamicUpdate -ne 'None')
        meta           = $zoneMeta
        records        = $records
    }
}

$zones = Get-DnsServerZone -ComputerName $ComputerName | Where-Object {
    -not $_.IsAutoCreated -and ($ExcludeZone -notcontains $_.ZoneName) -and
    (-not $ZoneName -or $ZoneName -contains $_.ZoneName)
}

$exported = New-Object System.Collections.Generic.List[object]
foreach ($zone in $zones) {
    if ($zone.ZoneType -eq 'Forwarder') {
        $exported.Add([ordered]@{ name = (ConvertTo-AbsoluteName '@' $zone.ZoneName); serial = $null; kind = 'forwarder';
                                  scope = $null; dynamic_update = $null; meta = [ordered]@{}; records = @() })
        continue
    }
    $scopes = @($null)
    if (-not $NoZoneScopes -and (Get-Command Get-DnsServerZoneScope -ErrorAction SilentlyContinue)) {
        try {
            $named = @(Get-DnsServerZoneScope -ComputerName $ComputerName -ZoneName $zone.ZoneName |
                       Where-Object { $_.ZoneScope -ne $zone.ZoneName } | ForEach-Object { $_.ZoneScope })
            $scopes = @($null) + $named
        } catch {
            Write-Verbose "Zone scopes not available for $($zone.ZoneName): $($_.Exception.Message)"
        }
    }
    foreach ($scope in $scopes) { $exported.Add((Export-ZoneScope -Zone $zone -Scope $scope)) }
}

$document = [ordered]@{
    schema    = 'netbox-dns-inventory/v1'
    generated = (Get-Date).ToUniversalTime().ToString('o')
    source    = [ordered]@{ server = $ComputerName.ToLowerInvariant(); provider = 'windows_dns_exporter' }
    views     = @([ordered]@{ name = 'default'; zones = $exported })
}

$json = $document | ConvertTo-Json -Depth 8
[System.IO.File]::WriteAllText($OutFile, $json, (New-Object System.Text.UTF8Encoding($false)))
Write-Verbose "Wrote $($exported.Count) zone/scope sets to $OutFile"
