# Test stub of the DnsServer module. Serves the synthetic dataset (dataset.json, reserved example data only) through
# the three read-only cmdlets that Export-DnsInventory.ps1 uses, so the real exporter can run on any PowerShell 7 host.
# It is not a DNS server and is used only to produce tests/unit/providers/fixtures/windows/exporter_output.json.

function ConvertFrom-Spec {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [string] -or $Value -is [int] -or $Value -is [long] -or $Value -is [bool]) { return $Value }
    $names = @($Value.PSObject.Properties.Name)
    if ($names -contains '@ts') { return [System.Xml.XmlConvert]::ToTimeSpan($Value.'@ts') }
    if ($names -contains '@dt') {
        return [datetime]::Parse($Value.'@dt', [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal)
    }
    if ($names -contains '@list') { return , @($Value.'@list' | ForEach-Object { ConvertFrom-Spec $_ }) }
    if ($names -contains '@tostring') {
        $addr = $null
        if ([System.Net.IPAddress]::TryParse([string]$Value.'@tostring', [ref]$addr)) { return $addr }
        return [string]$Value.'@tostring'
    }
    $o = [ordered]@{}
    foreach ($p in $Value.PSObject.Properties) {
        if (-not $p.Name.StartsWith('@')) { $o[$p.Name] = ConvertFrom-Spec $p.Value }
    }
    $obj = [pscustomobject]$o
    $types = @($Value.'@types')
    if ($types.Count -gt 0 -and $null -ne $types[0]) {
        $cls = ([string]$types[0] -split '[#/]')[-1]
        $obj | Add-Member -NotePropertyName CimClass -NotePropertyValue ([pscustomobject]@{ CimClassName = $cls })
    }
    return $obj
}

function Get-Dataset {
    return (Get-Content -Raw -Path $env:DNSINV_DATASET | ConvertFrom-Json -Depth 20)
}

function Get-DnsServerZone {
    [CmdletBinding()]
    param([string] $ComputerName)
    foreach ($entry in (Get-Dataset).zones) { ConvertFrom-Spec $entry.zone }
}

function Get-DnsServerZoneScope {
    [CmdletBinding()]
    param([string] $ComputerName, [string] $ZoneName)
    foreach ($entry in (Get-Dataset).zones) {
        if ($entry.zone.ZoneName -eq $ZoneName) { foreach ($s in $entry.scopes) { [pscustomobject]@{ ZoneScope = $s } } }
    }
}

function Get-DnsServerResourceRecord {
    [CmdletBinding()]
    param([string] $ComputerName, [string] $ZoneName, [string] $ZoneScope)
    foreach ($entry in (Get-Dataset).zones) {
        if ($entry.zone.ZoneName -eq $ZoneName) {
            $key = if ($ZoneScope) { $ZoneScope } else { '@default' }
            $list = $entry.records.PSObject.Properties[$key]
            if ($null -ne $list) { foreach ($r in $list.Value) { ConvertFrom-Spec $r } }
        }
    }
}

Export-ModuleMember -Function Get-DnsServerZone, Get-DnsServerZoneScope, Get-DnsServerResourceRecord
