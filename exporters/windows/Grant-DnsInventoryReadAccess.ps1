<#
.SYNOPSIS
    Grants read-only access on the MicrosoftDNS containers to the NetBox DNS Inventory service account.

.DESCRIPTION
    Least privilege for reading AD-integrated DNS zones: Generic Read, inherited to child objects, on
    CN=MicrosoftDNS in the DomainDnsZones and ForestDnsZones partitions and in the legacy System container.
    The account must NOT be a member of DnsAdmins (a known privilege-escalation path to domain controllers).
    Run once per domain by a domain administrator. Uses dsacls.exe (RSAT AD DS tools).

.EXAMPLE
    .\Grant-DnsInventoryReadAccess.ps1 -Account 'EXAMPLE\gmsa-dnsinv$' -DomainDN 'DC=internal,DC=example' -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)] [string] $Account,
    [Parameter(Mandatory = $true)] [string] $DomainDN,
    [string] $ForestDN = $DomainDN
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$containers = @(
    "CN=MicrosoftDNS,DC=DomainDnsZones,$DomainDN",
    "CN=MicrosoftDNS,DC=ForestDnsZones,$ForestDN",
    "CN=MicrosoftDNS,CN=System,$DomainDN"
)
foreach ($dn in $containers) {
    if ($PSCmdlet.ShouldProcess($dn, "Grant GR (inherited) to $Account")) {
        & dsacls.exe $dn /I:T /G "${Account}:GR" | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-Warning "dsacls failed for $dn (exit $LASTEXITCODE); does the container exist?" }
        else { Write-Output "Granted read on $dn" }
    }
}
$admins = Get-ADGroupMember -Identity 'DnsAdmins' -Recursive -ErrorAction SilentlyContinue |
          Where-Object { $_.SamAccountName -eq ($Account.Split('\')[-1]) }
if ($admins) { Write-Warning "$Account is a member of DnsAdmins. Remove it: read access does not need it." }
