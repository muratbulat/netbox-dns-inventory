<#
.SYNOPSIS
    Installs the NetBox DNS Inventory JEA endpoint ("DnsInventory") on a Windows DNS server.

.DESCRIPTION
    Run elevated on each DNS server. Copies the role capability into a module folder, validates the session
    configuration file and registers it. Requires WinRM over HTTPS (5986) to be configured separately.
    The endpoint exposes only read-only Get-DnsServer* cmdlets (see DnsInventoryReader.psrc).
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string] $SessionConfigurationPath = (Join-Path $PSScriptRoot 'DnsInventory.pssc'),
    [string] $RoleCapabilityPath = (Join-Path $PSScriptRoot 'DnsInventoryReader.psrc'),
    [string] $Name = 'DnsInventory'
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$moduleRoot = Join-Path $env:ProgramFiles 'WindowsPowerShell\Modules\DnsInventoryJEA'
$roleDir = Join-Path $moduleRoot 'RoleCapabilities'
if ($PSCmdlet.ShouldProcess($roleDir, 'Install role capability')) {
    New-Item -ItemType Directory -Path $roleDir -Force | Out-Null
    Copy-Item -Path $RoleCapabilityPath -Destination (Join-Path $roleDir 'DnsInventoryReader.psrc') -Force
    if (-not (Test-Path (Join-Path $moduleRoot 'DnsInventoryJEA.psd1'))) {
        New-ModuleManifest -Path (Join-Path $moduleRoot 'DnsInventoryJEA.psd1') -ModuleVersion '1.0.0' `
            -Description 'NetBox DNS Inventory JEA role capabilities'
    }
}
if (-not (Test-PSSessionConfigurationFile -Path $SessionConfigurationPath)) {
    throw "Invalid session configuration file: $SessionConfigurationPath"
}
New-Item -ItemType Directory -Path 'C:\ProgramData\DnsInventoryJEA\Transcripts' -Force | Out-Null
if ($PSCmdlet.ShouldProcess($Name, 'Register JEA session configuration')) {
    Register-PSSessionConfiguration -Name $Name -Path $SessionConfigurationPath -Force | Out-Null
}
Write-Output "JEA endpoint '$Name' registered. Test from a reader account with:"
Write-Output "  Enter-PSSession -ComputerName <this server> -ConfigurationName $Name -UseSSL"
