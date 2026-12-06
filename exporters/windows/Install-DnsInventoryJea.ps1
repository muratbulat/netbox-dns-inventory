<#
.SYNOPSIS
    Installs the NetBox DNS Inventory JEA endpoint ("DnsInventory") on a Windows DNS server.

.DESCRIPTION
    Run elevated on each DNS server. Copies the role capability into a module folder, validates the session
    configuration file and registers it. Requires WinRM over HTTPS (5986) to be configured separately.
    The endpoint exposes only read-only Get-DnsServer* cmdlets (see DnsInventoryReader.psrc), without -ComputerName
    and -CimSession. The transcript directory gets a protected ACL (SYSTEM and Administrators only).
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string] $SessionConfigurationPath = (Join-Path $PSScriptRoot 'DnsInventory.pssc'),
    [string] $RoleCapabilityPath = (Join-Path $PSScriptRoot 'DnsInventoryReader.psrc'),
    [string] $Name = 'DnsInventory'
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Set-DnsInventoryRestrictedAcl {
    # Protected (non-inherited) ACL: SYSTEM and Administrators only, full control, inherited by new files.
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([Parameter(Mandatory = $true)] [string] $Path)
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    $none = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
        $principal = New-Object System.Security.Principal.SecurityIdentifier($sid)
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($principal, 'FullControl', $inherit, $none, $allow)
        $acl.AddAccessRule($rule)
    }
    if ($PSCmdlet.ShouldProcess($Path, 'Restrict ACL to SYSTEM and Administrators')) {
        Set-Acl -Path $Path -AclObject $acl
    }
}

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
# The transcript directory records every JEA session (and therefore DNS data): SYSTEM and Administrators only.
# Transcripts are never rotated by Windows. Schedule a clean-up (for example a daily task that deletes files older
# than 30 days) or ship them to your log platform; an unbounded directory fills the system volume.
$transcriptDir = 'C:\ProgramData\DnsInventoryJEA\Transcripts'
New-Item -ItemType Directory -Path $transcriptDir -Force | Out-Null
Set-DnsInventoryRestrictedAcl -Path $transcriptDir
if ($PSCmdlet.ShouldProcess($Name, 'Register JEA session configuration')) {
    Register-PSSessionConfiguration -Name $Name -Path $SessionConfigurationPath -Force | Out-Null
}
Write-Output "JEA endpoint '$Name' registered. Test from a reader account with:"
Write-Output "  Enter-PSSession -ComputerName <this server> -ConfigurationName $Name -UseSSL"
