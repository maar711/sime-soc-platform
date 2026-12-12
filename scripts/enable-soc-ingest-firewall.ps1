[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string[]]$LocalAddresses = @(),
    [string[]]$RemoteNetworks = @(),
    [switch]$IncludeVirtual
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script from an elevated PowerShell session."
}

function ConvertTo-Cidr {
    param([string]$Ip, [int]$Prefix)
    if ($Prefix -lt 0 -or $Prefix -gt 32) {
        throw "Invalid IPv4 prefix length: $Prefix"
    }
    $bytes = [System.Net.IPAddress]::Parse($Ip).GetAddressBytes()
    [array]::Reverse($bytes)
    $value = [System.BitConverter]::ToUInt32($bytes, 0)
    $mask = [uint32]0
    for ($bit = 0; $bit -lt 32; $bit++) {
        if ($bit -lt $Prefix) {
            $mask = $mask -bor [uint32]([uint64]1 -shl (31 - $bit))
        }
    }
    $network = $value -band $mask
    $networkBytes = [System.BitConverter]::GetBytes([uint32]$network)
    [array]::Reverse($networkBytes)
    $networkAddress = [System.Net.IPAddress]::new([byte[]]$networkBytes)
    return ("{0}/{1}" -f $networkAddress.IPAddressToString, $Prefix)
}

function Get-ActiveIPv4 {
    $found = @()
    foreach ($cfg in @(Get-NetIPConfiguration | Where-Object { $_.NetAdapter.Status -eq 'Up' })) {
        $description = [string]$cfg.NetAdapter.InterfaceDescription
        $alias = [string]$cfg.InterfaceAlias
        $isVirtual = $description -match 'VMware|Hyper-V|Virtual|Loopback|TAP|VPN'
        if ($isVirtual -and -not $IncludeVirtual) {
            continue
        }
        foreach ($addr in @($cfg.IPv4Address)) {
            $ip = [string]$addr.IPAddress
            if (-not $ip -or $ip -like '169.254.*' -or $ip -like '127.*') {
                continue
            }
            $found += [pscustomobject]@{
                Ip          = $ip
                Prefix      = [int]$addr.PrefixLength
                Alias       = $alias
                Description = $description
            }
        }
    }
    return @($found)
}

$active = @(Get-ActiveIPv4)
if (-not $LocalAddresses) {
    $LocalAddresses = @($active | ForEach-Object { $_.Ip } | Select-Object -Unique)
}
if (-not $RemoteNetworks) {
    $RemoteNetworks = @($active | ForEach-Object { ConvertTo-Cidr -Ip $_.Ip -Prefix $_.Prefix } | Select-Object -Unique)
}
if (-not $LocalAddresses -or -not $RemoteNetworks) {
    throw "No active IPv4 interface was detected. Pass -LocalAddresses and -RemoteNetworks explicitly."
}

Write-Output "Detected network profile:"
foreach ($item in $active) {
    Write-Output ("  {0,-14} {1,-24} {2}" -f $item.Ip, (ConvertTo-Cidr -Ip $item.Ip -Prefix $item.Prefix), $item.Description)
}

$rules = @(
    @{ Name = "SOC-Syslog-UDP-514"; DisplayName = "SOC log ingestion - Syslog UDP 514"; Protocol = "UDP"; Port = 514 },
    @{ Name = "SOC-Syslog-TCP-601"; DisplayName = "SOC log ingestion - Syslog TCP 601"; Protocol = "TCP"; Port = 601 },
    @{ Name = "SOC-Wazuh-TCP-1514"; DisplayName = "SOC log ingestion - Wazuh TCP 1514"; Protocol = "TCP"; Port = 1514 },
    @{ Name = "SOC-Wazuh-Enroll-TCP-1515"; DisplayName = "SOC agent enrollment - Wazuh TCP 1515"; Protocol = "TCP"; Port = 1515 },
    @{ Name = "SOC-Agent-Ingest-TCP-8081"; DisplayName = "SOC log ingestion - SIME endpoint agent HTTP 8081"; Protocol = "TCP"; Port = 8081 }
)

foreach ($rule in $rules) {
    if ($PSCmdlet.ShouldProcess("$($rule.Protocol) $($rule.Port)", "Allow from $($RemoteNetworks -join ', ') to $($LocalAddresses -join ', ')")) {
        Get-NetFirewallRule -Name $rule.Name -ErrorAction SilentlyContinue |
            Remove-NetFirewallRule

        New-NetFirewallRule `
            -Name $rule.Name `
            -DisplayName $rule.DisplayName `
            -Direction Inbound `
            -Action Allow `
            -Enabled True `
            -Profile Any `
            -Protocol $rule.Protocol `
            -LocalPort $rule.Port `
            -LocalAddress $LocalAddresses `
            -RemoteAddress $RemoteNetworks |
            Out-Null
    }
}

Write-Output "SOC ingest firewall rules are limited to the detected local addresses and remote networks."
