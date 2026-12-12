[CmdletBinding()]
param(
    [string]$ServerUrl = "",
    [string]$Token = "",
    [string]$AgentId = "",
    [int]$InitialLookbackHours = 24,
    [int]$PollIntervalSeconds = 5,
    [switch]$PlatformOnly,
    [switch]$SkipFirewall,
    [switch]$SkipAgent,
    [switch]$NoBuild,
    [switch]$EnableWindowsServiceChannels
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$EnvPath = Join-Path $RepoRoot ".env"
$ComposeFile = Join-Path $RepoRoot "docker\docker-compose.yml"

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function New-AgentToken {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    }
    finally {
        $rng.Dispose()
    }
    return (($bytes | ForEach-Object { $_.ToString("x2") }) -join "")
}

function Set-EnvValue {
    param(
        [string]$Text,
        [string]$Key,
        [string]$Value
    )
    $line = "$Key=$Value"
    if ($Text -match "(?m)^$Key=.*$") {
        return ($Text -replace "(?m)^$Key=.*$", $line)
    }
    return ($Text.TrimEnd() + "`n" + $line + "`n")
}

function Write-Utf8NoBom {
    param([string]$Path, [string]$Content)
    $encoding = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $encoding)
}

function ConvertTo-Cidr {
    param([string]$Ip, [int]$Prefix)
    $bytes = [System.Net.IPAddress]::Parse($Ip).GetAddressBytes()
    [array]::Reverse($bytes)
    $value = [System.BitConverter]::ToUInt32($bytes, 0)
    $mask = [uint32]0
    for ($bit = 0; $bit -lt 32; $bit++) {
        if ($bit -lt $Prefix) {
            $mask = $mask -bor [uint32]([uint64]1 -shl (31 - $bit))
        }
    }
    $networkBytes = [System.BitConverter]::GetBytes([uint32]($value -band $mask))
    [array]::Reverse($networkBytes)
    $networkAddress = [System.Net.IPAddress]::new([byte[]]$networkBytes)
    return ("{0}/{1}" -f $networkAddress.IPAddressToString, $Prefix)
}

function Get-NetworkProfile {
    $active = @(
        Get-NetIPConfiguration |
            Where-Object {
                $_.NetAdapter.Status -eq 'Up' -and
                $_.IPv4Address -and
                $_.IPv4DefaultGateway
            }
    )
    $chosen = $active |
        Where-Object { [string]$_.NetAdapter.InterfaceDescription -match 'Wi-Fi|Wireless|802\.11' } |
        Select-Object -First 1
    if (-not $chosen) {
        $chosen = $active |
            Where-Object { [string]$_.NetAdapter.InterfaceDescription -notmatch 'VMware|Hyper-V|Virtual|TAP|VPN' } |
            Select-Object -First 1
    }
    if (-not $chosen) {
        $chosen = $active | Select-Object -First 1
    }
    if (-not $chosen) {
        return $null
    }
    $address = @($chosen.IPv4Address)[0]
    $description = [string]$chosen.NetAdapter.InterfaceDescription
    $kind = if ($description -match 'Wi-Fi|Wireless|802\.11') {
        "wifi"
    }
    elseif ($description -match 'VPN|TAP|Tunnel|WireGuard|IPsec') {
        "vpn"
    }
    elseif ($description -match 'VMware|Hyper-V|Virtual') {
        "virtual"
    }
    else {
        "ethernet"
    }
    return [pscustomobject]@{
        Kind        = $kind
        Interface   = [string]$chosen.InterfaceAlias
        Description = $description
        Ip          = [string]$address.IPAddress
        Prefix      = [int]$address.PrefixLength
        Cidr        = ConvertTo-Cidr -Ip ([string]$address.IPAddress) -Prefix ([int]$address.PrefixLength)
        Gateway     = [string]($chosen.IPv4DefaultGateway | Select-Object -First 1 -ExpandProperty NextHop)
    }
}

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw "Docker is not installed or not on PATH."
}

if (-not (Test-Path -LiteralPath $EnvPath)) {
    Copy-Item -LiteralPath (Join-Path $RepoRoot ".env.example") -Destination $EnvPath
}

$envText = Get-Content -LiteralPath $EnvPath -Raw
$existing = [regex]::Match($envText, "(?m)^SIME_AGENT_TOKEN=(.*)$")
$existingToken = if ($existing.Success) { $existing.Groups[1].Value.Trim() } else { "" }
if (-not $Token) {
    if ($existingToken) {
        $Token = $existingToken
    }
    else {
        $Token = New-AgentToken
    }
}
$envText = Set-EnvValue -Text $envText -Key "SIME_AGENT_ENABLED" -Value "true"
$envText = Set-EnvValue -Text $envText -Key "SIME_AGENT_TOKEN" -Value $Token
Write-Utf8NoBom -Path $EnvPath -Content $envText

$profile = Get-NetworkProfile
if ($profile) {
    Write-Host ("Detected network : {0} {1} via {2} (gateway {3})" -f $profile.Kind, $profile.Cidr, $profile.Interface, $profile.Gateway)
}
if (-not $ServerUrl) {
    if ($profile) {
        $ServerUrl = "http://$($profile.Ip):8081"
    }
    else {
        throw "Could not detect a LAN IPv4 address. Pass -ServerUrl http://<server-ip>:8081."
    }
}

Write-Host "Preparing agent-ingest service..."
$composeArgs = @("compose", "-f", $ComposeFile, "--env-file", $EnvPath, "--profile", "core", "--profile", "app")
$upArgs = @("up", "-d")
if (-not $NoBuild) {
    $upArgs += "--build"
}
$upArgs += "agent-ingest"
& docker @composeArgs @upArgs
if ($LASTEXITCODE -ne 0) {
    throw "docker compose failed to start agent-ingest."
}

$ready = $false
for ($attempt = 0; $attempt -lt 90; $attempt++) {
    try {
        $health = Invoke-RestMethod -Uri "http://127.0.0.1:8081/healthz" -TimeoutSec 3
        if ($health.agent_ingest_configured) {
            $ready = $true
            break
        }
    }
    catch {
        Start-Sleep -Seconds 2
    }
}
if (-not $ready) {
    throw "agent-ingest did not become ready on http://127.0.0.1:8081. Check: docker logs soc-agent-ingest"
}
Write-Host "agent-ingest is ready and accepts the generated SIME_AGENT_TOKEN."

if ($PlatformOnly) {
    Write-Host ""
    Write-Host "Server side is ready. Install the endpoint agent from an elevated PowerShell:"
    Write-Host ("  powershell -ExecutionPolicy Bypass -File `"{0}`" -ServerUrl {1}" -f (Join-Path $RepoRoot "agent\install\install-windows.ps1"), $ServerUrl)
    Write-Host "No token is passed on purpose: the agent enrolls itself and stores a per-agent token."
    exit 0
}

if (-not (Test-Administrator)) {
    throw "Run this script from an elevated PowerShell session to install the agent and open firewall ports."
}

if (-not $SkipFirewall) {
    Write-Host "Adding firewall rules for the detected range..."
    $firewallArgs = @()
    if ($profile) {
        $firewallArgs = @("-LocalAddresses", $profile.Ip, "-RemoteNetworks", $profile.Cidr)
    }
    & (Join-Path $RepoRoot "scripts\enable-soc-ingest-firewall.ps1") @firewallArgs
}

if (-not $SkipAgent) {
    Write-Host "Installing the SIME endpoint agent as a SYSTEM scheduled task..."
    $installArgs = @(
        "-ServerUrl", $ServerUrl,
        "-InitialLookbackHours", $InitialLookbackHours,
        "-PollIntervalSeconds", $PollIntervalSeconds
    )
    if ($AgentId) {
        $installArgs += @("-AgentId", $AgentId)
    }
    if ($EnableWindowsServiceChannels) {
        $installArgs += "-EnableWindowsServiceChannels"
    }
    & (Join-Path $RepoRoot "agent\install\install-windows.ps1") @installArgs
}

Write-Host ""
Write-Host "Done."
Write-Host "  Platform agent ingest : $ServerUrl"
Write-Host "  Network profile       : $(if ($profile) { "$($profile.Kind) $($profile.Cidr) via $($profile.Interface)" } else { 'not detected' })"
Write-Host "  Agent logs            : $env:ProgramData\SIME\state\agent.log"
Write-Host "  Verify                : open Sources > المجمّعون والشبكة المكتشفة"
