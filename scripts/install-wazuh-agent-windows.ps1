[CmdletBinding()]
param(
    [string]$Manager = "127.0.0.1",
    [int]$Port = 1514,
    [int]$EnrollPort = 1515,
    [string]$AgentName = $env:COMPUTERNAME,
    [ValidateSet("windows", "linux", "web")]
    [string]$Group = "windows",
    [string]$MsiPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script from an elevated PowerShell session."
}

$version = "4.9.2"
if ([string]::IsNullOrWhiteSpace($MsiPath)) {
    $MsiPath = Join-Path $env:TEMP "wazuh-agent-$version-1.msi"
    if (-not (Test-Path -LiteralPath $MsiPath)) {
        $url = "https://packages.wazuh.com/4.x/windows/wazuh-agent-$version-1.msi"
        Write-Output "Downloading $url"
        Invoke-WebRequest -Uri $url -OutFile $MsiPath -UseBasicParsing
    }
}

if (-not (Test-Path -LiteralPath $MsiPath)) {
    throw "Wazuh agent installer not found: $MsiPath"
}

$arguments = @(
    "/i", "`"$MsiPath`"",
    "/q",
    "WAZUH_MANAGER=`"$Manager`"",
    "WAZUH_MANAGER_PORT=`"$Port`"",
    "WAZUH_REGISTRATION_SERVER=`"$Manager`"",
    "WAZUH_REGISTRATION_PORT=`"$EnrollPort`"",
    "WAZUH_AGENT_NAME=`"$AgentName`"",
    "WAZUH_AGENT_GROUP=`"$Group`""
)
Write-Output "Installing Wazuh agent: manager=$Manager group=$Group name=$AgentName"
$process = Start-Process -FilePath "msiexec.exe" -ArgumentList $arguments -Wait -PassThru
if ($process.ExitCode -ne 0) {
    throw "msiexec failed with exit code $($process.ExitCode)."
}

$service = Get-Service -Name "WazuhSvc" -ErrorAction SilentlyContinue
if ($null -eq $service) {
    throw "The WazuhSvc service was not installed."
}
if ($service.Status -ne "Running") {
    Start-Service -Name "WazuhSvc"
    $service.WaitForStatus("Running", [TimeSpan]::FromSeconds(30))
}
Get-Service -Name "WazuhSvc" | Select-Object Name, Status, StartType

# The MSI ships the Security/System/Application eventchannel entries. The
# manager group adds Sysmon/PowerShell/Defender/TaskScheduler and FIM. Verify
# the local Security channel so a silent default change cannot hide the most
# important Windows telemetry.
$ossecConf = Join-Path ${env:ProgramFiles(x86)} "ossec-agent\ossec.conf"
$securityChannel = $false
if (Test-Path -LiteralPath $ossecConf) {
    $securityChannel = (Get-Content -LiteralPath $ossecConf -Raw) -match "<location>Security</location>"
}
if (-not $securityChannel) {
    Write-Warning "Security event channel was not found in $ossecConf. Add it as <localfile><location>Security</location><log_format>eventchannel</log_format></localfile> and restart WazuhSvc."
}

# Sysmon rules in rules/local_rules.xml stay quiet until Sysmon is installed.
$sysmon = Get-Service -Name Sysmon64, Sysmon -ErrorAction SilentlyContinue
if ($null -eq $sysmon) {
    Write-Warning "Sysmon is not installed on this endpoint; Sysmon process/network/injection/WMI rules will not fire until it is."
}

Write-Output "wazuh_agent_installed=active manager=$Manager group=$Group name=$AgentName"
Write-Output "security_channel_present=$securityChannel sysmon_present=$($null -ne $sysmon)"
