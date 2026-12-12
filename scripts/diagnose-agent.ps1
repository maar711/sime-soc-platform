# Self-contained health report for the SIME endpoint agent on THIS machine.
# Run it on the employee/agent PC to see exactly why the device does not
# appear in the platform. It changes nothing.
#
#   powershell -ExecutionPolicy Bypass -File scripts\diagnose-agent.ps1
#
[CmdletBinding()]
param(
    [string]$ServerUrl = "http://192.168.200.122:8081",
    [int]$UiPort = 9080
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

function Show-Line {
    param([string]$State, [string]$Label, [string]$Value)
    $color = "Gray"
    if ($State -eq "PASS") { $color = "Green" }
    if ($State -eq "FAIL") { $color = "Red" }
    Write-Host ("{0,-6} {1,-26} {2}" -f $State, $Label, $Value) -ForegroundColor $color
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Show-Line "INFO" "Administrator" ([string]$isAdmin)
Show-Line "INFO" "Computer" $env:COMPUTERNAME

try {
    $uri = [Uri]$ServerUrl
    $hostName = $uri.Host
    $port = 8081
    if ($uri.Port -gt 0) { $port = $uri.Port }
}
catch {
    Show-Line "FAIL" "ServerUrl" ("invalid: " + $ServerUrl)
    return
}

# 1) Can this machine reach the agent-ingest port?
try {
    $tcpOk = Test-NetConnection -ComputerName $hostName -Port $port -InformationLevel Quiet -WarningAction SilentlyContinue
    $endpoint = "{0}:{1}" -f $hostName, $port
    if ($tcpOk) {
        Show-Line "PASS" "Server TCP" ($endpoint + " reachable")
    }
    else {
        Show-Line "FAIL" "Server TCP" ($endpoint + " unreachable (firewall, route, or VLAN)")
    }
}
catch {
    Show-Line "FAIL" "Server TCP" $_.Exception.Message
}

# 2) Is the server actually the SIME agent-ingest service?
try {
    $health = Invoke-RestMethod -Uri ($ServerUrl.TrimEnd("/") + "/healthz") -TimeoutSec 6
    $ok = ($health.status -eq "ok")
    $verdict = "FAIL"
    if ($ok) { $verdict = "PASS" }
    $healthText = "service=" + $health.service + " enrollment=" + $health.agent_ingest_enrollment
    Show-Line $verdict "Server healthz" $healthText
}
catch {
    Show-Line "FAIL" "Server healthz" $_.Exception.Message
}

# 3) Installed files and configuration
$InstallDir = Join-Path $env:ProgramData "SIME\Agent"
$ConfigPath = Join-Path $env:ProgramData "SIME\agent.json"
$StateDir = Join-Path $env:ProgramData "SIME\state"
if (Test-Path -LiteralPath $ConfigPath) {
    Show-Line "PASS" "Config" $ConfigPath
    try {
        $cfg = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
        Show-Line "INFO" "  server_url" ([string]$cfg.server_url)
        Show-Line "INFO" "  agent_id" ([string]$cfg.agent_id)
        Show-Line "INFO" "  hostname" ([string]$cfg.hostname)
        $hasToken = -not [string]::IsNullOrEmpty([string]$cfg.token)
        Show-Line "INFO" "  token_present" ([string]$hasToken)
    }
    catch {
        Show-Line "FAIL" "Config parse" $_.Exception.Message
    }
}
else {
    Show-Line "FAIL" "Config" ("missing " + $ConfigPath)
}

if (Test-Path -LiteralPath (Join-Path $InstallDir "sime_agent\__main__.py")) {
    Show-Line "PASS" "Package" (Join-Path $InstallDir "sime_agent")
}
else {
    Show-Line "FAIL" "Package" ("missing under " + $InstallDir)
}

# 4) Scheduled tasks (agent runs as SYSTEM; UI runs as SYSTEM)
foreach ($taskName in @("SIME Agent", "SIME Agent UI")) {
    $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ($task) {
        Show-Line "PASS" ("Task " + $taskName) ([string]$task.State)
    }
    else {
        Show-Line "FAIL" ("Task " + $taskName) "not installed"
    }
}

# 5) Local status UI
try {
    $uiStatus = Invoke-RestMethod -Uri ("http://127.0.0.1:" + $UiPort + "/api/status") -TimeoutSec 6
    $conn = $uiStatus.connection.state
    $ip = $uiStatus.network.primary.ip
    Show-Line "PASS" ("Status UI " + $UiPort) ("connection=" + $conn + " ip=" + $ip)
}
catch {
    Show-Line "FAIL" ("Status UI " + $UiPort) "not reachable; reinstall to register the SIME Agent UI task"
}

# 6) Agent self-check (status + doctor)
$Python = Join-Path $InstallDir "runtime\python.exe"
if (-not (Test-Path -LiteralPath $Python)) {
    $found = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($found) { $Python = $found.Source }
}
if ($Python -and (Test-Path -LiteralPath $ConfigPath)) {
    Push-Location $InstallDir
    try {
        Write-Host ""
        Write-Host "--- sime_agent status ---"
        & $Python -m sime_agent status --config $ConfigPath
        Write-Host ""
        Write-Host "--- sime_agent doctor ---"
        & $Python -m sime_agent doctor --config $ConfigPath
    }
    finally {
        Pop-Location
    }
}
else {
    Show-Line "FAIL" "Python" "not found (embedded runtime or python.exe on PATH)"
}

# 7) Last agent log lines
$logPath = Join-Path $StateDir "agent.log"
if (Test-Path -LiteralPath $logPath) {
    Write-Host ""
    Write-Host "--- agent.log (last 30 lines) ---"
    Get-Content -LiteralPath $logPath -Tail 30
}
else {
    Show-Line "FAIL" "Agent log" ("missing " + $logPath)
}

Write-Host ""
Write-Host "Done. Share this output to pinpoint the failure." -ForegroundColor Cyan
