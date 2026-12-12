[CmdletBinding()]
param(
    [string]$ServerUrl = "",
    [string]$Token = "",
    [string]$AgentId = "",
    [string]$StateDir = "",
    [switch]$Restart,
    [switch]$Quiet,
    [switch]$Foreground
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$EnvPath = Join-Path $RepoRoot ".env"

function Get-EnvValue {
    param([string]$Key, [string]$Default = "")
    if (-not (Test-Path -LiteralPath $EnvPath)) { return $Default }
    $line = Select-String -LiteralPath $EnvPath -Pattern "^$Key=(.*)$" | Select-Object -First 1
    if (-not $line) { return $Default }
    return $line.Matches[0].Groups[1].Value.Trim()
}

if (-not $ServerUrl) {
    $ServerUrl = Get-EnvValue -Key "SIME_AGENT_SERVER_URL" -Default "auto"
}
if (-not $Token) {
    $Token = Get-EnvValue -Key "SIME_AGENT_TOKEN"
}
if (-not $AgentId) {
    $AgentId = Get-EnvValue -Key "SIME_AGENT_ID" -Default ("sime-" + $env:COMPUTERNAME.ToLower())
}
if (-not $StateDir) {
    $base = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { $env:USERPROFILE }
    $StateDir = Join-Path $base "SIME\state"
}

# بلا رمز: الوكيل ينضم تلقائياً ويخزّن رمزاً خاصاً به في state_dir.
$statePath = [System.IO.Path]::GetFullPath($StateDir)
New-Item -ItemType Directory -Path $statePath -Force | Out-Null
$pidPath = Join-Path $statePath "agent.pid"
$outLog = Join-Path $statePath "agent.out.log"
$errLog = Join-Path $statePath "agent.err.log"

if (Test-Path -LiteralPath $pidPath) {
    $previousPid = 0
    [void][int]::TryParse((Get-Content -LiteralPath $pidPath -Raw).Trim(), [ref]$previousPid)
    if ($previousPid -gt 0) {
        $running = Get-Process -Id $previousPid -ErrorAction SilentlyContinue
        if ($running -and -not $Restart) {
            if (-not $Quiet) {
                Write-Host ("SIME agent already running (PID {0}). Logs: {1}" -f $previousPid, $statePath)
            }
            return
        }
        if ($running -and $Restart) {
            Stop-Process -Id $previousPid -Force -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 1
        }
    }
}

$python = Get-Command python -ErrorAction SilentlyContinue
$pythonExe = if ($python) { $python.Source } else { $null }
if (-not $pythonExe) {
    $py = Get-Command py -ErrorAction SilentlyContinue
    if (-not $py) { throw "Python 3.9+ غير مثبّت أو غير موجود في PATH." }
    $pythonExe = $py.Source
}

$arguments = @(
    "-m", "sime_agent", "run",
    "--server", $ServerUrl,
    "--agent-id", $AgentId,
    "--state-dir", $statePath
)
if ($Token) {
    $arguments += @("--token", $Token)
}

if ($Foreground) {
    # Run in this console so enrollment/heartbeat/collection lines are visible.
    Write-Host ("Starting SIME agent in foreground: server={0} agent={1}" -f $ServerUrl, $AgentId)
    Push-Location (Join-Path $RepoRoot "agent")
    try {
        & $pythonExe @arguments
    }
    finally {
        Pop-Location
    }
    exit $LASTEXITCODE
}

$process = Start-Process -FilePath $pythonExe `
    -ArgumentList $arguments `
    -WorkingDirectory (Join-Path $RepoRoot "agent") `
    -WindowStyle Hidden `
    -RedirectStandardOutput $outLog `
    -RedirectStandardError $errLog `
    -PassThru

Set-Content -LiteralPath $pidPath -Value ([string]$process.Id) -Encoding ASCII
if (-not $Quiet) {
    Write-Host ("SIME agent started (PID {0})." -f $process.Id)
    Write-Host ("  server : {0}" -f $ServerUrl)
    Write-Host ("  agent  : {0}" -f $AgentId)
    Write-Host ("  state  : {0}" -f $statePath)
    Write-Host ("  log    : {0}" -f (Join-Path $statePath "agent.log"))
    Write-Host "  status : python -m sime_agent status --state-dir $statePath"
    Write-Host "  UI     : python -m sime_agent ui --allow-control  (http://127.0.0.1:9080/)"
}
