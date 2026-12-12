[CmdletBinding()]
param(
    [switch]$Build,
    [switch]$SkipAgent,
    [switch]$OpenBrowser,
    [int]$WaitSeconds = 120
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$ComposeFile = Join-Path $RepoRoot "docker\docker-compose.yml"
$EnvPath = Join-Path $RepoRoot ".env"

function Test-DockerReady {
    & docker info *> $null
    return $?
}

function Start-DockerDesktop {
    if (Test-DockerReady) { return }
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA "Programs\DockerDesktop\Docker Desktop.exe"),
        "C:\Program Files\Docker\Docker\Docker Desktop.exe"
    )
    $exe = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $exe) {
        throw "Docker غير مثبّت. ثبّت Docker Desktop أو شغّل الخدمات يدوياً."
    }
    Write-Host "Starting Docker Desktop..."
    Start-Process -FilePath $exe | Out-Null
    for ($attempt = 0; $attempt -lt 90; $attempt++) {
        Start-Sleep -Seconds 3
        if (Test-DockerReady) {
            Write-Host "Docker is ready."
            return
        }
    }
    throw "Docker Desktop لم يصبح جاهزاً خلال 4.5 دقائق."
}

function Wait-Http {
    param([string]$Url, [int]$Seconds)
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        try {
            $response = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 4
            if ($response.StatusCode -ge 200 -and $response.StatusCode -lt 500) { return $true }
        }
        catch {
            Start-Sleep -Seconds 2
        }
    }
    return $false
}

if (-not (Test-Path -LiteralPath $EnvPath)) {
    Copy-Item -LiteralPath (Join-Path $RepoRoot ".env.example") -Destination $EnvPath
}

Start-DockerDesktop

# Allow LAN agents/devices to reach 8081 (agent), 514/601 (syslog). When not
# elevated, do not fail the whole start — warn instead.
try {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($isAdmin) {
        Write-Host "Opening SOC ingest ports for the local network..."
        & (Join-Path $PSScriptRoot "enable-soc-ingest-firewall.ps1") -Confirm:$false | Out-Null
    }
    else {
        Write-Warning "Firewall not opened (not elevated). Run scripts\enable-soc-ingest-firewall.ps1 once from an elevated PowerShell so LAN agents can reach port 8081."
    }
}
catch {
    Write-Warning "Firewall setup skipped: $_"
}

# "collectors" يشغّل syslog-ng + Filebeat: بدونهما لا يستطيع أي جهاز شبكة
# (سويتش/راوتر/جدار/MikroTik) إرسال سجلاته إلى المنصة على 514/601.
$composeArgs = @(
    "compose", "-f", $ComposeFile,
    "--env-file", $EnvPath,
    "--profile", "core", "--profile", "app", "--profile", "collectors",
    "up", "-d"
)
if ($Build) { $composeArgs += "--build" }

# Build the backend image from the current source before starting. Without
# this, a previously pulled ghcr.io image can predate agent enrollment and the
# agent will be forced to ask for a token. Docker layer caching keeps this fast.
Write-Host "Building backend image (agent enrollment + discovery routes)..."
$buildArgs = @(
    "compose", "-f", $ComposeFile,
    "--env-file", $EnvPath,
    "--profile", "app",
    "build", "api", "agent-ingest"
)
& docker @buildArgs
if ($LASTEXITCODE -ne 0) { throw "backend image build failed." }

Write-Host "Starting SIME platform..."
& docker @composeArgs
if ($LASTEXITCODE -ne 0) { throw "docker compose up failed." }

Write-Host "Waiting for the dashboard..."
if (-not (Wait-Http -Url "http://127.0.0.1:5173" -Seconds $WaitSeconds)) {
    throw "الواجهة لم تستجب على http://127.0.0.1:5173 خلال $WaitSeconds ثانية. راجع: docker compose logs frontend api"
}

if (-not $SkipAgent) {
    Write-Host "Starting the local SIME agent (continuous Windows log collection)..."
    & (Join-Path $PSScriptRoot "start-sime-agent.ps1")
}

Write-Host ""
Write-Host "SIME is running:"
Write-Host "  UI       : http://127.0.0.1:5173"
Write-Host "  API      : http://127.0.0.1:8000/api/v1"
Write-Host "  Agent    : http://127.0.0.1:8081/healthz"
Write-Host "  Data     : http://127.0.0.1:5173/data-products"
Write-Host ""
Write-Host "The agent keeps sending new System/Application events. For Security Event Log,"
Write-Host "run scripts\onboard-soc-agent.ps1 from an elevated PowerShell once."

if ($OpenBrowser) {
    Start-Process "http://127.0.0.1:5173"
}
