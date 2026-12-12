<#
.SYNOPSIS
    Install the SIME endpoint agent on Windows as a SYSTEM scheduled task.

.DESCRIPTION
    Copies the agent package, writes %ProgramData%\SIME\agent.json, and registers
    a task that starts at boot under SYSTEM (needed to read the Security log).
    If Python 3.9+ is not present, the official embeddable runtime is downloaded
    once, so the target machine does not need pip or an internet package feed.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\install-windows.ps1

    No -ServerUrl and no -Token are needed: the agent finds the platform on the
    LAN, enrolls itself, and stores a per-agent token. Use -ServerUrl for HTTPS
    or a routed network, and -Token only for the legacy shared-secret flow.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\install-windows.ps1 `
        -ServerUrl http://192.168.1.10:8081

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\install-windows.ps1 `
        -ServerUrl https://soc.lab.local -Token 0123abcd... -AgentId sime-dc-01
#>
[CmdletBinding()]
param(
    [string]$ServerUrl = "",

    [string]$Token = "",

    [string]$AgentId = "",
    [string]$InstallDir = (Join-Path $env:ProgramData "SIME\Agent"),
    [string]$StateDir = (Join-Path $env:ProgramData "SIME\state"),
    [string]$PythonPath = "",
    [switch]$NoPythonDownload,
    [string]$TaskName = "SIME Agent",
    [int]$InitialLookbackHours = 24,
    [int]$PollIntervalSeconds = 5,
    [switch]$EnableWindowsServiceChannels,
    [switch]$NoUI
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-PythonCandidate {
    param([string]$Exe)
    if (-not $Exe -or -not (Test-Path -LiteralPath $Exe)) { return $false }
    try {
        $result = & $Exe -c "import sys; print('ok' if sys.version_info >= (3, 9) else 'old')" 2>$null
        return ($LASTEXITCODE -eq 0 -and ([string]$result).Trim() -eq "ok")
    }
    catch { return $false }
}

function Resolve-Python {
    if ($PythonPath) {
        if (-not (Test-PythonCandidate -Exe $PythonPath)) {
            throw "The supplied -PythonPath is missing or older than Python 3.9: $PythonPath"
        }
        return (Resolve-Path -LiteralPath $PythonPath).Path
    }

    $pyLauncher = Get-Command py.exe -ErrorAction SilentlyContinue
    if ($pyLauncher) {
        try {
            $candidate = (& py.exe -3 -c "import sys; print(sys.executable)" 2>$null | Select-Object -First 1)
            if ($candidate -and (Test-PythonCandidate -Exe ([string]$candidate).Trim())) {
                return ([string]$candidate).Trim()
            }
        }
        catch { }
    }

    $python = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($python -and (Test-PythonCandidate -Exe $python.Source)) {
        return $python.Source
    }
    return $null
}

function Install-EmbeddedPython {
    param([string]$Destination)
    $version = "3.12.8"
    $zipPath = Join-Path $env:TEMP "python-$version-embed-amd64.zip"
    $url = "https://www.python.org/ftp/python/$version/python-$version-embed-amd64.zip"
    Write-Host "Python 3.9+ not found. Downloading the official embeddable runtime..."
    Invoke-WebRequest -Uri $url -OutFile $zipPath -UseBasicParsing
    New-Item -ItemType Directory -Path $Destination -Force | Out-Null
    Expand-Archive -LiteralPath $zipPath -DestinationPath $Destination -Force
    Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue

    # Paths in a ._pth file are relative to the directory containing
    # python.exe (`runtime`), not to the task's working directory. The package
    # lives one level up in `$InstallDir\sime_agent`, so `..` is required.
    $pth = Get-ChildItem -LiteralPath $Destination -Filter "python*._pth" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($pth) {
        $lines = @(Get-Content -LiteralPath $pth.FullName)
        foreach ($entry in @(".", "..")) {
            if ($lines -notcontains $entry) {
                Add-Content -LiteralPath $pth.FullName -Value $entry
                $lines += $entry
            }
        }
    }
    return (Join-Path $Destination "python.exe")
}

function Write-Utf8NoBom {
    param([string]$Path, [string]$Content)
    $encoding = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $encoding)
}

if (-not (Test-Administrator)) {
    throw "Run this installer from an elevated PowerShell session (Run as Administrator)."
}

$AgentRoot = Split-Path -Parent $PSScriptRoot
$PackageSource = Join-Path $AgentRoot "sime_agent"
if (-not (Test-Path -LiteralPath (Join-Path $PackageSource "__main__.py"))) {
    throw "Agent package not found next to this installer: $PackageSource"
}

New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
New-Item -ItemType Directory -Path $StateDir -Force | Out-Null

$PythonExe = Resolve-Python
if (-not $PythonExe) {
    if ($NoPythonDownload) {
        throw "Python 3.9+ is required. Install it, or pass -PythonPath C:\Python312\python.exe"
    }
    $PythonExe = Install-EmbeddedPython -Destination (Join-Path $InstallDir "runtime")
}
if (-not (Test-PythonCandidate -Exe $PythonExe)) {
    throw "Resolved Python is not usable: $PythonExe"
}
Write-Host "Python: $PythonExe"

$PackageDestination = Join-Path $InstallDir "sime_agent"
if (Test-Path -LiteralPath $PackageDestination) {
    Remove-Item -LiteralPath $PackageDestination -Recurse -Force
}
Copy-Item -LiteralPath $PackageSource -Destination $PackageDestination -Recurse -Force

# Fail the install now, not silently at boot, if the interpreter cannot see
# the package. This catches a broken embedded-runtime ._pth immediately.
Push-Location $InstallDir
try {
    & $PythonExe -c "import sime_agent" 2>$null
    if ($LASTEXITCODE -ne 0) {
        throw "The installed Python cannot import sime_agent from $InstallDir. Check the Python runtime and its ._pth file."
    }
}
finally {
    Pop-Location
}
Write-Host "Python can import the agent package."

if (-not $ServerUrl.Trim()) {
    Write-Host "No -ServerUrl given; searching the local network for the SIME platform..."
    $discovered = ""
    Push-Location $InstallDir
    try {
        $discovered = (& $PythonExe -m sime_agent discover --print-url 2>$null | Select-Object -Last 1)
    }
    finally {
        Pop-Location
    }
    if (-not $discovered) {
        # The platform may still be starting. "auto" makes the installed
        # service keep searching and enroll on its own — no token or address
        # for the operator to type.
        Write-Warning "Auto-discovery found no SIME platform yet. Installing with server=auto; the agent will keep retrying and connect when the platform is up."
        $ServerUrl = "auto"
    }
    else {
        $ServerUrl = ([string]$discovered).Trim()
        Write-Host "Discovered platform: $ServerUrl"
    }
}
if ($ServerUrl -ne "auto") {
    $ServerUrl = $ServerUrl.TrimEnd("/")
    if ($ServerUrl -notmatch '^https?://') {
        throw "ServerUrl must start with http:// or https://, or be 'auto'"
    }
}

if (-not $AgentId.Trim()) {
    $shortHost = $env:COMPUTERNAME.ToLowerInvariant()
    $AgentId = "sime-" + ($shortHost -replace '[^a-z0-9_.-]', '-')
}

$ConfigPath = Join-Path (Join-Path $env:ProgramData "SIME") "agent.json"
# Firewall + client DNS/DHCP/VPN are collected by default so a single Windows
# host ships more than Security/System/Application. Channels that do not exist
# on this SKU are skipped at read time, not treated as fatal.
$windowsChannels = @(
    "Security",
    "System",
    "Application",
    "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
    "Microsoft-Windows-Windows Firewall With Advanced Security/ConnectionSecurity",
    "Microsoft-Windows-DNS-Client/Operational",
    "Microsoft-Windows-DHCPv6-Client/Operational",
    "Microsoft-Windows-VPN/Operational",
    "Microsoft-Windows-RemoteAccess/Operational",
    "Microsoft-Windows-Sysmon/Operational",
    "Microsoft-Windows-PowerShell/Operational",
    "Windows PowerShell",
    "Microsoft-Windows-Windows Defender/Operational",
    "Microsoft-Windows-TaskScheduler/Operational",
    "Microsoft-Windows-WMI-Activity/Operational"
)
$channelSourceTypes = [ordered]@{
    "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall"            = "firewall"
    "Microsoft-Windows-Windows Firewall With Advanced Security/ConnectionSecurity"  = "firewall"
    "Microsoft-Windows-DNS-Client/Operational"                                      = "dns"
    "Microsoft-Windows-DHCPv6-Client/Operational"                                   = "dhcp"
    "Microsoft-Windows-VPN/Operational"                                             = "vpn"
    "Microsoft-Windows-RemoteAccess/Operational"                                    = "vpn"
}
if ($EnableWindowsServiceChannels) {
    $windowsChannels += @(
        "Microsoft-Windows-DNS-Server/Audit",
        "Microsoft-Windows-DNS-Server/Operational",
        "Microsoft-Windows-DHCP-Server/Operational",
        "Microsoft-Windows-DHCP-Server/Admin"
    )
    $channelSourceTypes["Microsoft-Windows-DNS-Server/Audit"] = "dns"
    $channelSourceTypes["Microsoft-Windows-DNS-Server/Operational"] = "dns"
    $channelSourceTypes["Microsoft-Windows-DHCP-Server/Operational"] = "dhcp"
    $channelSourceTypes["Microsoft-Windows-DHCP-Server/Admin"] = "dhcp"
}
$config = [ordered]@{
    server_url                 = $ServerUrl
    token                      = $Token
    agent_id                   = $AgentId
    hostname                   = $env:COMPUTERNAME
    state_dir                  = $StateDir
    poll_interval_seconds      = $PollIntervalSeconds
    batch_size                 = 200
    heartbeat_interval_seconds = 60
    request_timeout_seconds    = 30
    verify_tls                 = ($ServerUrl -eq "auto") -or $ServerUrl.StartsWith("https://")
    log_level                  = "INFO"
    windows                    = [ordered]@{
        enabled                = $true
        channels               = $windowsChannels
        channel_source_types   = $channelSourceTypes
        initial_lookback_hours = $InitialLookbackHours
    }
    journald                   = [ordered]@{ enabled = $false }
    files                      = @()
}
Write-Utf8NoBom -Path $ConfigPath -Content ($config | ConvertTo-Json -Depth 8)

# The token file is readable only by SYSTEM and the local Administrators group.
& icacls.exe $ConfigPath /inheritance:r /grant:r "*S-1-5-18:(R)" "*S-1-5-32-544:(R)" | Out-Null
& icacls.exe $StateDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null

$arguments = "-m sime_agent run --config `"$ConfigPath`""
$action = New-ScheduledTaskAction -Execute $PythonExe -Argument $arguments -WorkingDirectory $InstallDir
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -RestartCount 999 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -MultipleInstances IgnoreNew

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $action `
    -Trigger $trigger `
    -Principal $principal `
    -Settings $settings `
    -Description "SIME endpoint agent: ships Windows Event Logs to the SOC platform." `
    -Force | Out-Null

Start-ScheduledTask -TaskName $TaskName | Out-Null

Write-Host ""
Write-Host "SIME agent installed."
Write-Host "  Config : $ConfigPath"
Write-Host "  State  : $StateDir"
Write-Host "  Task   : $TaskName (runs as SYSTEM)"
Write-Host "  Logs   : $(Join-Path $StateDir 'agent.log')"
Write-Host ""
Write-Host "Running a connectivity check (the agent enrolls automatically if needed)..."
Push-Location $InstallDir
try {
    & $PythonExe -m sime_agent doctor --config $ConfigPath
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "Doctor reported a problem. The scheduled task keeps retrying; check enrollment and the log above."
    }
}
finally {
    Pop-Location
}

# Owner-facing status UI: a small local page on http://127.0.0.1:9080/.
# It runs as SYSTEM at startup so it can read the agent's restricted config,
# state and log; the employee only opens the loopback URL. It is view-only:
# no local user can stop the agent through it.
$uiTaskName = "SIME Agent UI"
$uiArguments = "-m sime_agent ui --config `"$ConfigPath`" --no-browser --port 9080"
$uiAction = New-ScheduledTaskAction -Execute $PythonExe -Argument $uiArguments -WorkingDirectory $InstallDir
$uiTrigger = @(
    (New-ScheduledTaskTrigger -AtStartUp),
    (New-ScheduledTaskTrigger -AtLogOn)
)
$uiPrincipal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$uiSettings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -RestartCount 999 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -MultipleInstances IgnoreNew

if (-not $NoUI) {
    Register-ScheduledTask `
        -TaskName $uiTaskName `
        -Action $uiAction `
        -Trigger $uiTrigger `
        -Principal $uiPrincipal `
        -Settings $uiSettings `
        -Description "SIME endpoint agent local status UI (http://127.0.0.1:9080/)." `
        -Force | Out-Null
    Start-ScheduledTask -TaskName $uiTaskName | Out-Null
}

# A plain .url shortcut only opens the local page; no script runs in the user
# session, so the employee needs no Administrator rights.
if (-not $NoUI) {
    $urlContent = "[InternetShortcut]`r`nURL=http://127.0.0.1:9080/`r`n"
    $shortcutTargets = @(
        (Join-Path (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs") "SIME Agent Status.url"),
        (Join-Path (Join-Path $env:PUBLIC "Desktop") "SIME Agent Status.url")
    )
    foreach ($shortcutPath in $shortcutTargets) {
        try {
            $shortcutDir = Split-Path -Parent $shortcutPath
            New-Item -ItemType Directory -Path $shortcutDir -Force | Out-Null
            Set-Content -LiteralPath $shortcutPath -Value $urlContent -Encoding ASCII
        }
        catch {
            Write-Warning "Could not create the shortcut ${shortcutPath}: $_"
        }
    }
}

Write-Host ""
Write-Host "Status UI : http://127.0.0.1:9080/  (connection + network + collection)"
Write-Host "CLI status: cd `"$InstallDir`"; & `"$PythonExe`" -m sime_agent status --config `"$ConfigPath`""
Write-Host "Verify in the platform: Sources health should show this host within one heartbeat interval."
Write-Host "Optional test event: cd `"$InstallDir`"; & `"$PythonExe`" -m sime_agent test --config `"$ConfigPath`" --send-test-event"

if (-not $NoUI) {
    # Wait for the UI task to bind the loopback port, then open the page.
    for ($attempt = 0; $attempt -lt 10; $attempt++) {
        if (Test-NetConnection -ComputerName 127.0.0.1 -Port 9080 -InformationLevel Quiet -WarningAction SilentlyContinue) {
            break
        }
        Start-Sleep -Seconds 1
    }
    Start-Process "http://127.0.0.1:9080/"
}
