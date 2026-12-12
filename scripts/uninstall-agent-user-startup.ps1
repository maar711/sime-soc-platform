[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$startup = [Environment]::GetFolderPath("Startup")
$shortcutPath = Join-Path $startup "SIME Agent.lnk"
if (Test-Path -LiteralPath $shortcutPath) {
    Remove-Item -LiteralPath $shortcutPath -Force
    Write-Host ("Removed startup shortcut: {0}" -f $shortcutPath)
}

$base = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { $env:USERPROFILE }
$pidPath = Join-Path $base "SIME\state\agent.pid"
if (Test-Path -LiteralPath $pidPath) {
    $agentPid = 0
    [void][int]::TryParse((Get-Content -LiteralPath $pidPath -Raw).Trim(), [ref]$agentPid)
    if ($agentPid -gt 0) {
        Stop-Process -Id $agentPid -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath $pidPath -Force -ErrorAction SilentlyContinue
    Write-Host "Stopped the running SIME agent."
}
