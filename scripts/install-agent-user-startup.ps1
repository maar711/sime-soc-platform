[CmdletBinding()]
param(
    [switch]$NoStart
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$startScript = Join-Path $PSScriptRoot "start-sime-agent.ps1"
$startup = [Environment]::GetFolderPath("Startup")
$shortcutPath = Join-Path $startup "SIME Agent.lnk"

if (-not (Test-Path -LiteralPath $startScript)) {
    throw "start-sime-agent.ps1 غير موجود."
}

$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($shortcutPath)
$shortcut.TargetPath = (Get-Command powershell.exe).Source
$shortcut.Arguments = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$startScript`" -Quiet"
$shortcut.WorkingDirectory = $RepoRoot
$shortcut.Description = "SIME endpoint agent - continuous Windows log collection"
$shortcut.Save()

Write-Host ("Created startup shortcut: {0}" -f $shortcutPath)
Write-Host "The agent will start automatically next time you sign in."

if (-not $NoStart) {
    & $startScript
}
