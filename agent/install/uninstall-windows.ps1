<#
.SYNOPSIS
    Remove the SIME endpoint agent scheduled task from Windows.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\uninstall-windows.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\uninstall-windows.ps1 -Purge
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:ProgramData "SIME\Agent"),
    [string]$StateDir = (Join-Path $env:ProgramData "SIME\state"),
    [string]$TaskName = "SIME Agent",
    [switch]$Purge,
    [switch]$Yes
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this uninstaller from an elevated PowerShell session."
}

if (-not $Yes) {
    $confirmed = $false
    try {
        Add-Type -AssemblyName System.Windows.Forms
        $answer = [System.Windows.Forms.MessageBox]::Show(
            "Stop and remove the SIME agent from this machine?",
            "SIME Agent",
            [System.Windows.Forms.MessageBoxButtons]::YesNo,
            [System.Windows.Forms.MessageBoxIcon]::Warning
        )
        $confirmed = ($answer -eq [System.Windows.Forms.DialogResult]::Yes)
    }
    catch {
        $answer = Read-Host "Stop and remove the SIME agent from this machine? [y/N]"
        $confirmed = ($answer -match '^(y|yes)$')
    }
    if (-not $confirmed) {
        Write-Host "Cancelled. The agent is still running."
        exit 0
    }
}

if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Write-Host "Stopping the agent task..."
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Host "Agent stopped and task removed: $TaskName"
}
else {
    Write-Host "Agent task was not installed."
}

$shortcutPath = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\SIME Agent Status.lnk"
if (Test-Path -LiteralPath $shortcutPath) {
    Remove-Item -LiteralPath $shortcutPath -Force
    Write-Host "Removed status shortcut."
}

if (Test-Path -LiteralPath $InstallDir) {
    Remove-Item -LiteralPath $InstallDir -Recurse -Force
    Write-Host "Removed: $InstallDir"
}

if ($Purge) {
    if (Test-Path -LiteralPath $StateDir) {
        Remove-Item -LiteralPath $StateDir -Recurse -Force
        Write-Host "Removed: $StateDir"
    }
    $configPath = Join-Path (Join-Path $env:ProgramData "SIME") "agent.json"
    if (Test-Path -LiteralPath $configPath) {
        Remove-Item -LiteralPath $configPath -Force
        Write-Host "Removed: $configPath"
    }
}
else {
    Write-Host "Kept checkpoints ($StateDir) and config ($(Join-Path $env:ProgramData 'SIME\agent.json')). Use -Purge to delete them."
}
