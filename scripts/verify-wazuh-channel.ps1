# Read-only Wazuh channel verification for the SIME platform.
#
# Checks the end-to-end path:
#   agent group config -> Wazuh manager rules -> archives.json -> SIME API
#
#   powershell -ExecutionPolicy Bypass -File scripts\verify-wazuh-channel.ps1
#
# It changes nothing and needs the `security` profile running.
[CmdletBinding()]
param(
    [string]$ManagerContainer = "soc-wazuh-manager",
    [string]$ApiContainer = "soc-api",
    [string]$ApiUrl = "http://127.0.0.1:8000/api/v1/system/health",
    [int]$SampleSize = 5
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

function Show-Check {
    param([string]$State, [string]$Label, [string]$Value)
    $color = "Gray"
    if ($State -eq "PASS") { $color = "Green" }
    if ($State -eq "FAIL") { $color = "Red" }
    if ($State -eq "WARN") { $color = "Yellow" }
    Write-Host ("{0,-5} {1,-28} {2}" -f $State, $Label, $Value) -ForegroundColor $color
}

function Invoke-InManager {
    param([string]$Command)
    $output = & docker exec $ManagerContainer sh -lc $Command 2>&1
    return @{ ExitCode = $LASTEXITCODE; Output = ($output -join "`n").Trim() }
}

Show-Check "INFO" "manager container" $ManagerContainer

$inspect = & docker inspect -f "{{.State.Status}}" $ManagerContainer 2>$null
if ($LASTEXITCODE -ne 0) {
    Show-Check "FAIL" "docker inspect" "container not found; start the security profile"
    return
}
Show-Check "PASS" "container state" ([string]$inspect)

$logall = Invoke-InManager "grep -q 'logall_json>yes' /var/ossec/etc/ossec.conf"
Show-Check ($(if ($logall.ExitCode -eq 0) { "PASS" } else { "FAIL" })) `
    "archive every event" "logall_json=yes"

$rules = Invoke-InManager 'test -f /var/ossec/etc/rules/local_rules.xml'
Show-Check ($(if ($rules.ExitCode -eq 0) { "PASS" } else { "FAIL" })) `
    "local rules mounted" "/var/ossec/etc/rules/local_rules.xml"

$groups = Invoke-InManager 'for g in windows linux web; do test -f /var/ossec/etc/shared/$g/agent.conf || exit 1; done'
Show-Check ($(if ($groups.ExitCode -eq 0) { "PASS" } else { "FAIL" })) `
    "agent groups mounted" "windows linux web"

$archive = Invoke-InManager 'test -s /var/ossec/logs/archives/archives.json'
Show-Check ($(if ($archive.ExitCode -eq 0) { "PASS" } else { "WARN" })) `
    "archive has records" "archives.json"

$apiState = "WARN"
$apiValue = "API not reachable"
try {
    $health = Invoke-RestMethod -Uri $ApiUrl -TimeoutSec 6
    $apiState = "PASS"
    $apiValue = "status=" + [string]$health.status
}
catch {
    $apiValue = $_.Exception.Message
}
Show-Check $apiState "SIME API health" $apiValue

if ($archive.ExitCode -eq 0) {
    $tail = Invoke-InManager ("tail -n " + $SampleSize + " /var/ossec/logs/archives/archives.json")
    if ($tail.ExitCode -eq 0 -and $tail.Output) {
        Write-Host ""
        Write-Host "Recent archive samples:"
        foreach ($line in ($tail.Output -split "`n")) {
            if (-not $line.Trim()) { continue }
            try {
                $record = $line | ConvertFrom-Json
                $agent = "-"
                if ($null -ne $record.agent) { $agent = [string]$record.agent.name }
                $ruleId = "-"
                $level = "-"
                if ($null -ne $record.rule) {
                    $ruleId = [string]$record.rule.id
                    $level = [string]$record.rule.level
                }
                Write-Host ("  agent={0,-20} rule={1,-8} level={2,-3} location={3}" -f `
                    $agent, $ruleId, $level, [string]$record.location)
            }
            catch {
                Write-Host "  (unparseable archive line)"
            }
        }
    }
}

$envFile = Join-Path (Split-Path -Parent $PSScriptRoot) ".env"
if (Test-Path -LiteralPath $envFile) {
    $promotion = Select-String -LiteralPath $envFile -Pattern `
        "^WAZUH_ARCHIVE_(MIN_ALERT_LEVEL|SUPPRESS_RULE_IDS|SUPPRESS_GROUPS|ALERT_RULE_IDS|ALERT_GROUPS)="
    if ($promotion) {
        Write-Host ""
        Write-Host "Promotion policy from .env:"
        foreach ($item in $promotion) { Write-Host ("  " + $item.Line) }
    }
}
