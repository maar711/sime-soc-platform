[CmdletBinding()]
param(
    [string]$ApiBaseUrl = "https://localhost:8000/api/v1",
    [string]$StatePath = (Join-Path $env:LOCALAPPDATA "SocPlatform\windows-eventlog-state.json"),
    [ValidateRange(1, 2000)]
    [int]$BatchSize = 100,
    [ValidateRange(1, 3600)]
    [int]$PollIntervalSeconds = 5,
    [ValidateRange(1, 300)]
    [int]$InitialLookbackHours = 24,
    [ValidateRange(1, 300)]
    [int]$MaxRetryDelaySeconds = 30,
    [string]$CredentialFile,
    [PSCredential]$Credential
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($env:SOC_API_BASE_URL -and $ApiBaseUrl -eq "https://localhost:8000/api/v1") {
    $ApiBaseUrl = $env:SOC_API_BASE_URL
}

$apiUri = [Uri]$ApiBaseUrl
if (-not $apiUri.IsAbsoluteUri -or
    ($apiUri.Scheme -ne "https" -and -not ($apiUri.Scheme -eq "http" -and $apiUri.IsLoopback))) {
    throw "Use HTTPS for remote SOC endpoints. HTTP is allowed only for a loopback endpoint."
}
if ($apiUri.UserInfo -or $apiUri.Query -or $apiUri.Fragment) {
    throw "Do not place credentials, query parameters, or fragments in the API URL."
}
$ApiBaseUrl = $ApiBaseUrl.TrimEnd("/")
$script:AccessToken = $null
$script:RefreshToken = $null
$script:State = @{}
$script:Channels = @("Security", "System", "Application")
$script:CollectorId = "windows-eventlog:$env:COMPUTERNAME"
$script:StateDirectory = Split-Path -Parent $StatePath

function Get-HttpStatusCode {
    param([System.Management.Automation.ErrorRecord]$ErrorRecord)

    try {
        return [int]$ErrorRecord.Exception.Response.StatusCode.value__
    }
    catch {
        try {
            return [int]$ErrorRecord.Exception.Response.StatusCode
        }
        catch {
            return 0
        }
    }
}

function Invoke-SocJson {
    param(
        [Parameter(Mandatory)]
        [string]$Path,
        [Parameter(Mandatory)]
        [hashtable]$Body
    )

    $json = ConvertTo-Json -InputObject $Body -Depth 10 -Compress
    return Invoke-RestMethod `
        -Method Post `
        -Uri "$ApiBaseUrl/$Path" `
        -ContentType "application/json" `
        -Headers @{ Authorization = "Bearer $script:AccessToken" } `
        -Body $json `
        -TimeoutSec 30
}

function Set-TokenPair {
    param([Parameter(Mandatory)]$TokenPair)

    if (-not $TokenPair.access_token -or -not $TokenPair.refresh_token) {
        throw "The SOC authentication response did not contain both tokens."
    }
    $script:AccessToken = [string]$TokenPair.access_token
    $script:RefreshToken = [string]$TokenPair.refresh_token
}

function Connect-SocApi {
    param([Parameter(Mandatory)][PSCredential]$UserCredential)

    $password = $UserCredential.GetNetworkCredential().Password
    try {
        $pair = Invoke-RestMethod `
            -Method Post `
            -Uri "$ApiBaseUrl/auth/login" `
            -ContentType "application/json" `
            -Body (ConvertTo-Json -InputObject @{
                username = $UserCredential.UserName
                password = $password
            } -Compress) `
            -TimeoutSec 30
        Set-TokenPair -TokenPair $pair
    }
    finally {
        $password = $null
    }
}

function Update-SocTokens {
    $pair = Invoke-RestMethod `
        -Method Post `
        -Uri "$ApiBaseUrl/auth/refresh" `
        -ContentType "application/json" `
        -Body (ConvertTo-Json -InputObject @{ refresh_token = $script:RefreshToken } -Compress) `
        -TimeoutSec 30
    Set-TokenPair -TokenPair $pair
}

function Send-BatchWithRetry {
    param(
        [Parameter(Mandatory)]
        [hashtable]$Payload
    )

    $delay = 1
    $refreshedAfterUnauthorized = $false
    while ($true) {
        try {
            return Invoke-SocJson -Path "ingest/raw/batch" -Body $Payload
        }
        catch {
            $status = Get-HttpStatusCode -ErrorRecord $_
            if ($status -eq 401 -and -not $refreshedAfterUnauthorized) {
                Update-SocTokens
                $refreshedAfterUnauthorized = $true
                continue
            }
            if ($status -ge 400 -and $status -lt 500 -and $status -ne 429) {
                throw "SOC rejected the event batch (HTTP $status); the local cursor was not advanced."
            }

            Write-Warning "SOC batch delivery failed (HTTP $status). Retrying in $delay second(s); the local cursor is unchanged."
            Start-Sleep -Seconds $delay
            $delay = [Math]::Min($MaxRetryDelaySeconds, $delay * 2)
            $refreshedAfterUnauthorized = $false
        }
    }
}

function Get-InitialRecordId {
    param([Parameter(Mandatory)][string]$Channel)

    $startTime = (Get-Date).AddHours(-$InitialLookbackHours)
    try {
        $firstRecent = Get-WinEvent `
            -FilterHashtable @{ LogName = $Channel; StartTime = $startTime } `
            -Oldest `
            -MaxEvents 1 `
            -ErrorAction Stop
        return [long]$firstRecent.RecordId - 1
    }
    catch {
        if ($_.FullyQualifiedErrorId -notlike "*NoMatchingEventsFound*") {
            throw
        }
    }

    try {
        $latest = Get-WinEvent -LogName $Channel -MaxEvents 1 -ErrorAction Stop
        return [long]$latest.RecordId
    }
    catch {
        if ($_.FullyQualifiedErrorId -like "*NoMatchingEventsFound*") {
            return [long]0
        }
        throw
    }
}

function Get-EventBatch {
    param(
        [Parameter(Mandatory)][string]$Channel,
        [Parameter(Mandatory)][long]$AfterRecordId
    )

    $xpath = "*[System[EventRecordID > $AfterRecordId]]"
    try {
        return @(
            Get-WinEvent `
                -LogName $Channel `
                -FilterXPath $xpath `
                -Oldest `
                -MaxEvents $BatchSize `
                -ErrorAction Stop
        )
    }
    catch {
        if ($_.FullyQualifiedErrorId -like "*NoMatchingEventsFound*") {
            return @()
        }
        throw
    }
}

function ConvertTo-SocEventLine {
    param(
        [Parameter(Mandatory)]
        [System.Diagnostics.Eventing.Reader.EventRecord]$Record,
        [Parameter(Mandatory)]
        [string]$Channel
    )

    [xml]$xml = $Record.ToXml()
    $data = [ordered]@{}
    $dataNodes = $xml.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']")
    $index = 0
    foreach ($node in $dataNodes) {
        $name = $node.GetAttribute("Name")
        if (-not $name) {
            $name = "Data_$index"
        }
        $index++
        if ($data.Contains($name)) {
            $data[$name] = @($data[$name]) + @($node.InnerText)
        }
        else {
            $data[$name] = $node.InnerText
        }
    }

    $recordTime = $Record.TimeCreated
    $message = $null
    try {
        $message = [string]$Record.Message
    }
    catch {
        $message = $null
    }
    $entry = [ordered]@{
        Timestamp = if ($recordTime) { $recordTime.ToUniversalTime().ToString("o") } else { $null }
        EventID = [string]$Record.Id
        Channel = $Channel
        Computer = [string]$Record.MachineName
        Provider = [string]$Record.ProviderName
        Level = [string]$Record.LevelDisplayName
        RecordId = [long]$Record.RecordId
        Data = $data
        Message = $message
    }
    return ConvertTo-Json -InputObject $entry -Depth 10 -Compress
}

function Save-State {
    $directory = Split-Path -Parent $StatePath
    if ($directory -and -not (Test-Path -LiteralPath $directory)) {
        [void](New-Item -ItemType Directory -Path $directory -Force)
    }
    $stateJson = ConvertTo-Json -InputObject $script:State -Depth 5
    $stateTempPath = "$StatePath.$PID.tmp"
    [System.IO.File]::WriteAllText(
        $stateTempPath,
        $stateJson,
        (New-Object System.Text.UTF8Encoding($false))
    )
    Move-Item -LiteralPath $stateTempPath -Destination $StatePath -Force
}

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

try {
    if (-not (Test-Administrator)) {
        throw "Run this collector from an elevated PowerShell session to read the Security event log."
    }

    if ($CredentialFile) {
        if (-not (Test-Path -LiteralPath $CredentialFile)) {
            throw "The protected SOC credential file is missing."
        }
        $Credential = Import-CliXml -Path $CredentialFile
    }
    elseif (-not $Credential) {
        $Credential = Get-Credential -Message "SOC account with events:write permission"
    }
    if (-not $Credential) {
        throw "A SOC credential is required."
    }

    if (-not (Test-Path -LiteralPath $StatePath)) {
        $script:State = @{}
    }
    else {
        $loadedState = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
        foreach ($property in $loadedState.PSObject.Properties) {
            $script:State[$property.Name] = [long]$property.Value
        }
    }

    Connect-SocApi -UserCredential $Credential
    Write-Host "Windows event collector started for Security, System, and Application."

    foreach ($channel in $script:Channels) {
        if (-not $script:State.ContainsKey($channel)) {
            $script:State[$channel] = Get-InitialRecordId -Channel $channel
        }
    }
    Save-State

    while ($true) {
        foreach ($channel in $script:Channels) {
            $events = Get-EventBatch -Channel $channel -AfterRecordId ([long]$script:State[$channel])
            if ($events.Count -eq 0) {
                continue
            }

            $lines = @(
                foreach ($record in $events) {
                    ConvertTo-SocEventLine -Record $record -Channel $channel
                }
            )
            $payload = @{
                source_type = "windows"
                lines = $lines
                collector_id = $script:CollectorId
                collector_type = "api_push"
                source_hostname = $env:COMPUTERNAME
                original_format = "json"
            }
            $result = Send-BatchWithRetry -Payload $payload
            if ([int]$result.raw_written -ne $lines.Count -or [int]$result.failed -gt 0) {
                throw "SOC did not persist every event in the $channel batch; the local cursor was not advanced."
            }

            $script:State[$channel] = [long]$events[-1].RecordId
            Save-State
            Write-Host ("Delivered {0} {1} event(s); accepted={2}, quarantined={3}, cursor={4}." -f `
                $lines.Count, $channel, $result.accepted, $result.quarantined, $script:State[$channel])
        }
        Start-Sleep -Seconds $PollIntervalSeconds
    }
}
finally {
    $script:AccessToken = $null
    $script:RefreshToken = $null
    $Credential = $null
}
