$ErrorActionPreference = 'Stop'

$repositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$envPath = Join-Path $repositoryRoot '.env'
$generatedPath = Join-Path $PSScriptRoot 'generated'
$certsPath = Join-Path $PSScriptRoot 'certs'

if (-not (Test-Path $envPath)) {
    throw 'Root .env is missing. Create it from .env.example before continuing.'
}

$envText = [System.IO.File]::ReadAllText($envPath)

function Get-LocalEnvValue {
    param([string]$Name)

    $pattern = "(?m)^[ \t]*$([regex]::Escape($Name))[ \t]*=[ \t]*(.*?)[ \t]*$"
    $matches = [regex]::Matches($script:envText, $pattern)
    if ($matches.Count -gt 1) {
        throw "The .env file has duplicate entries for $Name."
    }
    if ($matches.Count -eq 0) {
        return $null
    }

    $value = $matches[0].Groups[1].Value.Trim()
    if ($value.Length -ge 2 -and (($value[0] -eq '"' -and $value[$value.Length - 1] -eq '"') -or ($value[0] -eq "'" -and $value[$value.Length - 1] -eq "'"))) {
        return $value.Substring(1, $value.Length - 2)
    }

    return ($value -replace '\s+#.*$', '').Trim()
}

function New-LocalSecret {
    $bytes = New-Object byte[] 32
    $generator = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $generator.GetBytes($bytes)
    }
    finally {
        $generator.Dispose()
    }

    return [System.BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
}

function Set-LocalEnvValue {
    param(
        [string]$Name,
        [string]$Value
    )

    $pattern = "(?m)^[ \t]*$([regex]::Escape($Name))[ \t]*=.*$"
    if ([regex]::IsMatch($script:envText, $pattern)) {
        $script:envText = [regex]::Replace($script:envText, $pattern, "$Name=$Value")
    }
    else {
        if ($script:envText.Length -gt 0 -and -not $script:envText.EndsWith("`n")) {
            $script:envText += "`r`n"
        }
        $script:envText += "$Name=$Value`r`n"
    }
}

foreach ($name in @('WAZUH_INDEXER_PASSWORD', 'WAZUH_DASHBOARD_SERVICE_PASSWORD')) {
    $value = Get-LocalEnvValue $name
    if ([string]::IsNullOrWhiteSpace($value) -or $value -match '^(generated-by-prepare-dashboard|change-me|replace-with)') {
        Set-LocalEnvValue $name (New-LocalSecret)
    }
}

$apiPassword = Get-LocalEnvValue 'WAZUH_API_PASSWORD'
$apiUsername = Get-LocalEnvValue 'WAZUH_API_USER'
if ([string]::IsNullOrWhiteSpace($apiPassword)) {
    throw 'WAZUH_API_PASSWORD must be set in the ignored root .env file.'
}
if ([string]::IsNullOrWhiteSpace($apiUsername)) {
    $apiUsername = 'wazuh-wui'
}

[System.IO.File]::WriteAllText($envPath, $envText, (New-Object System.Text.UTF8Encoding($false)))

function Get-WazuhPasswordHash {
    param([string]$Name)

    $password = Get-LocalEnvValue $Name
    [System.Environment]::SetEnvironmentVariable($Name, $password, [System.EnvironmentVariableTarget]::Process)
    $previousErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $pythonScript = 'import bcrypt, os, sys; print(bcrypt.hashpw(os.environ[sys.argv[1]].encode(), bcrypt.gensalt(rounds=12)).decode())'
        $pythonResult = & python -c $pythonScript $Name 2>&1
        $pythonExitCode = $LASTEXITCODE
        if ($pythonExitCode -eq 0) {
            $pythonHash = $pythonResult | Where-Object { $_ -match '^\$2[aby]\$\d+\$[./A-Za-z0-9]{53}$' } | Select-Object -Last 1
            if (-not [string]::IsNullOrWhiteSpace($pythonHash)) {
                return $pythonHash
            }
        }

        $result = & docker run --rm --env $Name wazuh/wazuh-indexer:4.9.2 bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -env $Name 2>&1
        $dockerExitCode = $LASTEXITCODE
        if ($dockerExitCode -ne 0) {
            throw "Could not generate the $Name password hash with the Wazuh Indexer image."
        }

        $hash = $result | Where-Object { $_ -match '^\$2[aby]\$\d+\$[./A-Za-z0-9]{53}$' } | Select-Object -Last 1
        if ([string]::IsNullOrWhiteSpace($hash)) {
            throw "The Wazuh Indexer hash utility returned no bcrypt hash for $Name."
        }

        return $hash
    }
    finally {
        [System.Environment]::SetEnvironmentVariable($Name, $null, [System.EnvironmentVariableTarget]::Process)
        $ErrorActionPreference = $previousErrorActionPreference
    }
}

New-Item -ItemType Directory -Force -Path $generatedPath, $certsPath | Out-Null

$adminHash = Get-WazuhPasswordHash 'WAZUH_INDEXER_PASSWORD'
$dashboardHash = Get-WazuhPasswordHash 'WAZUH_DASHBOARD_SERVICE_PASSWORD'
$internalUsers = @'
---
_meta:
  type: "internalusers"
  config_version: 2
admin:
  hash: "__ADMIN_HASH__"
  reserved: true
  backend_roles:
    - "admin"
  description: "Local Wazuh Dashboard administrator"
kibanaserver:
  hash: "__DASHBOARD_HASH__"
  reserved: true
  description: "Wazuh Dashboard service account"
'@
$internalUsers = $internalUsers.Replace('__ADMIN_HASH__', $adminHash).Replace('__DASHBOARD_HASH__', $dashboardHash)
[System.IO.File]::WriteAllText((Join-Path $generatedPath 'internal_users.yml'), $internalUsers, (New-Object System.Text.UTF8Encoding($false)))

$apiPasswordYaml = ConvertTo-Json -InputObject $apiPassword -Compress
$apiUsernameYaml = ConvertTo-Json -InputObject $apiUsername -Compress
$wazuhApiConfig = @"
hosts:
  - 1513629884013:
      url: "https://wazuh.manager"
      port: 55000
      username: $apiUsernameYaml
      password: $apiPasswordYaml
      run_as: false
"@
[System.IO.File]::WriteAllText((Join-Path $generatedPath 'wazuh.yml'), $wazuhApiConfig, (New-Object System.Text.UTF8Encoding($false)))

Write-Output 'Generated local Wazuh dashboard credentials and configuration. Secrets remain in the ignored .env and generated/ files.'
if (-not (Test-Path (Join-Path $certsPath 'root-ca.pem'))) {
    Write-Output 'Next, generate certificates with the documented wazuh-certs-generator compose command.'
}
