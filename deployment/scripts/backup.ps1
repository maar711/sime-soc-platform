param(
    [string]$BackupDir = (Join-Path $PSScriptRoot "..\..\backups")
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$pgFile = Join-Path $BackupDir ("postgres-$stamp.dump")
$esFile = Join-Path $BackupDir ("elasticsearch-$stamp.tar.gz")

docker exec soc-api python -m app.cli export-policies 1>$null

$pgDump = Get-Command pg_dump -ErrorAction SilentlyContinue
if ($null -eq $pgDump) {
    throw "pg_dump is not installed on the host."
}

$envFile = Join-Path $PSScriptRoot "..\..\.env"
if (-not (Test-Path $envFile)) {
    throw "Missing repository .env file."
}
$envValues = @{}
Get-Content $envFile | Where-Object { $_ -match '^([A-Z][A-Z0-9_]*)=(.*)$' } | ForEach-Object {
    $envValues[$Matches[1]] = $Matches[2]
}

$env:PGHOST = if ($envValues["POSTGRES_HOST"]) { $envValues["POSTGRES_HOST"] } else { "127.0.0.1" }
$env:PGPORT = if ($envValues["POSTGRES_PORT"]) { $envValues["POSTGRES_PORT"] } else { "5432" }
$env:PGDATABASE = if ($envValues["POSTGRES_DB"]) { $envValues["POSTGRES_DB"] } else { "soc_platform" }
$env:PGUSER = if ($envValues["POSTGRES_USER"]) { $envValues["POSTGRES_USER"] } else { "postgres" }
$env:PGPASSWORD = $envValues["POSTGRES_PASSWORD"]
& pg_dump -Fc -f $pgFile

docker exec soc-elasticsearch sh -lc 'tar -czf /tmp/soc-elasticsearch-backup.tar.gz -C /usr/share/elasticsearch data' | Out-Null
docker cp soc-elasticsearch:/tmp/soc-elasticsearch-backup.tar.gz $esFile

Write-Output "postgres_backup=$pgFile"
Write-Output "elasticsearch_backup=$esFile"
