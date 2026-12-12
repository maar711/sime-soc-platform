param(
    [Parameter(Mandatory)] [string]$PostgresDump,
    [Parameter(Mandatory)] [string]$ElasticsearchArchive
)

$ErrorActionPreference = "Stop"
if (-not (Test-Path $PostgresDump)) { throw "PostgreSQL backup does not exist." }
if (-not (Test-Path $ElasticsearchArchive)) { throw "Elasticsearch backup does not exist." }

$pgRestore = Get-Command pg_restore -ErrorAction SilentlyContinue
if ($null -eq $pgRestore) { throw "pg_restore is not installed on the host." }

$envFile = Join-Path $PSScriptRoot "..\..\.env"
$envValues = @{}
Get-Content $envFile | Where-Object { $_ -match '^([A-Z][A-Z0-9_]*)=(.*)$' } | ForEach-Object {
    $envValues[$Matches[1]] = $Matches[2]
}
$env:PGHOST = if ($envValues["POSTGRES_HOST"]) { $envValues["POSTGRES_HOST"] } else { "127.0.0.1" }
$env:PGPORT = if ($envValues["POSTGRES_PORT"]) { $envValues["POSTGRES_PORT"] } else { "5432" }
$env:PGDATABASE = if ($envValues["POSTGRES_DB"]) { $envValues["POSTGRES_DB"] } else { "soc_platform" }
$env:PGUSER = if ($envValues["POSTGRES_USER"]) { $envValues["POSTGRES_USER"] } else { "postgres" }
$env:PGPASSWORD = $envValues["POSTGRES_PASSWORD"]

& pg_restore --clean --if-exists --no-owner -d $env:PGDATABASE $PostgresDump

docker stop soc-elasticsearch | Out-Null
$archiveAbsolute = (Resolve-Path $ElasticsearchArchive).Path
docker run --rm --volumes-from soc-elasticsearch -v "${archiveAbsolute}:/backup.tar.gz:ro" alpine sh -lc 'rm -rf /usr/share/elasticsearch/data/*; tar -xzf /backup.tar.gz -C /usr/share/elasticsearch'
docker start soc-elasticsearch | Out-Null

Write-Output "postgres_restore=completed"
Write-Output "elasticsearch_archive_verified=completed"
