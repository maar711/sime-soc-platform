# ============================================================================
# SOC Platform - توليد أسرار جديدة بعد أي كشف (الخطوة 25)
# ============================================================================
# لا يعدّل .env تلقائياً: الكتابة العمياء فوق بيئة تعمل قد تُسقط الخدمات.
# يولّد القيم، يطبعها مرة واحدة، ويعطي خطوات التدوير بالترتيب.
#
#   powershell -ExecutionPolicy Bypass -File scripts/rotate_secrets.ps1
#   ... -OutputFile ..\rotated.env      # كتابة آمنة لملف منفصل
# ============================================================================

param(
    [string]$OutputFile = ""
)

$ErrorActionPreference = "Stop"

function New-Secret([int]$Bytes = 32) {
    $buffer = New-Object byte[] $Bytes
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($buffer)
    return ($buffer | ForEach-Object { $_.ToString("x2") }) -join ""
}

$secrets = [ordered]@{
    "SOC_SECRET_KEY"                    = New-Secret 32
    "JWT_SECRET_KEY"                    = New-Secret 32
    "POSTGRES_PASSWORD"                 = New-Secret 24
    "REDIS_PASSWORD"                    = New-Secret 24
    "WAZUH_API_PASSWORD"                = New-Secret 24
    "WAZUH_INDEXER_PASSWORD"            = New-Secret 24
    "WAZUH_DASHBOARD_SERVICE_PASSWORD"  = New-Secret 24
}

Write-Output "=============================================================="
Write-Output " أسرار جديدة — انسخها إلى البيئة الآمنة ثم أعد تشغيل الخدمات"
Write-Output "=============================================================="
foreach ($key in $secrets.Keys) {
    Write-Output ("{0}={1}" -f $key, $secrets[$key])
}
Write-Output "=============================================================="

if ($OutputFile) {
    $target = [System.IO.Path]::GetFullPath($OutputFile)
    $directory = Split-Path -Parent $target
    if ($directory -and -not (Test-Path $directory)) {
        New-Item -ItemType Directory -Force -Path $directory | Out-Null
    }
    ($secrets.GetEnumerator() | ForEach-Object { "{0}={1}" -f $_.Key, $_.Value }) |
        Set-Content -LiteralPath $target -Encoding UTF8
    Write-Output "كُتبت القيم في: $target"
    Write-Output "⚠️ امْنع مشاركة الملف واحذفه بعد النقل: icacls `"$target`" /inheritance:r /grant:r `"$env:USERNAME:(R,W)`""
}

Write-Output ""
Write-Output "الخطوات الإلزامية بالترتيب:"
Write-Output "  1. ألغِ المفاتيح القديمة من مزوّدها (لا تكتفِ بمسحها من الملف)."
Write-Output "  2. حدّث .env / مدير الأسرار / أسرار CI-CD بالقيم الجديدة."
Write-Output "  3. إن كانت قاعدة البيانات مكشوفة، غيّر كلمة سر الدور:"
Write-Output "       ALTER ROLE soc_app WITH PASSWORD '...';"
Write-Output "       ALTER ROLE postgres WITH PASSWORD '...';"
Write-Output "  4. أعد تشغيل الخدمات:"
Write-Output "       docker compose --env-file .env -f docker/docker-compose.yml up -d --force-recreate"
Write-Output "  5. راجع سجل التدقيق للفترة بين الكشف والتدوير: /api/v1/audit"
Write-Output "  6. شغّل الفحص: scripts/security_scan.ps1 -IncludeGitHistory"
