# ============================================================================
# SOC Platform - فحص الأسرار والملفات الحساسة والاعتماديات
# ============================================================================
# الاستخدام:
#   powershell -ExecutionPolicy Bypass -File scripts/security_scan.ps1
#   powershell ... -IncludeGitHistory   # يفحص تاريخ Git أيضاً
#
# المخرجات: reports/security-scan.md
# رمز الخروج: 1 عند وجود سرّ مؤكّد، 0 عند الاكتفاء بالملاحظات.
# ============================================================================

param(
    [switch]$IncludeGitHistory
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Reports = Join-Path $Root "reports"
New-Item -ItemType Directory -Force -Path $Reports | Out-Null
$ReportPath = Join-Path $Reports "security-scan.md"

$excludedDirs = @(
    "node_modules", ".venv", "venv", "env", "dist", "build", ".git",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".vite"
)
$excludedExtensions = @(
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".docx", ".xlsx",
    ".zip", ".gz", ".7z", ".exe", ".dll", ".so", ".pyc", ".map"
)

# كل نمط: اسم + تعبير + شدة. الشدة `high` تعني سرّاً حقيقياً محتملاً.
$patterns = @(
    @{ Name = "Private key block"; Pattern = "-----BEGIN (RSA|EC|OPENSSH|DSA|PGP) PRIVATE KEY-----"; Severity = "high" },
    @{ Name = "AWS access key"; Pattern = "AKIA[0-9A-Z]{16}"; Severity = "high" },
    @{ Name = "GitHub token"; Pattern = "gh[pousr]_[A-Za-z0-9]{20,}"; Severity = "high" },
    @{ Name = "OpenAI-style key"; Pattern = "sk-[A-Za-z0-9]{20,}"; Severity = "high" },
    @{ Name = "Generic secret assignment"; Pattern = "(?i)(password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|private[_-]?key)\s*[:=]\s*['`"]?([A-Za-z0-9+/=_\-\.!@#\$%\^&*]{8,})"; Severity = "medium" }
)

$findings = New-Object System.Collections.Generic.List[object]
$files = Get-ChildItem -Path $Root -Recurse -File -ErrorAction SilentlyContinue | Where-Object {
    $relative = $_.FullName.Substring($Root.Length).TrimStart("\", "/")
    $parts = $relative -split "[\\/]"
    $excluded = $false
    foreach ($dir in $excludedDirs) {
        if ($parts -contains $dir) { $excluded = $true; break }
    }
    (-not $excluded) -and
    ($excludedExtensions -notcontains $_.Extension.ToLowerInvariant()) -and
    ($_.Length -lt 2MB)
}

foreach ($file in $files) {
    $relative = $file.FullName.Substring($Root.Length).TrimStart("\", "/")
    try {
        $content = Get-Content -LiteralPath $file.FullName -Raw -Encoding UTF8 -ErrorAction Stop
    } catch {
        continue
    }
    if (-not $content) { continue }

    foreach ($entry in $patterns) {
        $matches = [regex]::Matches($content, $entry.Pattern)
        foreach ($match in $matches) {
            $value = $match.Value
            $masked = if ($value.Length -gt 12) { $value.Substring(0, 4) + ("*" * 8) + "..." } else { "***" }
            $line = ($content.Substring(0, $match.Index) -split "`n").Count
            $findings.Add([pscustomobject]@{
                File = $relative
                Line = $line
                Pattern = $entry.Name
                Severity = $entry.Severity
                Sample = $masked
            }) | Out-Null
        }
    }
}

# ─── ملفات حساسة يجب ألا تُخدم أو تُودَع ───────────────────────────────────
$sensitivePathPatterns = @(
    ".env", "*.pem", "*.key", "*.p12", "*.pfx",
    "backups/*.sql", "frontend/.env.local"
)
$sensitiveFiles = @()
foreach ($pattern in $sensitivePathPatterns) {
    $sensitiveFiles += Get-ChildItem -Path $Root -Recurse -File -Filter (Split-Path $pattern -Leaf) -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -notmatch "node_modules|\.venv|\\dist\\" }
}

$gitignore = Join-Path $Root ".gitignore"
$gitignoreText = if (Test-Path $gitignore) { Get-Content -LiteralPath $gitignore -Raw } else { "" }
$envIgnored = $gitignoreText -match "(?m)^\s*\.env\s*$"

# ─── فحص تاريخ Git (اختياري) ───────────────────────────────────────────────
$gitFindings = @()
if ($IncludeGitHistory) {
    Push-Location $Root
    try {
        $isGit = (& git rev-parse --is-inside-work-tree 2>$null)
        if ($isGit -eq "true") {
            $history = & git log --all -p --pretty=format:"COMMIT:%H" 2>$null
            foreach ($entry in $patterns) {
                $hits = $history | Select-String -Pattern $entry.Pattern -AllMatches
                foreach ($hit in $hits) {
                    $gitFindings += [pscustomobject]@{
                        Pattern = $entry.Name
                        Severity = $entry.Severity
                        Line = $hit.LineNumber
                    }
                }
            }
        } else {
            $gitFindings += [pscustomobject]@{
                Pattern = "Git history"; Severity = "info"; Line = "المجلد ليس مستودع Git"
            }
        }
    } finally {
        Pop-Location
    }
}

# ─── الاعتماديات ──────────────────────────────────────────────────────────
$dependencyNotes = New-Object System.Collections.Generic.List[string]
$python = Join-Path $Root "backend\.venv\Scripts\python.exe"
if (-not (Test-Path $python)) { $python = "python" }

$previousErrorAction = $ErrorActionPreference
$ErrorActionPreference = "Continue"
try {
    $audit = & $python -m pip_audit --format=columns 2>&1
    $auditText = ($audit | Out-String)
    if ($auditText -match "No known vulnerabilities found") {
        $dependencyNotes.Add("pip-audit: no known vulnerabilities") | Out-Null
    } elseif ($auditText -match "vulnerabilities in") {
        $summary = (($audit | Where-Object { $_ -match "vulnerabilities" }) -join " / ")
        $dependencyNotes.Add("pip-audit: $summary") | Out-Null
    } else {
        $dependencyNotes.Add("pip-audit: " + (($audit | Select-Object -Last 5) -join " / ")) | Out-Null
    }
} catch {
    $dependencyNotes.Add("pip-audit غير مثبّت — ثبّته: pip install pip-audit") | Out-Null
} finally {
    $ErrorActionPreference = $previousErrorAction
}

$frontend = Join-Path $Root "frontend"
if ((Test-Path $frontend) -and (Get-Command npm -ErrorAction SilentlyContinue)) {
    Push-Location $frontend
    try {
        $npmAudit = & npm audit --json --omit=dev 2>$null
        try {
            $parsed = $npmAudit | ConvertFrom-Json
            $vulnerabilities = $parsed.metadata.vulnerabilities
            $dependencyNotes.Add(
                "npm audit: total=$($vulnerabilities.total) high=$($vulnerabilities.high) critical=$($vulnerabilities.critical)"
            ) | Out-Null
        } catch {
            $dependencyNotes.Add("npm audit: تعذّر تحليل المخرجات") | Out-Null
        }
    } finally {
        Pop-Location
    }
}

# ─── التقرير ──────────────────────────────────────────────────────────────
$high = @($findings | Where-Object { $_.Severity -eq "high" })
$medium = @($findings | Where-Object { $_.Severity -eq "medium" })
$lines = @(
    "# تقرير فحص الأسرار والحساسية",
    "",
    "**التاريخ:** $(Get-Date -Format o)",
    "**الجذر:** ``$Root``",
    "",
    "## الملخص",
    "",
    "| العنصر | العدد |",
    "|---|---|",
    "| أسرار عالية الخطورة | $($high.Count) |",
    "| تطابقات متوسطة (تحتاج مراجعة) | $($medium.Count) |",
    "| ملفات حساسة موجودة | $($sensitiveFiles.Count) |",
    "| نتائج تاريخ Git | $($gitFindings.Count) |",
    "",
    "## الأسرار المحتملة",
    ""
)
if ($findings.Count -eq 0) {
    $lines += "لا توجد تطابقات."
} else {
    $lines += "| الملف | السطر | النمط | الشدة | عيّنة مقنّعة |"
    $lines += "|---|---|---|---|---|"
    foreach ($f in $findings) {
        $lines += "| ``$($f.File)`` | $($f.Line) | $($f.Pattern) | $($f.Severity) | ``$($f.Sample)`` |"
    }
}
$lines += @("", "## ملفات حساسة", "")
if ($sensitiveFiles.Count -eq 0) {
    $lines += "لا توجد ملفات حساسة في مساحة العمل."
} else {
    $lines += "| الملف | في .gitignore؟ |"
    $lines += "|---|---|"
    foreach ($s in ($sensitiveFiles | Select-Object -Unique)) {
        $relative = $s.FullName.Substring($Root.Length).TrimStart("\", "/")
        $ignored = if ($relative -like ".env*" -or $relative -like "*.pem" -or $relative -like "*.key") { $envIgnored } else { "راجع nginx/النشر" }
        $lines += "| ``$relative`` | $ignored |"
    }
}
$lines += @("", "## تاريخ Git", "")
if ($gitFindings.Count -eq 0) {
    $lines += if ($IncludeGitHistory) { "لا نتائج." } else { "لم يُفعَّل — أعد التشغيل مع ``-IncludeGitHistory``." }
} else {
    foreach ($g in $gitFindings) { $lines += "- $($g.Pattern) ($($g.Severity)) سطر $($g.Line)" }
}
$lines += @("", "## الاعتماديات", "")
foreach ($note in $dependencyNotes) { $lines += "- $note" }
$lines += @(
    "",
    "## الخطوة التالية عند وجود سرّ",
    "",
    "1. ألغِ المفتاح من مزوّده فوراً (لا تكتفِ بحذفه من الملف).",
    "2. ولّد مفتاحاً جديداً: ``openssl rand -hex 32``.",
    "3. حدّث البيئة/المخزن الآمن، ثم أعد تشغيل الخدمات.",
    "4. دوّر كل سرّ شارك نفس القيمة.",
    ""
)

$lines | Set-Content -LiteralPath $ReportPath -Encoding UTF8
Write-Output "التقرير: $ReportPath"
Write-Output "أسرار عالية: $($high.Count) | متوسطة: $($medium.Count) | ملفات حساسة: $($sensitiveFiles.Count)"

if ($high.Count -gt 0) { exit 1 }
exit 0
