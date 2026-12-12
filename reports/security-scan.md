# تقرير فحص الأسرار والحساسية

**التاريخ:** 2026-12-03T21:21:22.3657997+03:00
**الجذر:** `D:\SOC + Late Folse Positive\SIME\SIME Projact\soc-platform`

## الملخص

| العنصر | العدد |
|---|---|
| أسرار عالية الخطورة | 0 |
| تطابقات متوسطة (تحتاج مراجعة) | 74 |
| ملفات حساسة موجودة | 5 |
| نتائج تاريخ Git | 0 |

## الأسرار المحتملة

| الملف | السطر | النمط | الشدة | عيّنة مقنّعة |
|---|---|---|---|---|
| `.env` | 28 | Generic secret assignment | medium | `PASS********...` |
| `.env` | 29 | Generic secret assignment | medium | `PASS********...` |
| `.env` | 30 | Generic secret assignment | medium | `PASS********...` |
| `.env.example` | 97 | Generic secret assignment | medium | `PASS********...` |
| `.env.example` | 115 | Generic secret assignment | medium | `PASS********...` |
| `.env.example` | 143 | Generic secret assignment | medium | `PASS********...` |
| `.env.example` | 147 | Generic secret assignment | medium | `PASS********...` |
| `.env.example` | 148 | Generic secret assignment | medium | `PASS********...` |
| `backend\app\cli.py` | 149 | Generic secret assignment | medium | `pass********...` |
| `backend\app\core\config.py` | 364 | Generic secret assignment | medium | `pass********...` |
| `backend\app\modules\authentication\router.py` | 112 | Generic secret assignment | medium | `acce********...` |
| `backend\app\modules\authentication\router.py` | 113 | Generic secret assignment | medium | `refr********...` |
| `backend\app\modules\authentication\router.py` | 198 | Generic secret assignment | medium | `pass********...` |
| `backend\app\modules\authentication\router.py` | 308 | Generic secret assignment | medium | `pass********...` |
| `backend\app\modules\authentication\router.py` | 309 | Generic secret assignment | medium | `pass********...` |
| `backend\app\modules\authentication\router.py` | 431 | Generic secret assignment | medium | `pass********...` |
| `backend\app\modules\authentication\service.py` | 212 | Generic secret assignment | medium | `pass********...` |
| `backend\app\modules\authentication\service.py` | 246 | Generic secret assignment | medium | `pass********...` |
| `backend\app\modules\authentication\service.py` | 345 | Generic secret assignment | medium | `acce********...` |
| `backend\app\modules\authentication\service.py` | 346 | Generic secret assignment | medium | `refr********...` |
| `backend\app\modules\authentication\service.py` | 535 | Generic secret assignment | medium | `pass********...` |
| `backend\app\modules\authentication\service.py` | 545 | Generic secret assignment | medium | `pass********...` |
| `backend\app\modules\handoff\service.py` | 72 | Generic secret assignment | medium | `secr********...` |
| `backend\app\modules\handoff\worker.py` | 78 | Generic secret assignment | medium | `secr********...` |
| `backend\app\modules\users\service.py` | 170 | Generic secret assignment | medium | `pass********...` |
| `backend\app\modules\users\service.py` | 178 | Generic secret assignment | medium | `pass********...` |
| `backend\app\modules\users\service.py` | 222 | Generic secret assignment | medium | `pass********...` |
| `backend\app\modules\users\service.py` | 230 | Generic secret assignment | medium | `pass********...` |
| `backend\app\modules\users\service.py` | 270 | Generic secret assignment | medium | `pass********...` |
| `backend\app\modules\users\service.py` | 274 | Generic secret assignment | medium | `pass********...` |
| `backend\app\modules\users\service.py` | 276 | Generic secret assignment | medium | `pass********...` |
| `backend\app\modules\users\service.py` | 277 | Generic secret assignment | medium | `pass********...` |
| `backend\tests\integration\test_auth_flow.py` | 63 | Generic secret assignment | medium | `PASS********...` |
| `backend\tests\integration\test_auth_flow.py` | 64 | Generic secret assignment | medium | `PASS********...` |
| `backend\tests\integration\test_auth_flow.py` | 171 | Generic secret assignment | medium | `pass********...` |
| `backend\tests\integration\test_auth_flow.py` | 201 | Generic secret assignment | medium | `pass********...` |
| `backend\tests\integration\test_auth_flow.py` | 231 | Generic secret assignment | medium | `pass********...` |
| `backend\tests\integration\test_auth_flow.py` | 235 | Generic secret assignment | medium | `pass********...` |
| `backend\tests\integration\test_auth_flow.py` | 289 | Generic secret assignment | medium | `pass********...` |
| `backend\tests\integration\test_auth_flow.py` | 313 | Generic secret assignment | medium | `pass********...` |
| `backend\tests\integration\test_auth_flow.py` | 314 | Generic secret assignment | medium | `refr********...` |
| `backend\tests\integration\test_auth_flow.py` | 320 | Generic secret assignment | medium | `refr********...` |
| `backend\tests\integration\test_auth_flow.py` | 324 | Generic secret assignment | medium | `refr********...` |
| `backend\tests\integration\test_auth_flow.py` | 334 | Generic secret assignment | medium | `pass********...` |
| `backend\tests\integration\test_auth_flow.py` | 340 | Generic secret assignment | medium | `pass********...` |
| `backend\tests\integration\test_auth_flow.py` | 341 | Generic secret assignment | medium | `pass********...` |
| `backend\tests\integration\test_auth_flow.py` | 346 | Generic secret assignment | medium | `refr********...` |
| `backend\tests\integration\test_auth_flow.py` | 349 | Generic secret assignment | medium | `pass********...` |
| `backend\tests\integration\test_auth_flow.py` | 373 | Generic secret assignment | medium | `pass********...` |
| `backend\tests\unit\test_auth_api.py` | 181 | Generic secret assignment | medium | `acce********...` |
| `backend\tests\unit\test_auth_api.py` | 182 | Generic secret assignment | medium | `refr********...` |
| `backend\tests\unit\test_auth_api.py` | 508 | Generic secret assignment | medium | `secr********...` |
| `backend\tests\unit\test_auth_api.py` | 696 | Generic secret assignment | medium | `acce********...` |
| `backend\tests\unit\test_health.py` | 76 | Generic secret assignment | medium | `pass********...` |
| `backend\tests\unit\test_security.py` | 31 | Generic secret assignment | medium | `PASS********...` |
| `backend\tests\unit\test_security.py` | 100 | Generic secret assignment | medium | `pass********...` |
| `backend\tests\unit\test_security.py` | 101 | Generic secret assignment | medium | `pass********...` |
| `backend\tests\unit\test_security.py` | 107 | Generic secret assignment | medium | `pass********...` |
| `backend\tests\unit\test_security.py` | 108 | Generic secret assignment | medium | `pass********...` |
| `backend\tests\unit\test_security.py` | 119 | Generic secret assignment | medium | `pass********...` |
| `collectors\windows\collect-windows-eventlogs.ps1` | 87 | Generic secret assignment | medium | `pass********...` |
| `collectors\windows\collect-windows-eventlogs.ps1` | 95 | Generic secret assignment | medium | `pass********...` |
| `deployment\scripts\backup.ps1` | 31 | Generic secret assignment | medium | `PASS********...` |
| `deployment\scripts\restore.ps1` | 22 | Generic secret assignment | medium | `PASS********...` |
| `docker\wazuh\prepare-dashboard.ps1` | 72 | Generic secret assignment | medium | `Pass********...` |
| `docker\wazuh\prepare-dashboard.ps1` | 86 | Generic secret assignment | medium | `pass********...` |
| `docker\wazuh\prepare-dashboard.ps1` | 151 | Generic secret assignment | medium | `pass********...` |
| `docker\wazuh\generated\wazuh.yml` | 6 | Generic secret assignment | medium | `pass********...` |
| `frontend\src\components\AuthProvider.tsx` | 43 | Generic secret assignment | medium | `refr********...` |
| `frontend\src\lib\api.test.ts` | 12 | Generic secret assignment | medium | `acce********...` |
| `frontend\src\lib\api.test.ts` | 13 | Generic secret assignment | medium | `refr********...` |
| `frontend\src\lib\api.ts` | 106 | Generic secret assignment | medium | `refr********...` |
| `scripts\handoff_receiver.py` | 12 | Generic secret assignment | medium | `SECR********...` |
| `scripts\verify_security.py` | 117 | Generic secret assignment | medium | `pass********...` |

## ملفات حساسة

| الملف | في .gitignore؟ |
|---|---|
| `.env` | True |
| `backups\pre_migration_20261031_013708.sql` | راجع nginx/النشر |
| `deployment\scripts\db-hardening.sql` | راجع nginx/النشر |
| `ops\postgres\performance-indexes.sql` | راجع nginx/النشر |
| `frontend\.env.local` | راجع nginx/النشر |

## تاريخ Git

لم يُفعَّل — أعد التشغيل مع `-IncludeGitHistory`.

## الاعتماديات

- pip-audit: no known vulnerabilities
- npm audit: total=0 high=0 critical=0

## الخطوة التالية عند وجود سرّ

1. ألغِ المفتاح من مزوّده فوراً (لا تكتفِ بحذفه من الملف).
2. ولّد مفتاحاً جديداً: `openssl rand -hex 32`.
3. حدّث البيئة/المخزن الآمن، ثم أعد تشغيل الخدمات.
4. دوّر كل سرّ شارك نفس القيمة.

