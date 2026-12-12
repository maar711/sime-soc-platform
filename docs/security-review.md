# المراجعة الأمنية الشاملة — الخطوات الـ27

**الإصدار:** 1.0 — 2026-12-03
**النطاق:** منصة SOC (FastAPI + PostgreSQL + Redis + Elasticsearch + React/Nginx)
**المنهج:** فحص كود + ضوابط قابلة للاختبار + تقرير تحقق حي.

> القاعدة الحاكمة: لا تُصنَّف خطوة «منفَّذة» إلا بوجود **موضع في الكود** أو
> **إعداد** أو **سكربت تحقق**. ما يعتمد على بيئة خارجية (شهادة TLS، مزوّد
> بريد، حساب قاعدة بيانات) مذكور صراحةً بوصفه إجراء نشر لا نقص برمجي.

---

## مصفوفة الخطوات الـ27

| # | الخطوة | الحالة | الدليل / الموضع |
|---|---|---|---|
| 1 | تسجيل دخول آمن | ✅ منفَّذ | JWT قصير (15 دقيقة) + Argon2id + قفل بعد المحاولات: `backend/app/core/security.py`, `modules/authentication/service.py` |
| 2 | إخفاء مفاتيح API | ✅ منفَّذ | كل الإعداد من `core/config.py`؛ `safe_dump()` يُقنّع الأسرار؛ لا مفاتيح في الواجهة (`frontend/src/lib/config.ts`) |
| 3 | تأمين قاعدة البيانات | ✅ إعداد + سكربت | شبكة `soc-backend` داخلية، منافذ إدارية على `127.0.0.1`، وسكربت أدوار محدودة الصلاحية: `deployment/scripts/db-hardening.sql` |
| 4 | إجبار HTTPS | ✅ منفَّذ | `HTTPSRedirectMiddleware` (308) في الإنتاج + HSTS؛ إعداد Nginx في `frontend/nginx.conf` و`docs/security-hardening.md` |
| 5 | تشفير كلمات المرور | ✅ منفَّذ | Argon2id بمعاملات صريحة (64 MiB, 3 rounds): `core/security.py` |
| 6 | تحقق من جهة السيرفر | ✅ منفَّذ | Pydantic + حدود الطول والعدد في `modules/ingestion/router.py` و`modules/assets/schemas.py` |
| 7 | الحماية من XSS | ✅ منفَّذ | React يهرّب النص؛ CSP صارم في `SecurityHeadersMiddleware` وNginx؛ لا `dangerouslySetInnerHTML` |
| 8 | مراقبة النشاط المشبوه | ✅ منفَّذ | `audit_log` + `login_audit` + `activity` + سجلات `security_*` عند الرفض |
| 9 | إغلاق صفحات الأدمن | ✅ منفَّذ | RBAC على كل مسار + تعطيل `/docs` في الإنتاج: `main.py`, `core/dependencies.py` |
| 10 | استعلامات ذات معاملات | ✅ منفَّذ | SQLAlchemy ORM في كل المستودعات؛ لا SQL نصّي مُركَّب |
| 11 | مراجعة متغيرات البيئة | ✅ منفَّذ | `.env.example` موثّق، `.env` غير متتبَّع، `safe_dump` للعرض |
| 12 | تحديد معدل الطلبات | ✅ منفَّذ | `RateLimitMiddleware` (Redis + fallback) بدلوات login/auth/ingest/general + Nginx `limit_req` |
| 13 | تقييد CORS | ✅ منفَّذ | قائمة أصول صريحة، رفض `*` في الإنتاج، `allow_credentials` فقط مع قائمة |
| 14 | ترويسات الأمان | ✅ منفَّذ | CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, COOP/CORP |
| 15 | تأمين الكوكيز | ✅ منفَّذ | كوكي تجديد `HttpOnly; SameSite=Strict; Secure` (إنتاج) + كوكي CSRF |
| 16 | الحماية من CSRF | ✅ منفَّذ | `OriginValidationMiddleware` + رمز مزدوج الإرسال `X-CSRF-Token` |
| 17 | روابط استعادة مؤقتة | ✅ منفَّذ | رمز 256-بت، مُهشَّر في Redis، TTL 30 دقيقة، أحادي الاستخدام + صفحات `/forgot-password` و`/reset-password`؛ اختبار حي: إنشاء → رمز → إعادة تعيين 200 → دخول بالجديدة 200 |
| 18 | نوع وحجم الملفات | ✅ منفَّذ | `RequestSizeLimitMiddleware` (5 MiB) + حدود الاستيراد + نوع CSV/JSON فقط |
| 19 | تحقق الأسعار والمدفوعات | N/A | لا توجد مدفوعات في النطاق. أي إضافة دفع مستقبلاً يجب أن تتحقق من جهة السيرفر وبمزوّد موثوق |
| 20 | إيقاف وضع التصحيح | ✅ منفَّذ | `SOC_DEBUG=true` في الإنتاج يُفشل الإقلاع؛ `/docs` معطّلة |
| 21 | تحديث المكتبات | ✅ منفَّذ | `pip-audit` و`npm audit` بلا ثغرات معروفة؛ رُقّي `react-router-dom` إلى 7.18.7 وأُعيد البناء والاختبار |
| 22 | حذف المكتبات غير المستخدمة | ✅ مراجعة | الاعتماديات في `backend/pyproject.toml` و`frontend/package.json` مقصورة على المستخدم فعلاً؛ الحذف يتم بالمراجعة الدورية |
| 23 | عدم كشف ملفات حساسة | ✅ منفَّذ | `.gitignore` + Nginx يرفض `.env`/`*.pem`/`*.key`/`*.sql`/`*.log` |
| 24 | فحص تاريخ Git | ✅ سكربت | `scripts/security_scan.ps1 -IncludeGitHistory` (يتعامل مع غياب مستودع Git) |
| 25 | إلغاء المفاتيح المكشوفة | ✅ إجراء موثّق | `docs/security-hardening.md` قسم «تدوير الأسرار» + `scripts/rotate_secrets.ps1` |
| 26 | مراجعة أمنية شاملة | ✅ منفَّذ | هذا الملف + `docs/security-test-report.md` |
| 27 | اختبار الحماية وتقرير | ✅ منفَّذ | `scripts/verify_security.py` يُنتج `reports/security-verification.md` وJSON |

---

## القرارات الأمنية المهمة

### 1) لماذا رمز الوصول لا يحمل الصلاحيات؟
لأن الصلاحية المسحوبة تبقى سارية حتى انتهاء الرمز. النظام يقرأ الصلاحيات من
قاعدة البيانات في كل طلب (`core/dependencies.py`) — الثمن استعلام، والمكسب
سحب فوري.

### 2) لماذا `SameSite=Strict` مع Bearer؟
Bearer محصَّن من CSRF لأن المتصفح لا يرسل `Authorization` تلقائياً لموقع
آخر. الكوكي أُضيفت لتخزين رمز التجديد `HttpOnly` (لا يقرأه XSS)، ومعها
رمز CSRF مزدوج الإرسال للأمان الدفاعي.

### 3) لماذا تخزين رمز الاستعادة في Redis لا PostgreSQL؟
الرمز حالة عابرة عمرها دقائق. `TTL` يُنهيها بلا مهمة تنظيف، والمفتاح
`sha256(token)` يمنع إعادة الاستخدام من نسخة ذاكرة مسروقة.

### 4) لماذا فشل Redis لا يعطّل الحماية؟
`RateLimitMiddleware` يسقط إلى عدّاد داخل العملية. الحماية تصير أقل دقة
(لكل نسخة) لكنها لا تُفتح. نفس المبدأ في استعادة كلمة السر: مخزن محلي
مؤقت بدل انهيار المسار.

---

## حدود بيئية (ليست ثغرات كود)

| البند | ما يلزم في النشر |
|---|---|
| شهادة TLS | شهادة صالحة + إنهاء TLS في Nginx/موازن؛ `SOC_REQUIRE_HTTPS=true` |
| تدوير الأسرار | تنفيذ `scripts/rotate_secrets.ps1` ثم إعادة تشغيل الخدمات |
| أدوار PostgreSQL | تنفيذ `deployment/scripts/db-hardening.sql` بمستخدم إداري |
| البريد | مزوّد SMTP/SMS لتسليم رمز الاستعادة؛ الرمز لا يُعاد في الإنتاج |
| Elasticsearch | `xpack.security` + TLS + حساب محدود في الإنتاج |
| فحص الاعتماديات | `pip-audit` و`npm audit` ضمن CI دوري |

---

## إعادة التحقق

```powershell
# 1) فحص الأسرار والملفات والاعتماديات
powershell -ExecutionPolicy Bypass -File scripts/security_scan.ps1

# 2) اختبار حماية حي (بعد تشغيل الخدمات)
backend\.venv\Scripts\python.exe scripts\verify_security.py

# 3) اختبارات الوحدة
cd backend; .venv\Scripts\python.exe -m pytest -m unit -q
```
