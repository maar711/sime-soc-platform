# دليل التحصين والتشغيل الآمن

هذا الدليل يكمّل [المراجعة الأمنية](security-review.md): الأول يشرح **ماذا
نُفِّذ**، وهذا يشرح **كيف يُشغَّل ويُصان**.

---

## 1) HTTPS في الإنتاج

### أ) عبر الوكيل العكسي (الموصى به)

ضع شهادة TLS على Nginx (أو موازن أمامه) ثم مرّر `X-Forwarded-Proto`.
التطبيق يفرض التحويل بنفسه عند `SOC_ENV=production` أو `SOC_REQUIRE_HTTPS=true`.

مثال مقتطف (لا تستخدمه كما هو بلا شهادة):

```nginx
server {
    listen 443 ssl http2;
    server_name soc.example.com;

    ssl_certificate     /etc/nginx/certs/fullchain.pem;
    ssl_certificate_key /etc/nginx/certs/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    # … بقية الإعداد كما في frontend/nginx.conf
}

server {
    listen 80;
    server_name soc.example.com;
    return 308 https://$host$request_uri;
}
```

### ب) فحوص الإنتاج

```powershell
$env:SOC_ENV = "production"
# يجب أن يفشل الإقلاع إن كان SOC_DEBUG=true أو CORS يحوي *
```

`HTTPSRedirectMiddleware` يستثني فحوص الصحة فقط (`/system/health*`) حتى
تستطيع الحاويات فحص الحياة داخلياً بلا شهادة.

---

## 2) أدوار قاعدة البيانات

شغّل مرة واحدة بمستخدم إداري بعد التهجيرات:

```bash
psql -U postgres -d soc_platform -f deployment/scripts/db-hardening.sql
```

ثم اجعل التطبيق يتصل بـ`soc_app` لا بـ`postgres`:

```dotenv
POSTGRES_USER=soc_app
POSTGRES_PASSWORD=<كلمة السر الجديدة>
```

الدور `soc_app` يملك DML فقط، و`statement_timeout` يمنع استعلاماً معلّقاً
من إشغال الاتصالات.

---

## 3) تدوير الأسرار بعد أي كشف

```powershell
powershell -ExecutionPolicy Bypass -File scripts/rotate_secrets.ps1
```

الترتيب الإلزامي:

1. **ألغِ** المفتاح من مزوّده (GitHub، AWS، مزوّد البريد…) — الحذف من الملف
   لا يُبطل المفتاح.
2. ولّد بديلاً (السكربت يفعل).
3. حدّث البيئة/مدير الأسرار، لا المستودع.
4. أعد تشغيل الخدمات بـ`--force-recreate`.
5. راجع `audit_log` و`login_audit` للفترة بين الكشف والتدوير.
6. أعد الفحص: `scripts/security_scan.ps1 -IncludeGitHistory`.

---

## 4) الملفات الحساسة

- `.env` و`.env.*` و`*.pem` و`*.key` و`*.p12` و`*.pfx` مستثناة في `.gitignore`.
- Nginx يرفض أي مسار يبدأ بنقطة، وأي ملف بامتداد `.env`/`.pem`/`.key`/`.sql`/`.log`.
- لا تضع مجلد `backups/` ولا `certificates/` داخل جذر يخدمه Nginx.
- قبل النشر: `scripts/security_scan.ps1` يُبلغ عن أي ملف حساس موجود.

---

## 5) الاعتماديات

```powershell
# Python
backend\.venv\Scripts\python.exe -m pip_audit
backend\.venv\Scripts\python.exe -m pip list --outdated

# Node
cd frontend; npm audit --omit=dev; npm outdated
```

الحدود في `backend/pyproject.toml` و`frontend/package.json` مثبّتة بنطاقات
(`>=x,<y`) لا بأحدث إصدار مفتوح. أي ترقية أمنية تُختبر ثم تُسجَّل في سجل
التغييرات.

**المكتبات غير المستخدمة:** راجع `dependencies` عند كل إصدار؛ حذف حزمة لا
يستخدمها كود فعلي يقلّل مساحة الهجوم. `ruff`/`mypy` يكشفان الاستيراد الميت.

---

## 6) فحص تاريخ Git

```powershell
powershell -ExecutionPolicy Bypass -File scripts/security_scan.ps1 -IncludeGitHistory
```

- إن لم يكن المجلد مستودع Git، يُسجَّل ذلك كملاحظة لا كخطأ.
- عند وجود تاريخ: يبحث عن كتل المفاتيح الخاصة و`AKIA…` و`ghp_…` و`sk-…` وتعبيرات
  الأسرار. أي نتيجة عالية = تدوير فوري ثم تنظيف التاريخ (`git filter-repo`).

---

## 7) ضبط حدود الطلب

| المتغيّر | الافتراضي | الأثر |
|---|---|---|
| `SOC_MAX_REQUEST_BYTES` | 5 MiB | يرفض الجسم الأكبر قبل التحليل |
| `SOC_SECURITY_RATE_LIMIT_LOGIN` | 10/دقيقة | يمنع تخمين كلمة السر |
| `SOC_SECURITY_RATE_LIMIT_AUTH` | 30/دقيقة | يغطي التجديد والخروج |
| `SOC_SECURITY_RATE_LIMIT_INGEST` | 120/دقيقة | يستوعب دفعات السجلات |
| `SOC_SECURITY_RATE_LIMIT_GENERAL` | 300/دقيقة | بقية الـ API |
| `AUTH_PASSWORD_RESET_TTL_MINUTES` | 30 | عمر رابط الاستعادة |

`RateLimitMiddleware` يستخدم Redis؛ عند تعذّره يسقط إلى عدّاد لكل عملية
ويُسجّل `rate_limit_redis_unavailable` مرة واحدة.

---

## 8) قائمة تحقق قبل النشر

- [ ] `SOC_ENV=production`
- [ ] `SOC_DEBUG=false`
- [ ] `SOC_SECRET_KEY` و`JWT_SECRET_KEY` مولّدان حديثاً (32 بايت)
- [ ] `SOC_CORS_ORIGINS` قائمة صريحة بلا `*`
- [ ] `SOC_REQUIRE_HTTPS=true` وشهادة صالحة
- [ ] `POSTGRES_USER=soc_app` بعد `db-hardening.sql`
- [ ] `ELASTICSEARCH_VERIFY_CERTS=true` و`xpack.security` مفعّل
- [ ] `AUTH_EXPOSE_RESET_TOKEN=false`
- [ ] `HANDOFF_WEBHOOK_ALLOWED_HOSTS` مضبوط
- [ ] `scripts/security_scan.ps1` بلا نتائج عالية
- [ ] `scripts/verify_security.py` بلا فشل
- [ ] نسخة احتياطية حديثة ومختبرة الاستعادة
