<div align="center">
  <img src="docs/assets/banner.png" alt="SIME SOC Platform — منصة المراقبة الأمنية وإدارة السجلات المركزية" width="100%" />
</div>

<div align="center">

### منصة المراقبة الأمنية وإدارة السجلات المركزية

**من السجل الخام إلى الحدث الموحّد والتنبيه الأوّلي — في مسار واحد، لحظي، وقابل للتدقيق.**

[![CI](https://github.com/maar711/sime-soc-platform/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/maar711/sime-soc-platform/actions/workflows/ci.yml)
[![Publish container images](https://github.com/maar711/sime-soc-platform/actions/workflows/docker-publish.yml/badge.svg?branch=main)](https://github.com/maar711/sime-soc-platform/actions/workflows/docker-publish.yml)
![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?logo=fastapi&logoColor=white)
![React 18](https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=111)
![PostgreSQL 16](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)
![Elasticsearch 8](https://img.shields.io/badge/Elasticsearch-8.17-005571?logo=elasticsearch&logoColor=white)
![Docker ready](https://img.shields.io/badge/Docker-ready-2496ED?logo=docker&logoColor=white)
![Unit tests](https://img.shields.io/badge/unit%20tests-1%2C234-2DE2A6)
![Goals](https://img.shields.io/badge/project%20goals-21%2F21-2DE2A6)

</div>

---

> **حالة المشروع:** قيد التطوير المستمر — النسخة الحالية قابلة للتشغيل والاختبار، وتُضاف تحسينات دورياً.

## منظومة SIME — المشاريع الثلاثة

| # | المشروع | الدور | المستودع |
|---|---|---|---|
| 1 | **SIME SOC Platform** | جمع السجلات، توحيد ECS، الكشف الأوّلي، والتسليم الموقّع | [sime-soc-platform](https://github.com/maar711/sime-soc-platform) |
| 2 | **SIME Threat Intelligence** | إثراء CTI/MITRE، الارتباط، كشف الشذوذ، وML | [sime-threat-intelligence-platform](https://github.com/maar711/sime-threat-intelligence-platform) |
| 3 | **SIME Incident Response** | إدارة الحالات، الأدلة وسلسلة الحيازة، والاستجابة | [sime-incident-response-platform](https://github.com/maar711/sime-incident-response-platform) |

يتكامل الأول مع الثاني والثالث عبر Webhook/Pull موقّع HMAC، ويسلّم الثاني حزم `threat-incident.v1` إلى الثالث.

---

## المنصة في سطور

**SIME SOC** منصة مراقبة أمنية كاملة، بُنيت لتكون **الأساس الذي تقف عليه بقية مشاريع بيئة SOC**: تستقبل السجلات من عائلات المصادر الثماني، تفكّ ترميزها، توحّدها في مخطط **ECS** واحد، تفحص جودتها، تخزّنها في PostgreSQL وElasticsearch، تولّد **التنبيه الأوّلي** بالقواعد، تعرض كل ذلك في لوحة **لحظية**، ثم تسلّمه آلياً إلى المشروعين ٢ و٣ بعقود موثّقة وتوقيع **HMAC-SHA256**.

> **المشروع الأول في بيئة SOC معيارية** — مشروع تخرّج من كلية علوم الحاسوب وتقنية المعلومات، جامعة صنعاء.

المنصة ليست عرضاً تجريبياً: كل رقم في اللوحة يأتي من بيانات فعلية، وكل واجهة برمجية محمية بالمصادقة وRBAC، وكل عملية حسّاسة تُسجَّل في سجل تدقيق غير قابل للتعديل.

---

## ما الذي يجعلها مختلفة؟

| المبدأ | التطبيق |
|---|---|
| **مخطط واحد لا ترجمة** | Wazuh يُصدر ECS أصلاً، فالتوحيد تعيين دقيق بلا فقدان سياق — مع جذر `soc.*` للحقول الخاصة بالمنصة |
| **لا إسقاط صامت** | كل سجل فاشل يذهب إلى **DLQ** مع سبب الفشل ودرجة جودة، ويمكن إعادة معالجته من الواجهة |
| **الخادم يُقرّر، الواجهة تعرض** | كل وصول للبيانات يمرّ بالـ API؛ إخفاء زر في الواجهة ليس صلاحية |
| **إعداد من نقطة واحدة** | لا `os.environ` خارج `core/config.py`، ولا اسم فهرس مكتوب نصاً، ولا سرّ في المستودع |
| **قابلية إعادة التشغيل** | 117 مهمة موثّقة، وتهجيرات Alembic، وبذر أدوار آلي، وسكربتات فحص وتشغيل |
| **جاهزية Linux** | حاوية PostgreSQL مستقلة، صور منشورة على GHCR، وسكربت تثبيت بخطوة واحدة |

---

## الأرقام لا تتكلّم

| المؤشر | النتيجة |
|---|---|
| اختبارات الوحدة | **1,234 ناجحاً** |
| اختبارات التكامل | **60 ناجحاً** |
| أهداف المشروع المتحققة | **21 / 21** |
| عائلات المصادر المدعومة | **8** |
| أدوار RBAC | **7** |
| اختبارات الحماية الحية | **20 / 20** |
| تطبيع 1,000 حدث | **P95 = 0.170 ms** |
| بناء الواجهة | React + TypeScript + Vite — ناجح |
| API حي | `soc-api` و`soc-frontend` بحالة **healthy** |

---

## من الداخل

<p align="center">
  <img src="docs/assets/screenshots/02-dashboard.jpg" width="49%" alt="لوحة المراقبة اللحظية" />
  <img src="docs/assets/screenshots/04-events.jpg" width="49%" alt="مستكشف الأحداث الموحّدة" />
</p>
<p align="center">
  <img src="docs/assets/screenshots/05-alerts.jpg" width="49%" alt="قائمة التنبيهات" />
  <img src="docs/assets/screenshots/06-assets.jpg" width="49%" alt="مخزون الأصول" />
</p>
<p align="center">
  <img src="docs/assets/screenshots/07-sources.jpg" width="49%" alt="صحة مصادر السجلات" />
  <img src="docs/assets/screenshots/08-quality.jpg" width="49%" alt="جودة البيانات وDLQ" />
</p>
<p align="center">
  <img src="docs/assets/screenshots/09-reports.jpg" width="49%" alt="التقارير PDF وPowerPoint" />
  <img src="docs/assets/screenshots/10-handoff.jpg" width="49%" alt="التسليم للمشروعين 2 و3" />
</p>
<p align="center">
  <img src="docs/assets/screenshots/11-permissions.jpg" width="49%" alt="مصفوفة الصلاحيات" />
  <img src="docs/assets/screenshots/12-health.jpg" width="49%" alt="سلامة النظام" />
</p>

---

## المعمارية

```mermaid
flowchart TB
  subgraph SRC["8 عائلات مصادر"]
    W[Windows] 
    L[Linux]
    N[أجهزة الشبكة]
    F[جدار الحماية]
    WEB[خادم الويب]
    APP[التطبيقات]
    DB[قواعد البيانات]
    NET[DNS / DHCP / VPN]
  end

  SRC --> COL["الجمع<br/>Wazuh Agent · Syslog-ng · Filebeat · SIME Agent"]
  COL --> RAW[("soc-raw-*<br/>السجل الخام + SHA-256")]
  RAW --> DEC["فك الترميز<br/>Wazuh Decoders"]
  DEC --> NORM["التوحيد<br/>ECS + soc.*"]
  NORM --> Q["التحقق والجودة<br/>DLQ + درجة جودة"]
  Q --> ES[("Elasticsearch")]
  Q --> PG[("PostgreSQL<br/>البيانات الوصفية")]
  PG --> RULES["محرك القواعد"]
  RULES --> ALERTS["التنبيه الأوّلي"]
  ALERTS --> DASH["لوحة لحظية<br/>SSE + بحث + أصول"]
  ES --> DASH
  ALERTS --> HANDOFF["التسليم<br/>NDJSON · Webhook · HMAC"]
  DASH --> P23["المشروعان ٢ و٣"]
  HANDOFF --> P23
```

### مراحل خط الأنابيب

| المرحلة | المسؤول | المخرَج |
|---|---|---|
| الجمع | Wazuh, Syslog-ng, Filebeat, وكلاء SIME | سجل خام + بصمة SHA-256 |
| فك الترميز | Wazuh Decoders | حقول منظّمة |
| التوحيد | `normalization/` | حدث ECS + `soc.*` |
| التحقق | JSON Schema + DLQ | حدث صالح أو سبب رفض موثّق |
| التخزين | PostgreSQL + Elasticsearch | بيانات وصفية + فهرس بحث |
| الكشف | `rules/` + محرك القواعد | تنبيه أوّلي قابل للتفسير |
| العرض | React + SSE | لوحة لحظية وبحث وأصول |
| التسليم | Handoff Worker | NDJSON / Webhook موقّع للمشروعين ٢ و٣ |

---

## ما تفعله وما لا تفعله

| تفعل | لا تفعل |
|---|---|
| تجمع من ثماني عائلات مصادر في مسار واحد | لا تحلّل ولا تربط بين الأحداث — **المشروع ٢** |
| تفكّ الترميز وتُفهرِس مركزياً | لا تستجيب ولا تعالج الحوادث — **المشروع ٣** |
| **توحّد** كل شيء في مخطط ECS واحد | لا تطبّق تعلّماً آلياً ولا كشف شذوذ |
| تُنشئ **التنبيه الأوّلي** بالقواعد | لا تحجب ولا تعالج ذاتياً |
| تعرض لوحة تفاعلية **لحظية** | لا تفحص الشبكة فعّالياً |
| **تسلّم** الحدث الموحّد + التنبيه الأوّلي آلياً | Kafka خارج النطاق الحالي (نقطة تسليم معرّفة) |

جودة المخطط الموحّد ومخرجات التسليم هي **مقياس نجاح المشروع** — لأن كل ما تنتجه المشاريع اللاحقة يعتمد عليها.

---

## القدرات

| الوحدة | ما تقدّمه |
|---|---|
| **الجمع** | `/ingest/raw` و`/ingest/raw/batch` و`/ingest/pipeline/run` + وكلاء Windows/Linux + جسر أرشيف Wazuh |
| **التطبيع** | تعيينات ECS لكل عائلة مصادر، مع مخطط JSON موقّع الإصدار |
| **الجودة** | تحقق SHA-256، DLQ، إعادة معالجة، درجة جودة، وتقارير سلامة |
| **التخزين** | PostgreSQL للبيانات الوصفية، Elasticsearch للأحداث، قوالب فهارس وILM |
| **الكشف** | محرك قواعد، قواعد Wazuh، تنبيهات قابلة للتفسير، وقياس معدل الإيجابيات الكاذبة |
| **اللوحة** | مؤشرات EPS، الخطورة، المصادر، الأصول، التنبيهات، وبثّ SSE محمي |
| **البحث** | بحث وتصفية في الأحداث، مشاهدات محفوظة، وتصدير CSV/JSON |
| **الأصول** | CRUD، استيراد JSON/CSV، Timeline، ودرجة خطر لكل أصل |
| **المصادر** | ملفات منافذ لكل عائلة، اكتشاف متوازٍ، توصية TCP/UDP، وheartbeat |
| **الهوية** | تسجيل دخول، JWT، Argon2id، قفل الحساب، استعادة كلمة السر، و7 أدوار RBAC |
| **التدقيق** | سجل تدقيق لجميع العمليات الحسّاسة + تدقيق الدخول |
| **التقارير** | PDF عربي وPowerPoint وExcel وJSON وCSV ونسخ احتياطي |
| **التسليم** | اشتراكات NDJSON/Webhook، HMAC-SHA256، Replay تاريخي، وحالة تسليم |
| **التشغيل** | Docker Compose، فحص بنية تحتية، فحص أسرار، ونسخ/استعادة |

---

## التقنيات

| الطبقة | الاختيار |
|---|---|
| الخادم | Python 3.12 · FastAPI · Uvicorn · SQLAlchemy 2 (async) |
| قاعدة البيانات | PostgreSQL 16 · Alembic |
| البحث والتخزين | Elasticsearch 8.17 · ILM · Component/Index Templates |
| الواجهة | React 18 · TypeScript · Vite · TanStack Query |
| الجمع | Wazuh 4.9 · Syslog-ng · Filebeat · وكلاء SIME |
| الأمان | JWT HS256 · Argon2id · RBAC · CSRF · Rate limiting · Security headers |
| التقارير | ReportLab · python-pptx · arabic-reshaper · python-bidi |
| التشغيل | Docker · Docker Compose · GitHub Actions · GHCR |

---

## التشغيل السريع

### أسرع طريق على Linux

```bash
git clone https://github.com/maar711/sime-soc-platform.git
cd soc-platform
bash scripts/install-linux.sh
```

السكربت:
1. ينشئ `.env` بمفاتيح عشوائية.
2. يشغّل PostgreSQL وRedis وElasticsearch.
3. ينفّذ تهجيرات Alembic **قبل** إقلاع الـ API.
4. يشغّل الـ API والواجهة.
5. ينشئ حساب `admin` بكلمة سر مولّدة ويطبعها مرة واحدة.

| الخدمة | العنوان |
|---|---|
| الواجهة | <http://localhost:5173> |
| الـ API | <http://localhost:8000> |
| Swagger | <http://localhost:8000/docs> |
| تقرير السلامة | <http://localhost:8000/api/v1/system/health> |

المتطلبات: Docker Engine 24+ مع Compose v2، وذاكرة ≥ 6 GB، و`curl`، و`openssl`.

### تشغيل يدوي بـ Docker Compose

```bash
git clone https://github.com/maar711/sime-soc-platform.git
cd soc-platform

cp .env.example .env
# ⚠️ عدّل SOC_SECRET_KEY وJWT_SECRET_KEY وPOSTGRES_PASSWORD
#    توليد قيمة: openssl rand -hex 32

docker compose --env-file .env \
  -f docker/docker-compose.yml \
  -f docker/docker-compose.linux.yml \
  --profile core --profile app up -d --build

# ① التهجيرات
docker compose --env-file .env \
  -f docker/docker-compose.yml -f docker/docker-compose.linux.yml \
  --profile app exec api bash -lc "cd /app/database && alembic upgrade head"

# ② أعد تشغيل الـ API كي يبذر الأدوار والصلاحيات
docker compose --env-file .env \
  -f docker/docker-compose.yml -f docker/docker-compose.linux.yml \
  --profile core --profile app restart api

# ③ أول مسؤول — تُطبع كلمة السر مرة واحدة
docker compose --env-file .env \
  -f docker/docker-compose.yml -f docker/docker-compose.linux.yml \
  --profile app exec api python -m app.cli create-user \
  --username admin --email admin@example.com --generate
```

> ملف `docker/docker-compose.linux.yml` يضيف حاوية PostgreSQL ويوجّه الـ API إليها. استخدمه على أي مضيف Docker نظيف — Linux أو Docker Desktop — لتعمل المنصة بلا PostgreSQL مثبّت على المضيف.

### Windows

نفس أوامر Docker Compose أعلاه تعمل على Docker Desktop. إن كان لديك PostgreSQL محلي على المنفذ 5432، شغّل بدون ملف `docker-compose.linux.yml` واضبط `POSTGRES_HOST` في `.env` على `host.docker.internal`.

لتشغيل المنصة **مع وكيل جمع السجلات المحلي** بأمر واحد:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\run-soc.ps1 -OpenBrowser
```

ولجعل الوكيل يبدأ تلقائياً مع كل تسجيل دخول إلى Windows (جمع مستمر دون تدخل):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install-agent-user-startup.ps1
```

> الوكيل في وضع المستخدم العادي يجمع `System` و`Application` باستمرار. لقراءة `Security` Event Log يلزم تشغيل `scripts\onboard-soc-agent.ps1` من PowerShell كمسؤول مرة واحدة.

### وكيل الأجهزة (Endpoint Agent)

لجمع سجلات أي جهاز Windows أو Linux داخل الشبكة بلا Wazuh أو Filebeat:

```bash
# على الخادم: مفتاح انضمام واحد (يولّده onboarding تلقائياً) ثم شغّل الاستقبال
docker compose --env-file ../.env -f docker-compose.yml --profile core --profile app up -d api agent-ingest
```

```powershell
# على جهاز Windows (PowerShell كمسؤول) — بلا عنوان وبلا رمز
powershell -ExecutionPolicy Bypass -File .\agent\install\install-windows.ps1
```

```bash
# على جهاز Linux — بلا عنوان وبلا رمز
sudo bash agent/install/install-linux.sh
```

الوكيل يكتشف الخادم على الشبكة المحلية، ينضم تلقائياً، ويحصل على رمز خاص
بجهازه (لا يرى المفتاح المشترك). يسجّل نفسه ومصادره في **صحة المصادر**،
ويستخدم نقاط تفتيش لا تتقدّم إلا بعد تأكيد الخادم. واجهة محلية للمالك:
`python -m sime_agent ui --allow-control` ثم `http://127.0.0.1:9080/`.
الدليل الكامل: [`agent/README.md`](agent/README.md).

---

## صور الحاويات على GitHub

عند كل دفع إلى `main` (أو إنشاء وسم إصدار) يبني GitHub Actions صورتين وينشرهما على **GitHub Container Registry**:

```bash
docker pull ghcr.io/maar711/sime-soc-platform-backend:latest
docker pull ghcr.io/maar711/sime-soc-platform-frontend:latest
```

ثم شغّل المنصة من الصور الجاهزة بدل البناء المحلي:

```bash
docker compose --env-file .env \
  -f docker/docker-compose.yml \
  -f docker/docker-compose.linux.yml \
  --profile core --profile app pull
docker compose --env-file .env \
  -f docker/docker-compose.yml \
  -f docker/docker-compose.linux.yml \
  --profile core --profile app up -d
```

> إذا كانت الحزم خاصة، سجّل الدخول أولاً:
> `echo "$GITHUB_TOKEN" | docker login ghcr.io -u <username> --password-stdin`

---

## بنية المستودع

```
soc-platform/
├── backend/           خدمة FastAPI — كل وصول للبيانات يمرّ منها
├── frontend/          لوحة React اللحظية
├── database/          تهجيرات Alembic (PostgreSQL)
├── collectors/        إعدادات الجمع — syslog-ng, filebeat, winlogbeat
├── parsers/           مُفكِّكات الترميز (مُثبَّتة في Wazuh)
├── normalization/     ★ تعيينات ECS لكل نوع مصدر — تخصص المشروع
├── rules/             ★ قواعد الكشف وتوليد التنبيه الأوّلي
├── dashboards/        تعريفات اللوحات كبيانات
├── authentication/    سياسات RBAC وأدوار النظام
├── assets/            تصنيف الأصول وقوالب الاستيراد
├── schemas/           ★ JSON Schema — عقود التسليم
├── ops/               قوالب فهارس Elasticsearch وسياسات ILM
├── tests/             الاستراتيجية + fixtures/logs ★
├── deployment/        سكربتات الفحص والنشر والنسخ الاحتياطي
├── documentation/     ★ المعمارية وخارطة التنفيذ
├── docs/              أدلة، تقارير أمنية، وصور المنصة
├── docker/            تنسيق الخدمات + جدول المنافذ
├── scripts/           تثبيت Linux، فحص الأمان، وأدوات التشغيل
└── .github/workflows/ CI + نشر صور GHCR
```

**قاعدة الاعتمادية:** `api → modules → core`. لا استيراد عكسي — منعاً لدورات الاعتماد.

---

## الوثائق

| الوثيقة | المحتوى |
|---|---|
| [ARCHITECTURE.md](documentation/ARCHITECTURE.md) | المعمارية الكاملة — 19 قسماً |
| [ROADMAP.md](documentation/ROADMAP.md) | 117 مهمة في 13 مرحلة + مصفوفة تغطية الـ 21 مطلباً |
| [docker/README.md](docker/README.md) | البروفايلات، الموارد، قرارات الخدمات، وتحذيرات الإنتاج |
| [docker/PORTS.md](docker/PORTS.md) | كل منفذ: لمن يُنشر، ومن يتصل به، ولماذا |
| [docs/requirements-verification.md](docs/requirements-verification.md) | التحقق النهائي من الأهداف الـ 21 |
| [docs/security-review.md](docs/security-review.md) | المراجعة الأمنية والتحصين |
| [docs/security-test-report.md](docs/security-test-report.md) | نتائج اختبار الحماية الحي |
| [docs/handoff-webhook.md](docs/handoff-webhook.md) | عقد التسليم والتوقيع |
| [backend/README.md](backend/README.md) | الـ API والبنية والقواعد |
| [frontend/README.md](frontend/README.md) | الواجهة والبنية والقواعد |

---

## الأمان

- **الأسرار لا تُودَع:** `.env` و`CREDENTIALS.md` و`backups/` مستبعدة، و`.env.example` هو المرجع.
- **كلمات السر:** Argon2id، وسياسة تعقيد، وقفل بعد المحاولات الفاشلة.
- **الجلسات:** JWT قصير العمر + Refresh قابل للإبطال، وتخزين آمن.
- **الـ API:** CSRF، CORS مقيّد، Rate limiting، حدّ لحجم الطلب، وترويسات أمان.
- **الصلاحيات:** 7 أدوار وRBAC على مستوى المسار والعملية.
- **التدقيق:** سجل غير قابل للتعديل لكل عملية حسّاسة + تدقيق الدخول.
- **الشبكة:** المنافذ الإدارية مربوطة على `127.0.0.1` فقط، وشبكات التخزين داخلية.

---

## الاختبارات

```bash
# الخادم — اختبارات الوحدة (1234)
cd backend
python -m pytest -m unit -q

# الخادم — اختبارات التكامل (تحتاج الخدمات)
python -m pytest -m integration -q

# الواجهة
cd ../frontend
npm test
npm run typecheck
npm run build
```

---

## الحالة

**المشروع مكتمل — 21/21 هدفاً متحققاً.**

| المكوّن | الحالة |
|---|---|
| هيكل المستودع، الإعدادات، Docker، قاعدة البيانات، الواجهة | مكتمل |
| الجمع، الفك، التوحيد، الجودة، البحث، التنبيهات، الأصول، المصادر، التسليم | مكتمل |
| المصادقة، RBAC، التدقيق، التقارير، النسخ الاحتياطي | مكتمل |
| التحصين الأمني واختبار الحماية الحي | مكتمل — 20/20 |
| نشر صور Linux وGHCR | مكتمل عبر GitHub Actions |

خارطة التنفيذ الكاملة: [documentation/ROADMAP.md](documentation/ROADMAP.md).

---

## خارج النطاق

AI/ML · UEBA · الاستجابة الآلية · SOAR · الحجب التلقائي · المعالجة الذاتية · Kafka
— لكل بند منها **نقطة تسليم مُعرَّفة** في هذا المشروع، فالاستبعاد تصميمي لا نقص.

---

## الفريق

**كلية علوم الحاسوب وتقنية المعلومات — جامعة صنعاء**

| الاسم |
|---|
| Mamdouh Abdulhakeem Ali Aamer |
| Ahmed Ali Mosaad Ahmed Al-Masmari |
| Ali Murtadha Hussein Ali Al-Qaisi |
| Amin Muhammad Hussein Jahader |
| Mohammed Khaled Ali Hassan Al-Shaiba |

**الإشراف الأكاديمي:** أ.م.د. محمد الجودا · **المشرف المساعد:** أحمد علاو

---

## الترخيص

مشروع تخرّج أكاديمي. المستودع متاح للاطلاع والتعلم؛ إعادة الاستخدام التجاري أو إعادة التوزيع تحتاج إذناً كتابياً من فريق المشروع والجامعة.

<div align="center">
  <sub>بُني بعناية في بيئة SOC معيارية — من أول سجل خام إلى آخر تنبيه مُسلَّم.</sub>
</div>

