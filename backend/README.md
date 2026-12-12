# backend — الواجهة البرمجية

خدمة FastAPI. **كل** وصول إلى البيانات يمرّ من هنا — الواجهة الأمامية
والمشروعان 2 و3 لا يتحدثان مع Elasticsearch أو PostgreSQL مباشرة.

## التشغيل

### داخل Docker (الطريقة المعتادة)

```bash
cd docker
docker compose --env-file ../.env --profile core --profile app up -d
```

> **`--env-file ../.env` إلزامي** — `.env` في جذر المستودع لا بجانب ملف
> التنسيق. ونسيانه يفشل فوراً برسالة تشرح الأمر، ولا يقلع بقيم افتراضية.
> التفاصيل في [docker/README.md](../docker/README.md).

### محلياً (للتطوير السريع مع إعادة التحميل التلقائي)

```bash
cd backend
python -m venv .venv
source .venv/Scripts/activate      # على Windows Git Bash
# أو: .venv\Scripts\activate        على CMD

pip install -e ".[dev]"
uvicorn app.main:app --reload --port 8000
```

> للتشغيل المحلي يجب أن تكون PostgreSQL و Redis و Elasticsearch متاحة.
> شغّلها من Docker:
> `docker compose --env-file ../.env --profile core up -d postgres redis elasticsearch`
> وعيّن `POSTGRES_HOST=localhost` و`REDIS_HOST=localhost` و
> `ELASTICSEARCH_HOSTS=http://localhost:9200` في `.env`.
>
> على Windows هذا يتطلب إضافة استثناء: المنافذ الإدارية مربوطة على
> `127.0.0.1`، وهذا **هو ما يجعل الوصول المحلي ممكناً** — الربط على
> `0.0.0.0` كان سيمنع Docker Desktop من إعادة التوجيه في بعض الإعدادات.

## نقاط النهاية المُنفَّذة

| الطريقة | المسار | الغرض |
|---|---|---|
| GET | `/api/v1/system/health/live` | نبضة الحياة — لا تلمس اعتماديات |
| GET | `/api/v1/system/health/ready` | الجاهزية — 503 إن كانت PostgreSQL معطّلة |
| GET | `/api/v1/system/health` | تقرير مفصّل بكل الاعتماديات وأزمنتها |
| GET | `/api/v1/system/version` | إصدار الكود وإصدار عقد الحدث |
| GET | `/api/v1/system/info` | الإعدادات الفعّالة (الأسرار مُقنَّعة) |

التوثيق التفاعلي: <http://localhost:8000/docs>

## بنية المجلدات

```
backend/
├── app/
│   ├── main.py           مصنع التطبيق ودورة الحياة
│   ├── core/             النواة المشتركة — لا تعرف منطق المجال
│   │   ├── config.py     الإعدادات المركزية (مصدر الحقيقة الوحيد)
│   │   ├── constants.py  المفردات المشتركة — العقود اللفظية
│   │   ├── logging.py    التسجيل المنظّم
│   │   ├── middleware.py سياق الطلب وسجل الوصول
│   │   ├── exceptions.py استثناءات RFC 9457
│   │   ├── clients.py    عملاء Redis و Elasticsearch
│   │   └── health.py     فحص الاعتماديات الفعلي
│   ├── api/v1/           التوجيه فقط — بلا منطق مجال
│   ├── db/               قاعدة البيانات: الجلسات + نماذج الجداول الـ24 + البذر
│   ├── schemas/          نماذج Pydantic (عقود الـ API)
│   └── modules/          وحدات المجال — انظر README.md داخلها
├── Dockerfile
└── pyproject.toml
```

> **⚠️ تمييز مهم بين مجلدَي "schemas"** — الاسم متشابه والغرض مختلف:
>
> | المسار | المحتوى | لمن |
> |---|---|---|
> | `backend/app/schemas/` | نماذج **Pydantic** | الكود: التحقق من الطلبات والاستجابات |
> | `schemas/` في جذر المستودع | **JSON Schema** | العقد المنشور: يُستهلك بـ jsonschema، ويُسلَّم للمشروعين 2 و3 |
>
> Pydantic للتحقق داخل التطبيق، وJSON Schema للمخطط الموحّد الذي يُنشر
> للخارج. الاثنان يُقرآن معاً من الجذر داخل الحاوية عبر `/app/schemas`.

## قواعد إلزامية

| القاعدة | السبب |
|---|---|
| لا `os.environ` خارج `core/config.py` | إعداد قابل للتدقيق من نقطة واحدة |
| لا قيمة نصية من `constants.py` تُكتب حرفياً | تغيير واحد ينتشر في كل مكان |
| لا استيراد من `modules` داخل `core` | منع دورات الاستيراد |
| لا منطق مجال في `api/` | المسار يوجّه، الوحدة تُقرّر |
| لا اسم فهرس مكتوب نصاً | `settings.index.*` هو المصدر |
| لا سرّ يُعاد عبر الـ API | `settings.safe_dump()` يُقنّع كل شيء |

## الاختبارات

```bash
pytest                          # الكل
pytest -m unit                  # وحدة فقط — بلا خدمات خارجية
pytest -m integration           # يحتاج Docker يعمل
```

## حالة التنفيذ

| المكوّن | الحالة |
|---|---|
| التطبيق، الإعدادات، التسجيل، الأخطاء، الوسائط | ✅ مُنفَّذ |
| نقاط نهاية النظام والسلامة | ✅ مُنفَّذ |
| وحدات المجال (11 وحدة) | ⏳ المراحل 1–11 |
