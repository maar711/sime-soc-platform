# مفاهيم تصميم الأنظمة الـ15 في مشروع SIME

هذا الملف يربط المفاهيم الـ15 بالمشروع الفعلي، ويحدد ما هو منفّذ، وما هو
جاهز للبنية التحتية، وما يحتاج خطوة نشر خارجية. لا يُعدّ الملف بديلاً عن
الكود أو الاختبارات؛ كل صف يشير إلى الملف أو الأمر الذي يثبته.

| # | المفهوم | الحالة في SIME | الدليل |
|---|---|---|---|
| 1 | Load Balancing | منفّذ | `frontend/nginx.conf` — `upstream soc_api` بـ `least_conn` و`resolve` و`max_fails`؛ `proxy_next_upstream` |
| 2 | CDN | منفّذ على مستوى الأصل | `location /static/` بترويسات `Cache-Control: public, max-age=31536000, immutable` و`Vary`؛ جاهز لأي CDN أمام النطاق |
| 3 | Caching | منفّذ | Redis في `dashboard/live.py` + كاش المتصفح للأصول الثابتة + React Query في الواجهة |
| 4 | Rate Limiting | منفّذ | `limit_req_zone` في Nginx: 50r/s عام، 10r/m لتسجيل الدخول، مع 429 JSON |
| 5 | Horizontal Scaling | منفّذ | API بلا حالة (JWT)، `docker/docker-compose.scale.yml`، Nginx upstream، Redis/PostgreSQL مشتركان |
| 6 | Indexing | منفّذ | `ops/postgres/performance-indexes.sql` (طُبّق فعلياً) + قوالب Elasticsearch |
| 7 | Replication | جاهز للتفعيل | `POSTGRES_REPLICA_DSN` + `get_read_session` في `db/session.py`؛ تقارير القراءة تستخدمه تلقائياً مع fallback للأساسي |
| 8 | Sharding | أساس منفّذ | `app/core/consistent_hash.py` + `shard_for`؛ التقسيم الفيزيائي للجداول خطوة لاحقة |
| 9 | Consistent Hashing | منفّذ ومُختبر | `ConsistentHashRing` مع virtual nodes واختبارات في `test_consistent_hash.py` |
| 10 | Eventual Consistency | منفّذ | تسليم Handoff غير متزامن + retries + DLQ + TTL للكاش؛ التقارير تقرأ من المصدر الموحّد |
| 11 | Message Queues | منفّذ كطابور متين | `handoff_subscriptions` + `handoff_attempts` + عامل خلفي في `main.py` و`handoff/worker.py`؛ Redis جاهز كوسيط إضافي |
| 12 | Idempotency | منفّذ | `app/core/idempotency.py` — `Idempotency-Key` مع Redis وإعادة الاستجابة 24 ساعة |
| 13 | Microservices | منفّذ | خدمات Compose: API، Frontend/Nginx، Redis، Elasticsearch، Wazuh، Collectors |
| 14 | Circuit Breakers | منفّذ | `app/core/resilience.py` ومُطبّق على تسليم Webhook في `handoff/worker.py` |
| 15 | Observability | منفّذ | Logs منظمة + `X-Request-ID` + `/system/health` + `/system/metrics` + Topology/Pipeline/API Activity |

## تفعيل التوسع الأفقي

```bash
cd docker
docker compose --env-file ../.env \
  -f docker-compose.yml -f docker-compose.scale.yml \
  --profile core --profile app up -d --scale api=3
```

Nginx يوزّع الطلبات على نسخ `api` عبر `least_conn`، ويستخدم
`proxy_next_upstream` لتجاوز النسخة الفاشلة. يُلغى منفذ المضيف 8000 في
وضع التوسع؛ الدخول يبقى عبر `http://localhost:5173/api/v1/...`.

## اختبار Idempotency

```bash
curl -X POST http://localhost:5173/api/v1/reports/backup/save \
  -H "Authorization: Bearer $TOKEN" \
  -H "Idempotency-Key: backup-2026-12-02"

# إعادة الطلب بنفس المفتاح:
# - لا تُنشأ نسخة ثانية
# - يعود الترويس X-Idempotent-Replayed: true
```

## اختبار Rate Limiting

```bash
for i in $(seq 1 20); do
  curl -s -o /dev/null -w "%{http_code}\n" \
    -X POST http://localhost:5173/api/v1/auth/login \
    -H "Content-Type: application/json" \
    -d '{"username":"x","password":"y"}'
done
# بعد تجاوز الحد يظهر 429
```

## اختبار Observability

```bash
curl http://localhost:8000/api/v1/system/metrics \
  -H "Authorization: Bearer $TOKEN"
```

يعيد: `requests_total`، `errors_total`، `error_rate_percent`، توزيع
الطرق، p95/p99، وأكثر المسارات ازدحاماً.

## تحقق فعلي من التنفيذ (2026-12-02)

- **Load Balancing**: شُغّلت 3 نسخ API عبر overlay التوسع، واستجاب Nginx
  لـ10 طلبات متتالية عبر `http://127.0.0.1:5173/api/v1/system/health`
  بالحالة 200، ثم أُعيد التشغيل إلى نسخة واحدة.
- **Rate Limiting**: 20 طلباً متتالياً إلى `/api/v1/auth/login` عبر Nginx
  أعطت 6 استجابات 401 ثم 14 استجابة 429.
- **Idempotency**: طلبان متطابقان إلى `/api/v1/assets/import` بنفس المفتاح
  أعادا `X-Idempotent-Replayed: false` ثم `true` مع نفس جسم الاستجابة.
- **Indexing**: طُبّقت 8 فهارس PostgreSQL وتأكد وجودها في `pg_indexes`.
- **Observability**: `GET /api/v1/system/metrics` يعيد الطلبات، الأخطاء،
  p95/p99، أكثر المسارات، وحالة قواطع الدائرة.
- **Caching/CDN**: أصول `/static/` تخرج بـ`Cache-Control: public,
  max-age=31536000, immutable` و`Vary: Accept-Encoding` مرة واحدة.

## ملاحظة حول Replication / Sharding

- **Replication**: الكود يقرأ من replica عند ضبط `POSTGRES_REPLICA_DSN`، وإلا
  يعود للأساسي. إنشاء الـ replica نفسه خطوة PostgreSQL نشر (pg_basebackup
  + standby) وليست تغيير كود.
- **Sharding**: حلقة التجزئة المتسقة موجودة ومُختبرة، و`shard_for` تعطي
  shard ثابتاً لأي مفتاح. التقسيم الفيزيائي للبيانات يحتاج قرار تشغيلي
  (مفتاح التقسيم والهجرة) ولم يُنفّذ في هذه الدورة.
