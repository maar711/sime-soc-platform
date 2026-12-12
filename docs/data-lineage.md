# خريطة البيانات والترحيل إلى المشروعين 2 و3

## الجداول التي تمر عليها العمليات

| المرحلة | الجدول | ماذا يحدث فيه |
|---|---|---|
| الاستقبال الخام | `raw_events` | تخزين السجل الخام + `payload_hash` (SHA-256) + `processing_status` |
| الفك والترميز | `raw_events` → parser | قراءة `raw_payload` وفك JSON/Syslog/CEF/LEEF/CSV |
| التوحيد | `normalized_events` | كتابة الحدث الموحّد `normalized-event.v1` (ECS + soc.*) |
| الفهرسة | Elasticsearch `soc-events-*` / `soc-raw-*` | فهرسة اختيارية للبحث السريع، مع PostgreSQL كمصدر حقيقة |
| الجودة | `dlq_records` | الأحداث الفاشلة/الجزئية مع سبب التحقق وإعادة المحاولة |
| التنبيه | `alerts_state` + `fp_feedback` | محرك القواعد، دورة حياة التنبيه، الإيجابيات الكاذبة |
| التسليم | `handoff_subscriptions` + `handoff_attempts` | الاشتراكات، المؤشرات، محاولات الدفع/السحب، HMAC |

## جداول الترحيل الموصى بها

للمشروعين 2 و3، الجداول/العقود التي يجب الاعتماد عليها:

1. **`normalized_events`** — العقد الأساسي `normalized-event.v1`، وهو المصدر
   الذي تُبنى منه تقارير P2/P3 وتغذية التسليم.
2. **`raw_events`** — لإثبات السلسلة والرجوع إلى السجل الأصلي عبر `raw_ref`.
3. **`alerts_state`** — التنبيهات وحالتها ومخاطرها.
4. **`dlq_records`** — ما لم يجتز التحقق، لضمان عدم الترحيل الصامت لبيانات فاسدة.
5. **`handoff_subscriptions` / `handoff_attempts`** — حالة التسليم لكل منصة.

## استعلامات التحقق

```sql
-- حجم خط البيانات
SELECT
  (SELECT count(*) FROM raw_events) AS raw_events,
  (SELECT count(*) FROM normalized_events) AS normalized_events,
  (SELECT count(*) FROM alerts_state) AS alerts,
  (SELECT count(*) FROM dlq_records) AS dlq;

-- عائلات المصادر التي وصلت فعلاً
SELECT source_type, count(*) FROM normalized_events GROUP BY source_type ORDER BY 2 DESC;

-- جودة المعالجة
SELECT quality_status, count(*) FROM normalized_events GROUP BY quality_status;

-- الترحيل
SELECT consumer, format, is_active, cursor, last_status, last_delivery_at
FROM handoff_subscriptions WHERE deleted_at IS NULL;
```

## نقطة API

`GET /api/v1/system/data-lineage` (صلاحية `system:admin`) يعيد الجداول
وأعداد صفوفها التقريبية، ويحدد `handoff_tables` الصريحة.
