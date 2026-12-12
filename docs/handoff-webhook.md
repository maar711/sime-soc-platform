# تسليم الأحداث الموحّدة عبر Webhook

تُرسل المنصة أحداث `NormalizedEvent` المحفوظة فقط؛ لا تُرسل السجلات الخام.
كل اشتراك له مرشّحاته ومؤشره الخاص، ويُحدّث المؤشر بعد أن يعيد المستقبِل
استجابة HTTP من فئة `2xx` فقط. التسليم **at-least-once**؛ يجب أن يتعامل
المستقبِل مع تكرار `event_id` بأمان، خصوصاً إذا انقطع الاتصال بعد حفظ الدفعة
وقبل وصول الاستجابة إلى المرسل.

## الإعداد

1. أضف مضيف المستقبِل إلى قائمة السماح، وأضف سرّ توقيع باسم مرجعي في بيئة
   التشغيل الآمنة، لا في المستودع أو قاعدة البيانات:

   ```text
   HANDOFF_WEBHOOK_ALLOWED_HOSTS=analysis.internal
   HANDOFF_WEBHOOK_SECRETS={"project_2":"<secret-value>"}
   ```

   تقبل القائمة أسماء مضيفين مفصولة بفواصل. يطابق النظام المضيف حرفياً،
   ويرفض بيانات الدخول وquery string والتحويلات. في بيئة الإنتاج يجب أن
   يستخدم العنوان `https`، وألا يقل سرّ HMAC عن 32 بايت.

2. طبّق ترحيلات قاعدة البيانات:

   ```powershell
   cd backend
   alembic upgrade head
   ```

3. أنشئ الاشتراك بصلاحية `handoff:admin`، واختر `full` أو `core` والمرشّحات
   المطلوبة:

   ```json
   {
     "name": "project-2-webhook",
     "consumer": "project_2",
     "channel": "webhook",
     "format": "full",
     "filters": {},
     "target_url": "https://analysis.internal/events",
     "secret_ref": "project_2"
   }
   ```

   `{}` تعني كل الأحداث؛ يمكن تحديد `source_types` أو `severities` أو
   `rule_ids` أو `tags` داخل `filters`.

## عقد الطلب

- المحتوى `application/x-ndjson`: حدث JSON واحد في كل سطر.
- الترويسات `X-SOC-Subscription-ID` و`X-SOC-Event-Count` و
  `X-SOC-Next-Cursor` تصف الاشتراك والدفعة. لا يرسل النظام التحويلات إلى
  مضيف آخر.
- التوقيع `X-SOC-Signature` بصيغة `sha256=<hex>`، ويُحسب بـ HMAC-SHA256 على:

  ```text
  timestamp + "." + next_cursor + "." + raw_request_body
  ```

  حيث `timestamp` هو نص `X-SOC-Timestamp`، والسر هو القيمة المرتبطة بـ
  `secret_ref`. تحقّق من التوقيع وقِس انحراف الساعة قبل قبول الدفعة.
- أعد `2xx` بعد حفظ الدفعة بشكل دائم فقط. أي استجابة أخرى تؤدي إلى إعادة
  المحاولة بتأخير أُسّي؛ وبعد الحد المضبوط يُعطّل الاشتراك تلقائياً. يمكن
  للمسؤول إعادة تفعيله بعد معالجة السبب.

الإعدادات التشغيلية: `HANDOFF_POLL_INTERVAL_SECONDS` و
`HANDOFF_BATCH_SIZE` و`HANDOFF_REQUEST_TIMEOUT_SECONDS` و
`HANDOFF_RETRY_BASE_SECONDS` و`HANDOFF_RETRY_MAX_SECONDS` و
`HANDOFF_MAX_CONSECUTIVE_FAILURES`.

قناة Kafka غير منفذة حالياً؛ استخدم `pull_ndjson` أو `webhook`.

## مستقبل اختبار خارجي مرجعي

لاختبار الطرف المستهلك المحلي بلا اعتماد خارجي:

```powershell
$env:SOC_TEST_WEBHOOK_SECRET = "<secret-at-least-32-bytes>"
$env:SOC_TEST_WEBHOOK_PORT = "8090"
python scripts/handoff_receiver.py
```

المستقبِل يرفض التوقيع غير المطابق ويعيد `202` فقط بعد تحقق HMAC-SHA256،
ويكتب الأحداث المقبولة إلى `handoff-received.ndjson`. السجل لا يحتوي سرّاً
وتعمل إعادة التشغيل على نفس الملف بإضافة الدفعات الجديدة.

## إعادة الإرسال التاريخي

يعيد `POST /api/v1/handoff/replay` الأحداث الموحّدة ضمن نطاق زمني، بصيغة
`full` أو `core`، مع ترقيم `offset/limit`. لا يغيّر مؤشرات الاشتراك ولا يسدّ
الاشتراكات النشطة. يُستخدم لإضافة مستهلك جديد أو استرداد بيانات تاريخية بعد
التأكد من عدم تكرار المعالجة في طرف المستهلك.
