# منصة المراقبة الأمنية وإدارة السجلات المركزية
## وثيقة التحليل المعماري — الإصدار 1.0

> **اسم المشروع:** Design and Implementation of a Security Monitoring and Centralized Log Management Platform
> **الدور:** المشروع الأول (Project 1) في بيئة SOC معيارية (Modular SOC Environment)
> **الحالة:** مرحلة التحليل والتخطيط — لا يوجد كود تنفيذي بعد
> **تاريخ التحرير:** 2026-09-22

---

## 0. ملخص تنفيذي وقراري التصميم الجوهريين

### المهمة الجوهرية (Mission Statement)

> **جمع السجلات من مصادر متنوّعة ومتعدّدة الأنظمة → فك ترميزها → فهرستها مركزياً → توحيدها في مخطط واحد → توليد تنبيه أوّلي بقواعد → عرضها في لوحة تحكّم تفاعلية ولحظية → تصدير الأحداث والسجلات الموحّدة مع التنبيهات الأوّلية إلى المشروع 2 والمشروع 3.**

المشروع هو **مصدر الحقيقة الأوّلي (Primary Source of Truth)** في بيئة SOC المعيارية. دوره محدَّد بوضوح:

| يفعل | لا يفعل |
|---|---|
| يَجمَع من كل المصادر المتنوّعة | لا يحلّل ولا يربط بين الأحداث (Project 2) |
| يفكّ الترميز ويُفهرِس مركزياً | لا يستجيب ولا يعالج الحوادث (Project 3) |
| **يُوحّد** كل شيء في مخطط واحد | لا يتخذ قرارات ولا يحجب |
| يُنشئ **التنبيه الأوّلي (Preliminary Alert)** بالقواعد | لا يعمل بالذكاء الاصطناعي |
| يعرض لوحة تفاعلية **لحظية** | — |
| **يُسلّم** الحدث الموحّد + التنبيه الأوّلي آلياً للمشروعين 2 و3 | — |

**جودة المخطط الموحّد ومخرجات التسليم هي مقياس نجاح المشروع** — لأن كل ما تنتجه المشاريع اللاحقة يعتمد عليها.

### ما يضيفه هذا المشروع فوق Wazuh/Kibana

| المحور | المطلوب في مشروعنا | الحالة الجاهزة في Wazuh/Kibana |
|---|---|---|
| 1 | استقبال **8 عائلات مصادر** في مسار واحد | يحتاج تجميعاً وإعداداً منفصلاً لكل عائلة |
| 2 | فك ترميز موحّد لكل العائلات | Decoders متوفّرة، لكن **بمخرجات غير موحّدة بين المصادر** |
| 3 | **مخطط موحّد للأحداث (Common Schema)** | لا يوجد — مخطوطات متغيّرة لكل قاعدة ومصدر |
| 4 | **تنبيه أوّلي موحّد الشكل** قابل للاستهلاك الآلي | تنبيهات خام بأشكال متفاوتة |
| 5 | **لوحة تفاعلية لحظية موحّدة** لكل المصادر | لوحات منفصلة، وزمن تحديث غير لحظي |
| 6 | **تصدير آلي للحدث الموحّد + التنبيه الأوّلي** للمشروعين 2 و3 | غير موجود |
| 7 | سجل أصول (Asset Inventory) مرتبط بالأحداث | قائمة عملاء فقط |
| 8 | مصادقة مركزية + RBAC دقيق + تدقيق دخول | RBAC بسيط على مستوى اللوحة |
| 9 | حفظ السجل الخام مع إثبات سلامته (Hash Chain) | تخزين خام بدون إثبات |
| 10 | مراقبة صحة المصادر والمُجمِّعات | حالة العميل فقط |

**بنود مساندة (تدعم المهمة الأساسية ولا تقودها):** طبقة التحقق وجودة البيانات، دورة حياة التنبيه، وسم الـ False Positive، تقليل الإزعاج. هذه مهام مطلوبة ومُقيَّمة، لكنها **وسائل لضمان جودة المخرجات المُسلَّمة** — لا الهدف النهائي للمشروع. (انظر القسم 4.3)

**القراران المعماريان الحاكمان:**

1. **Elasticsearch هو مخزن أحداث SOC الأساسي.** تُفهرس السجلات الخام والأحداث المُطبَّعة والتنبيهات التي يستهلكها تطبيق SOC في Elasticsearch، مع البيانات الوصفية في PostgreSQL. بروفايل `wazuh-dashboard` يضيف Wazuh Indexer منفصلاً لتشغيل واجهة Wazuh الرسمية وتنبيهاته الأصلية؛ ولا يحلّ محل Elasticsearch أو يشارك فهارسه. **Graylog لا يدخل في المسار الحرج (Critical Path)** — انظر القسم 14.
2. **PostgreSQL يحمل البيانات الوصفية فقط** (مستخدمون، أدوار، أصول، حالة التنبيهات، تسجيلات الدخول، سجل التدقيق، اشتراكات التسليم). لا يُخزَّن أي حدث أمني عالي الحجم في PostgreSQL.

هذا الفصل يعطي المشروع صفة **Modular قابلة للتطوير التدريجي**: كل طبقة قابلة للاستبدال دون كسر الطبقات الأخرى، لأن العقد بينها هو **JSON Schema مُصدَّر في مجلد `/schemas`** وليس كوداً متشابكاً.

---

## 1. المعمارية العامة للنظام

النظام مقسوم إلى **خمس مستويات (Tiers)** مستقلة النشر:

```
┌───────────────────────────────────────────────────────────────────────┐
│  TIER 1 — SOURCES (مصادر السجل)                                        │
│  Windows (Security/System/App) │ Linux (syslog/auth/auditd)            │
│  Network Devices (Router/Switch) │ Firewall │ Web Server │ App │ DB     │
└───────────────┬───────────────────────────────────────────────────────┘
                │  Agent (1514/tcp مشفّر)   |   Syslog (514/udp+tcp)   |   File tail
┌───────────────▼───────────────────────────────────────────────────────┐
│  TIER 2 — COLLECTION (التجميع)                                         │
│  Wazuh Agent (Windows/Linux) │ Syslog-ng (شبكة/جدار) │ Filebeat/Winlogbeat│
└───────────────┬───────────────────────────────────────────────────────┘
                │
┌───────────────▼───────────────────────────────────────────────────────┐
│  TIER 3 — PROCESSING (المعالجة)                          [المرحلة الحرجة]│
│  Wazuh Manager: Decoders → Rules → Alerts                              │
│  Normalizer Service: Common Schema → Enrichment (Asset/MITRE/Geo)      │
│  Validator Service: Schema check → Quality Score → DLQ                 │
└───────────────┬───────────────────────────────────────────────────────┘
                │
┌───────────────▼───────────────────────────────────────────────────────┐
│  TIER 4 — STORAGE (التخزين)                                            │
│  Elasticsearch: soc-raw-* │ soc-events-* │ soc-alerts-* (ILM)          │
│  PostgreSQL: users, roles, assets, alert_state, audit, subscriptions   │
│  Redis: queue, cache, rate-limit, dedup window                         │
└───────────────┬───────────────────────────────────────────────────────┘
                │
┌───────────────▼───────────────────────────────────────────────────────┐
│  TIER 5 — CONSUMPTION (الاستهلاك)                                      │
│  SOC Console (React): Dashboard │ Search │ Alerts │ Assets │ Health    │
│  REST API (FastAPI): كل الوصول يمر عبره — لا وصول مباشر لـ ES من الـ UI│
│  Handoff API: NDJSON Stream │ Webhook │ Kafka (اختياري)                │
│  Wazuh Dashboard / Kibana: أداة Hunting ثانوية (اختيارية)              │
└───────────────────────────────────────────────────────────────────────┘
```

**مبدأ حاكم:** الـ Frontend **لا يتحدث مع Elasticsearch إطلاقاً**. كل القراءات والكتابات تمر عبر الـ API الخاص بالمشروع، حيث تُطبَّق المصادقة، الصلاحيات، تدقيق الوصول، وتقييد الحقول (Field-level filtering). هذا يبسّط RBAC ويجعل الـ API هو نقطة التسليم المستقبلية.

---

## 2. مسؤوليات المكوّنات

| المكوّن | التقنية المقترحة | المسؤولية | ماذا **لا** يفعل |
|---|---|---|---|
| Wazuh Agent | Wazuh Agent 4.x | جمع سجلات Windows/Linux، FIM، تقرير حالة المضيف | لا يطبّع ولا يُقيّم |
| Syslog-ng | syslog-ng 4.x | استقبال Syslog من الشبكة/الجدار (UDP/TCP/TLS)، توجيه إلى ملفات لكل مصدر | لا يفسّر المحتوى |
| Filebeat | Filebeat 8.x | شحن الملفات إلى ES + Modules (nginx/apache/system/postgresql) | لا يعمل Normalization مخصّصاً |
| Winlogbeat | Winlogbeat 8.x | بديل مباشر لوكيل Windows عند عدم استخدام Wazuh Agent لبعض القنوات | — |
| Wazuh Manager | Wazuh Manager 4.x | Decoding + Rule Matching + توليد التنبيهات + Wazuh API | لا يخزّن حالة العمل (Triage) |
| Elasticsearch (مخزن أحداث SOC الأساسي) | ES 8.x | فهرسة وتخزين + تجميعات + ILM | لا يُقرأ مباشرة من الـ UI؛ Wazuh Indexer اختياري ومنفصل |
| **Normalizer Service** | Python — وحدة `modules/normalization/` | تحويل تنبيه Wazuh/سجل خام → **Normalized Event** بالمخطط الموحّد | لا يُصدر تنبيهات |
| **Enrichment Service** | Python — وحدة `modules/normalization/` | ربط الحدث بالأصل، GeoIP، MITRE ATT&CK، حساب Dedup Key | لا يعدّل السجل الخام |
| **Validator Service** | Python — وحدة `modules/quality/` (jsonschema) | التحقق من المخطط، درجة الجودة، حجر الأحداث الفاسدة (DLQ) | لا يُسقط حدثاً بصمت — كل إسقاط له سبب مسجّل |
| **Raw Archive** | ES ILM + MinIO/S3 (اختياري) | حفظ السجل الخام الأصلي + SHA-256 + سلسلة Hash للسلامة | لا يُعدّل بعد الكتابة (WORM) |
| **Alert Service** | Python — وحدة `modules/alerts/` | دورة حياة التنبيه: new → ack → in_progress → closed/false_positive | لا يولّد تنبيهات (Wazuh يفعل) |
| **Asset Service** | Python — وحدة `modules/assets/` + PostgreSQL | مخزون الأصول، الأولوية (Criticality)، الاستكشاف التلقائي | لا يفحص الشبكة (No Active Scanning) |
| **Auth Service** | Python — وحدة `modules/authentication/` + JWT + argon2 | تسجيل الدخول، الجلسات، تدقيق الدخول | — |
| **RBAC Engine** | Python (Dependency في `modules/authentication/`) | `resource:action` + نطاق بيانات (Asset Scope) | — |
| **Health Monitor** | Python — وحدة `modules/sources_health/` + Redis | نبضة لكل مُجمِّع، كشف الصمت، EPS، تأخير الوصول | لا يحاول الإصلاح (Out of scope) |
| **Handoff API** | وحدة `modules/handoff/` + NDJSON / Webhook | تسليم الأحداث المُطبَّعة آلياً للمشاريع التالية | لا يُعيد تعريف المخطط |
| SOC Console | React + TypeScript + Vite | واجهة موحّدة للتحليل | لا منطق أمني client-side |

---

## 3. تدفّق البيانات (Data Flow)

### 3.1 المسار السعيد (Happy Path)

```
[1] المصدر يولّد سطر سجل
        ↓
[2] المُجمِّع (Agent / Syslog-ng / Filebeat) يقرأ ويُضيف: collector_id, source_type,
    collected_at, offset, host metadata
        ↓
[3] الطبقة الخام: يُكتب السجل الأصلي كما هو (Byte-for-byte) إلى soc-raw-YYYY.MM.DD
    مع sha256(original) + prev_hash  ← نقطة الحفظ الخام (Raw Preservation)
        ↓
[4] Wazuh Manager: decoder يفكّ التركيب → rule يطابق → ينتج Alert JSON
    (بدون مطابقة قاعدة: الحدث يبقى सجل عادي، لا يُهمل)
        ↓
[5] Normalizer: يقرأ Alert JSON أو السجل الخام → يُنتج Normalized Event v1.0
    (ECS-aligned) + يحفظ raw_ref للمسار [3]
        ↓
[6] Enrichment: asset_id (بحث بـ IP/hostname)، criticality، geo، MITRE، dedup_key
        ↓
[7] Validator: JSON Schema check + Quality Score (0-100) + تصنيف:
      → valid   ⇒ soc-events-*        (المسار الطبيعي)
      → partial ⇒ soc-events-* + يُعلَّم validation_status=partial + dropped_fields[]
      → invalid ⇒ soc-events-quarantine-* + سبب الرفض (لا إسقاط صامت)
        ↓
[8] Alert Service: يربط التنبيه بالحدث، يحسب severity النهائي من (rule.level × asset.criticality)،
    يطبّق Dedup/Correlation window، يُنشئ/يُحدّث سجل تنبيه في PostgreSQL + soc-alerts-*
        ↓
[9] Health Monitor: يسجّل نبضة + EPS + last_seen لكل collector/source
        ↓
[10] UI: Dashboard (تجميعات ES) │ Search (بحث متقدّم) │ Alerts (طابور Triage)
        ↓
[11] Handoff: GET /api/v1/handoff/events?since=<cursor>  (NDJSON)
              أو Webhook Push عند تطابق فلتر اشتراك
              ⇒ المشروع 2 والمشروع 3 (انظر 14.10)
```

**نقطة النهاية الإلزامية:** المسار لا ينتهي عند اللوحة. الحدث الموحّد + التنبيه الأوّلي **يجب أن يُسلَّما آلياً** إلى المشروعين 2 و3 — وهذا هو مخرج المشروع الأهم.

### 3.2 مسارات الحالات الخاصة

| الحالة | السلوك |
|---|---|
| سجل غير قابل للفك (Undecodable) | يُحفظ خاماً + `parse_ok=false` + يظهر في لوحة الجودة |
| سجل يفشل التحقق | `soc-events-quarantine-*` + سبب + إمكانية إعادة المعالجة بعد إصلاح القاعدة |
| مصدر صامت > العتبة | تنبيه `SOURCE_SILENT` في Health + لوحة الصحة |
| تنبيه مكرر خلال النافذة | `occurrence_count++` + تحديث `last_seen` بدل إنشاء تنبيه جديد |
| انقطاع ES | تخزين مؤقت في Redis Stream + إعادة المحاولة مع Backoff (لا فقدان) |

**ضمانات المعالجة:** كل مرحلة تحمل `event_id` ثابتاً (UUIDv7 مولّد عند أول تطبيع) + `pipeline` object يوثّق ما حدث للحدث في كل مرحلة → **قابلية تتبّع كاملة (Full Traceability)** وهي مطلب أكاديمي مقصود.

---

## 4. متطلبات قاعدة البيانات

### 4.1 الفصل بين المخزنين

| السؤال | Elasticsearch | PostgreSQL |
|---|---|---|
| نوع البيانات | أحداث، سجلات خام، تنبيهات (High Volume, Time-series) | بيانات وصفية علائقية (Low Volume, Transactional) |
| الحجم المتوقع | 10⁵–10⁷ مستند/شهر | 10³–10⁵ صف |
| الحاجة لدقة (ACID) | لا | نعم (مستخدمون، أدوار، أصول، تدقيق) |
| مدة الاحتفاظ | ILM: 7 أيام Hot → 30 Warm → 365 Cold | دائم |

### 4.2 جداول PostgreSQL (24 جدولاً)

> **تحديث:** هذا القسم كان يسرد 12 جدولاً (وجدوله سرد 17 بالفعل). المخطط
> المُنفَّذ **24 جدولاً**، والوصف الكامل — ERD ومرجع الأعمدة وجدول العلاقات
> و`ON DELETE` وما رُفض ولماذا — في [`database/SCHEMA.md`](../database/SCHEMA.md).
> أُضيفت سبعة جداول لم يكن للقسم ذكر بها: `asset_identifiers`،
> `asset_group_members`، `role_data_scopes`، `log_sources`، `rules`،
> `system_settings`، `integrations`.

**الهوية والصلاحيات والتدقيق**

| الجدول | الغرض | حقول رئيسية |
|---|---|---|
| `users` | المستخدمون | id, username, email, password_hash, full_name, is_active, is_locked, failed_attempts, locked_until, last_login_at, mfa_enabled, mfa_secret, deleted_at, created_by, updated_by |
| `roles` | الأدوار | id, name, description, is_system, severity_max |
| `permissions` | الصلاحيات | id, code (`events:read`), resource, action, description |
| `role_permissions` | ربط | role_id, permission_id |
| `user_roles` | ربط | user_id, role_id, granted_by, created_at (`granted_at`) |
| `role_data_scopes` | ★ نطاق بيانات الدور | role_id, asset_group_id — **فارغ يعني لا رؤية (فشل مُغلق)** |
| `sessions` | الجلسات/التوكنات | id, user_id, refresh_token_hash, ip, user_agent, created_at (`issued_at`), expires_at, revoked_at |
| `api_keys` | مفاتيح التسليم الآلي | id, name, prefix, key_hash, scopes, owner_id, last_used_at, usage_count, expires_at, revoked_at |
| `login_audit` | تدقيق الدخول (مطلب 19) | id, user_id, username_attempted, result(success/fail/locked), reason, ip, user_agent, created_at (`at`) |
| `audit_log` | تدقيق كل عمليات الكتابة | id, user_id, actor_type, api_key_id, action, resource_type, resource_id, before, after, ip, request_id, created_at (`at`) |

**الأصول**

| الجدول | الغرض | حقول رئيسية |
|---|---|---|
| `assets` | مخزون الأصول | انظر القسم 9 — و`created_at` هو `first_seen` |
| `asset_groups` | تجميع الأصول (لـ RBAC Scope) | id, name, parent_id, description, is_system — `grp-all` تمثّل المخزون كله |
| `asset_identifiers` | ★ ربط الحدث بأصله | asset_id, identifier_type, value, is_primary, source — **الفريد على (النوع، القيمة)** |
| `asset_group_members` | عضوية الأصل في المجموعة | asset_group_id, asset_id |

**المصادر والقواعد**

| الجدول | الغرض | حقول رئيسية |
|---|---|---|
| `collectors` | سجل المُجمِّعات ونبضاتها | id, collector_id, type, host, version, expected_interval_sec, last_heartbeat, status, is_active |
| `log_sources` | ★ المصادر المنطقية | id, name, source_type, collector_id, external_key, original_format, parser_ref, is_active, last_event_at |
| `rules` | ★ بيانات القواعد من Wazuh + تعديلات محلية | rule_id (مُعرّف Wazuh), name, level, groups, mitre_*, source, is_enabled, severity_override, last_synced_at |

**التنبيهات والجودة والتسليم**

| الجدول | الغرض | حقول رئيسية |
|---|---|---|
| `alerts_state` | حالة التنبيه (المصدر الحقيقي للحالة) | alert_id, event_id, related_event_ids, rule_id, rule_level, severity, severity_score, risk_score, confidence, status, dedup_key, occurrence_count, first_seen, last_seen, asset_id, assignee_id, assigned_by/at, ack_by/at, ack_comment, closed_by/at, close_reason, close_comment, sla_due_at, sla_breached, tags |
| `alert_notes` | تعليقات المحلل | id, alert_id, user_id, body, created_at |
| `fp_feedback` | وسم الـ False Positive كبيانات (انظر 4.3) | id, alert_id, rule_id, asset_id, analyst_id, label, confidence, reason, features(jsonb), created_at |
| `dlq_records` | حجر الأحداث الفاسدة | id, event_id, raw_ref, reason, message, validation_status, source_type, payload(jsonb), schema_errors, retry_count, resolved, resolved_at, resolved_by |
| `handoff_subscriptions` | اشتراكات التسليم | id, name, consumer, channel, target_url, secret_hash, secret_ref, filters(jsonb), format, cursor, cursor_updated_at, is_active, last_delivery_at, last_status, failures, consecutive_failures, disabled_at |

**الإعدادات والتكامل**

| الجدول | الغرض | حقول رئيسية |
|---|---|---|
| `system_settings` | ★ إعدادات سلوك المنصة القابلة للضبط أثناء التشغيل | key (مفتاح أساسي منقوط), value_type, value(jsonb), secret_ref, is_secret, category, is_editable |
| `integrations` | ★ الأنظمة الخارجية المتكاملة وحالتها | id, code, name, kind, config(jsonb), secret_ref, is_enabled, status, last_check_at, last_error |

**تعيين أسماء الأعمدة:** أسماء مثل `issued_at` و`granted_at` و`at` و`first_seen`
**مفاهيمية** في هذا القسم. العمود الفعلي في كل منها هو `created_at` — لا
عمودان لنفس الحقيقة. والترجمة إلى عقد التسليم تقع في **طبقة الـ API** لا في
قاعدة البيانات. الجدول الكامل للتعيين في `database/SCHEMA.md` §4.

**ثلاثة قرارات في هذا المخطط تُسأل في المناقشة:**

1. **`risk_score` مخزَّن في `alerts_state` لا محسوب عند القراءة** — لأن الحساب
   يعتمد على خطورة الأصل **لحظة التنبيه**، وإعادة حسابه بعد ترقية الأصل تُعطي
   رقماً آخر عمّا رآه المحلل وأصدر عليه قراره.
2. **`assets` بلا أعمدة مشتقّة** (`risk_score`, `open_alerts`, `last_seen`) —
   رغم أن القسم 9 يعرضها. كلها تُحسب من `alerts_state` والأحداث، وتخزينها يعني
   **حالة ثانية لنفس الحقيقة** تتباعد عند أول عملية فشلت في منتصفها.
3. **لا مفتاح أجنبي من `alerts_state` إلى `rules`** — تأخّر مزامنة بيانات
   وصفية يجب ألا يمنع تسجيل حادثة أمنية.


### 4.3 ملاحظة مساندة: حساب خطورة التنبيه ووسم الـ False Positive

> **موقع هذا البند:** مساند للمهمة الأساسية، لا يقودها. المشروع **يُصدر** التنبيه الأوّلي؛ ما يحدث له بعد ذلك (التحليل، الربط، القرار) من اختصاص المشروعين 2 و3.

**أ) خطورة التنبيه المحسوبة (`risk_score`)** — تعديل حقيقي يقدّمه مشروعنا فوق `rule.level` الخام:

```
risk_score = clamp( normalized(rule.level) × (asset.criticality / 5) × confidence , 0, 100 )
```

تنبيه متوسط الخطورة على أصل إنتاجي حرج يتقدّم على تنبيه عالٍ على جهاز اختبار. هذا يجعل **التنبيه الأوّلي المُسلَّم للمشروع 2 ذا أولوية ذات معنى** بدلاً من رقم خام.

**ب) وسم الـ False Positive كبيانات منظّمة** — عند إغلاق المحلل تنبيهاً بسبب `false_positive`، يُكتب سجل منظّم في `fp_feedback` يحتوي السمات (rule_id, asset_id, asset_type, source_ip, hour_of_day, occurrence_count, user, process, destination_port) + `label` + `confidence` + `reason` الحر، ويُتاح مؤشر `GET /rules/{id}/fp-rate`.

- **داخل نطاق المشروع:** إنتاج هذه البيانات منظّمة، وإتاحتها في التسليم الآلي، واقتراح تعديلات ضبط يدوية على المحلل.
- **خارج نطاق المشروع:** أي نموذج تعلّم آلي عليها.
- **الفائدة المباشرة:** تخفيف إزعاج التنبيهات على المحلل في لوحة التحكم — وهي مشكلة تشغيلية حقيقية في أي SOC، وليست هدف المشروع.


---

## 5. متطلبات الواجهة البرمجية (API)

**الأساس:** REST، الإصدار في المسار (`/api/v1`)، JSON، OpenAPI 3.1 مُولَّد تلقائياً، مصادقة Bearer JWT + API Key للتسليم الآلي.

| المجموعة | نقاط النهاية الأساسية | ملاحظات |
|---|---|---|
| **Auth** | `POST /auth/login` · `POST /auth/refresh` · `POST /auth/logout` · `GET /auth/me` · `POST /auth/change-password` | Login يُسجَّل في `login_audit` دائماً (نجاح/فشل) |
| **Users/RBAC** | `GET/POST/PATCH/DELETE /users` · `/roles` · `/permissions` · `POST /users/{id}/roles` | `users:admin` required |
| **Assets** | `GET/POST/PATCH /assets` · `GET /assets/{id}` · `GET /assets/{id}/timeline` · `POST /assets/import` (CSV/JSON) · `GET /assets/{id}/risk` | `timeline` = كل أحداث وتنبيهات الأصل |
| **Events** | `GET /events` (بحث متقدّم) · `GET /events/{id}` · `GET /events/{id}/raw` · `POST /events/search` (query DSL مُقيَّد) | بحث بـ: time range, source_ip, host, user, rule, severity, asset_id, tags, free text |
| **Alerts** | `GET /alerts` · `GET /alerts/{id}` · `POST /alerts/{id}/ack` · `/assign` · `/close` · `/false-positive` · `POST /alerts/{id}/notes` · `GET /alerts/stats` | إغلاق FP يكتب في `fp_feedback` |
| **Rules/Decoders** | `GET /rules` · `GET /rules/{id}/stats` · `GET /decoders` · `GET /rules/{id}/fp-rate` | قراءة من Wazuh API + إحصاء FP من قاعدتنا |
| **Quality** | `GET /quality/summary` · `GET /quality/quarantine` · `POST /quality/quarantine/{id}/reprocess` | مؤشرات مطلب 11 |
| **Sources Health** | `GET /sources/health` · `GET /sources/health/{id}` · `GET /sources/collectors` · `GET /sources/collectors/{id}/metrics` · `POST /sources/collectors/{id}/heartbeat` | نبضة داخلية + كشف صمت |
| **Dashboard** | `GET /dashboard/overview` · `/dashboard/trends` · `/dashboard/top-sources` · `/dashboard/top-rules` · `/dashboard/severity-distribution` | تجميعات ES مُخزّنة مؤقتاً في Redis (TTL 30s) |
| **Handoff** | `GET /handoff/events?since=&limit=&types=` (NDJSON stream) · `POST /handoff/subscriptions` · `GET /handoff/subscriptions` · `POST /handoff/test` | انظر القسم 14.5 |
| **Audit** | `GET /audit/logins` · `GET /audit/actions` | `audit:read` required |
| **System** | `GET /system/health` · `GET /system/version` · `GET /system/info` | عام (Healthcheck) |

**قواعد إلزامية:**
- كل استجابة قائمة = `{ items, total, page, page_size, has_next }`.
- كل خطأ = RFC 9457 Problem Details: `{ type, title, status, detail, instance, trace_id }`.
- كل طلب يحمل `X-Request-ID` يُعاد في الاستجابة ويُربط بالـ Logs.
- تحديد معدّل: 100 req/min لكل مستخدم، 1000 req/min لكل API Key.
- الحقول الحساسة (`password_hash`, `mfa_secret`) محجوبة على مستوى الـ Pydantic Response Model.

---

## 6. متطلبات الواجهة الأمامية (Frontend)

**التقنية:** React 18 + TypeScript + Vite + TanStack Query (حالة الخادم) + Zustand (حالة الواجهة) + TailwindCSS + shadcn/ui + Recharts + React Router v6. اختبار: Vitest + Playwright.

| الصفحة | المحتوى الرئيسي | الصلاحية |
|---|---|---|
| `/login` | دخول، رسائل خطأ عامة (لا تكشف وجود المستخدم)، شاشة قفل بعد 5 محاولات | عام |
| `/dashboard` | KPI Cards (أحداث/24س، تنبيهات مفتوحة، مصادر صامتة، EPS) + Timeline trend + توزيع الخطورة + Top 10 rules/sources + آخر التنبيهات الحرجة | `dashboard:read` |
| `/events` | **الشاشة الأهم:** فلاتر متقدّمة (زمن/أصل/مصدر/IP/مستخدم/قاعدة/خطورة) + جدول نتائج + لوحة تفاصيل جانبية (كل الحقول + JSON خام + سلسلة المعالجة) + تصدير CSV/JSON | `events:read` |
| `/alerts` | طابور Triage: قائمة + فلترة بالحالة/المُكلَّف + تفاصيل + أزرار Ack/Assign/Close/**False Positive** + Timeline الحوادث + التعليقات | `alerts:read/write` |
| `/alerts/{id}` | صفحة تفصيلية مع الأدلة (Events مرتبطة + Raw) | `alerts:read` |
| `/assets` | جدول الأصول + فلترة + CRUD + استيراد CSV + شارة الخطورة + آخر نشاط | `assets:read/write` |
| `/assets/{id}` | بطاقة الأصل + Timeline الأحداث + التنبيهات + حالة العميل | `assets:read` |
| `/health` | جدول المُجمِّعات والمصادر (آخر نبضة، EPS، حالة، صمت) + رسوم zooلل زمنية | `health:read` |
| `/quality` | نسبة الأحداث الصالحة/الجزئية/الفاسدة + أسباب الفشل + DLQ مع Reprocess | `quality:read` |
| `/admin/users` | إدارة المستخدمين والأدوار | `users:admin` |
| `/admin/audit` | تدقيق الدخول والعمليات | `audit:read` |
| `/admin/handoff` | اشتراكات التسليم + زر اختبار + آخر تسليم | `handoff:admin` |
| `/profile` | بياناتي + تغيير كلمة السر + الجلسات النشطة (إبطال) | مصادق |

### 6.1 اللحظية (Real-time) — متطلب أساسي، لا تحسين

لوحة التحكم **تفاعلية ولحظية** — هذا أحد مخرجات المشروع الأساسية، وليس رفاهية. يُعامَل كمتطلب معماري كامل:

| الجانب | القرار | السبب |
|---|---|---|
| آلية البث | **SSE** (`GET /api/v1/alerts/stream`) — لا WebSocket | أحادي الاتجاه فعلاً (خادم ← متصفح)، HTTP قياسي، يعمل عبر الـ Proxies، ويعيد الاتصال تلقائياً |
| زمن الظهور | تنبيه جديد يظهر ≤ 3 ثوان من وصوله إلى ES | الحد الذي يجعل اللوحة "لحظية" فعلاً |
| المؤشرات اللحظية | **EPS**، عدد الأحداث/دقيقة، مصادر نشطة، صحة المُجمِّعات — تُحدَّث دورياً (5 ثوانٍ) | تراقب **صحة الخط نفسه**، لا الأحداث فقط |
| بث الأحداث الخام | اختياري: وضع "Live Tail" في صفحة البحث يبث الأحداث المطابقة للفلتر | للمحلل الخبير أثناء تحقيق جارٍ |
| إعادة الاتصال | Backoff تلقائي + استئناف من `Last-Event-ID` | لا فقدان تنبيهات عند انقطاع الشبكة |
| الأداء | التجميع عبر Redis Pub/Sub، لا استعلام ES لكل متصل | 20 محللاً متصلاً يجب ألا يساووا 20 استعلاماً/ثانية |

**قواعد UX إلزامية:**
- لا تُعرض أي بيانات قبل التحقق من الصلاحية (Route Guards + إخفاء عناصر القائمة).
- كل جدول يدعم: ترتيب، ترقيم، حفظ الفلتر في الرابط (Deep-link قابل للمشاركة — مهم للتوثيق الأكاديمي).
- مؤشر حالة البث ظاهر في الشريط العلوي (متصل / منقطع / إعادة محاولة) — لا تُخفِ انقطاع اللحظية.
- Dark Mode افتراضي (بيئة SOC).

---

## 7. مخطط السجل (Log Schema) — الطبقة الخام

**المبدأ:** السجل الخام يُحفظ **كما وصل حرفياً** (Byte-for-byte) مع غلاف يصف سياق جمعه فقط.

```jsonc
{
  "raw_id": "01J8X...",              // ULID
  "collector_id": "syslog-ng-fw01",
  "source_type": "firewall",          // windows|linux|network_device|firewall|web_server|application|database
  "source_name": "FortiGate-100F",
  "source_ip": "10.10.5.1",
  "collected_at": "2026-09-22T08:14:03.221Z",
  "received_at":  "2026-09-22T08:14:03.402Z",
  "original": "date=2026-09-22 time=08:14:03 devname=\"FW01\" ... action=\"deny\"",
  "original_format": "syslog_rfc5424",  // rfc3164|rfc5424|json|cef|leef|csv|windows_evtx|plain
  "encoding": "utf-8",
  "byte_size": 214,
  "file": { "path": "/var/log/remote/fw01/2026-09-22.log", "offset": 994211 },
  "host": { "hostname": "FW01", "ip": "10.10.5.1" },
  "sha256": "9f2c...",                 // سلامة المحتوى
  "prev_hash": "a71b...",              // سلسلة Hash: يربط بالسجل السابق لنفس المصدر
  "chain_position": 88213,
  "parsed": false                      // يُحدَّث إلى true بعد فك التركيب
}
```

**سياسة الاحتفاظ:** `soc-raw-*` — Rollover يومي/50GB، ILM: Hot 7d → Warm 30d → Cold (Searchable Snapshot) 365d → Delete. التقليل في Cold: تُزال الحقول المفهرسة ويُبقى `original` + `sha256` (تخزين اقتصادي مع بقاء الإثبات).

**سلسلة السلامة:** `prev_hash` يجعل أي تعديل على سجل قديم قابلاً للكشف (كل تعديل يكسر السلسلة لكل ما بعده). تُوفَّر نقطة تحقق: `GET /api/v1/quality/integrity/{source}?from=&to=` تعيد نتيجة التحقق من السلسلة.

---

## 8. مخطط الحدث المُطبَّع (Normalized Event Schema v1.0)

**الأساس (محسوم — 2026-09-22):** متوافق مع **ECS (Elastic Common Schema)** لتسهيل التحليل المستقبلي، مع إضافة حقول خاصة بالمشروع تحت جذر `soc.*`. اختير ECS لأن Wazuh 4.x يُصدر حقول ECS أصلاً — فتصبح طبقة التطبيع **تعييناً (Mapping) لا ترجمة كاملة**، وهو أقصر وأقل عرضة للخطأ وأقرب لمخزن Elasticsearch الذي نستخدمه.

```jsonc
{
  "event_id": "018f2a3c-...",        // UUIDv7 — ثابت طوال خط المعالجة
  "event_version": "1.0",
  "@timestamp": "2026-09-22T08:14:03.221Z",  // زمن وقوع الحدث (UTC)
  "ingest_timestamp": "2026-09-22T08:14:04.010Z",
  "processed_at": "2026-09-22T08:14:04.388Z",

  "event": {
    "kind": "event",                 // event | alert | metric
    "category": ["network","authentication"],   // ECS categories
    "type": ["denied","connection"],            // ECS types
    "action": "firewall_deny",
    "outcome": "failure",            // success|failure|unknown
    "severity": 7,                    // 1-15 (من قاعدة Wazuh)
    "severity_label": "high",         // info|low|medium|high|critical
    "risk_score": 63,                 // 0-100 مركّب (severity × criticality × ثقة)
    "original": "date=2026-09-22 ..."  // السطر الأصلي (مرجع سريع)
  },

  "message": "Traffic denied from 203.0.113.44 to 10.10.20.5:3389",
  "raw_ref": "01J8X...",              // ← ربط مباشر بـ soc-raw-*

  "source": { "ip": "203.0.113.44", "port": 51234, "mac": null,
              "geo": { "country_iso": "RU", "city": "Moscow", "asn": 12345 } },
  "destination": { "ip": "10.10.20.5", "port": 3389 },
  "network": { "transport": "tcp", "protocol": "rdp", "direction": "inbound",
               "bytes": 1240, "packets": 8 },

  "host": { "name": "FW01", "hostname": "fw01.corp.local",
            "os": { "family": "fortios", "version": "7.2.5", "platform": "network" },
            "ip": ["10.10.5.1"], "mac": ["00:09:0f:..."] },

  "user": { "name": "CORP\\a.ali", "id": "S-1-5-21-...", "domain": "CORP" },
  "process": { "name": "sshd", "pid": 2211, "ppid": 1,
               "executable": "/usr/sbin/sshd",
               "command_line": "sshd: a.ali [priv]",
               "hash": { "sha256": "..." } },
  "file": { "path": "/etc/passwd", "name": "passwd", "size": 2841 },

  "log": { "level": "warning", "logger": "kernel",
           "file": { "path": "/var/log/auth.log" },
           "origin": "wazuh_agent" },      // wazuh_agent|syslog|filebeat|api

  "rule": { "id": "5710", "name": "sshd: Attempt to login using a non-existent user",
            "level": 5, "groups": ["syslog","sshd","authentication_failed"],
            "source_engine": "wazuh",
            "mitre": { "id": ["T1110"], "tactic": ["Credential Access"],
                       "technique": ["Brute Force"] },
            "compliance": ["PCI-DSS 10.2.4", "GDPR IV_35.7.d"] },

  "collector": { "id": "wazuh-agent-014", "type": "wazuh_agent", "version": "4.9.0",
                 "source_type": "linux" },

  "soc": {                                  // ← حقول خاصة بالمشروع
    "asset_id": "asset-0042",
    "asset_name": "srv-db-01",
    "asset_type": "server",
    "asset_criticality": 5,                 // 1-5
    "asset_environment": "production",
    "asset_owner": "IT-Infra",
    "dedup_key": "5710|203.0.113.44|srv-db-01|3600",   // rule|source|asset|نافذة
    "pipeline": {
      "parse_ok": true,
      "normalization_ok": true,
      "validation_status": "valid",         // valid|partial|invalid
      "dropped_fields": [],
      "enrichments": ["asset_lookup","geoip","mitre"],
      "quality_score": 96,                  // 0-100
      "stages": ["collected","decoded","normalized","enriched","validated","indexed"]
    }
  },

  "tags": ["brute_force","external_ip"],
  "labels": { "department": "finance" },
  "organization": { "id": "org-corp", "name": "Corporate" }
}
```

**ملاحظة تصميمية:** `soc.pipeline.stages` هو سجل رحلة الحدث — يخدم مطلب "Data Validation and Quality" مباشرة ويُعطي الممتحن دليلاً مرئياً على أن كل مرحلة نُفِّذت فعلاً على هذا الحدث تحديداً.

---

## 9. مخطط الأصل (Asset Schema)

```jsonc
{
  "asset_id": "asset-0042",
  "name": "srv-db-01",
  "display_name": "Production Database Server 01",
  "fqdn": "srv-db-01.corp.local",
  "asset_type": "server",           // server|workstation|laptop|network_device|firewall
                                    // |web_server|database|application|container|unknown
  "subtype": "postgresql",
  "ip_addresses": ["10.10.20.5"],
  "mac_addresses": ["00:1a:2b:3c:4d:5e"],
  "hostnames": ["srv-db-01", "srv-db-01.corp.local"],
  "os": { "family": "linux", "distribution": "ubuntu", "version": "22.04",
          "kernel": "5.15.0-88", "architecture": "x86_64" },
  "owner": { "name": "Ahmed Ali", "email": "a.ali@corp.local", "department": "IT-Infra" },
  "business_unit": "Finance",
  "location": { "site": "DC-1", "rack": "R12", "room": "Server Room A" },
  "network": { "zone": "dmz", "vlan": 20, "segment": "10.10.20.0/24" },
  "criticality": 5,                  // 1 (منخفض) - 5 (حرج جداً) ← يضاعف خطورة التنبيه
  "exposure": "external",            // internal|external|both
  "environment": "production",       // production|staging|development|test
  "compliance_scope": ["PCI-DSS","GDPR"],
  "tags": ["database","pii","critical"],
  "discovery_source": "agent",       // agent|syslog|manual|csv_import|api
  "agents": [ { "type": "wazuh", "agent_id": "014", "version": "4.9.0",
                "status": "active", "last_keepalive": "2026-09-22T08:13:50Z" } ],
  "status": "active",                // active|inactive|retired|unknown|maintenance
  "monitoring": { "logs_expected": true, "expected_eps": 25, "silence_threshold_min": 30 },
  "risk": { "score": 72, "open_alerts": 3, "critical_alerts": 1,
            "last_alert_at": "2026-09-22T07:55:00Z" },
  "asset_group_ids": ["grp-finance-servers"],
  "first_seen": "2026-01-11T10:00:00Z",
  "last_seen": "2026-09-22T08:14:03Z",
  "created_by": "user-3", "created_at": "...", "updated_by": "user-3", "updated_at": "..."
}
```

**الاستكشاف التلقائي:** عند وصول حدث يحمل IP/hostname غير معروف، يُنشأ **أصل مرشّح** (`status: unknown`, `discovery_source: syslog`) ويظهر في طابور "Unconfirmed Assets" ليعتمده المحلل. هذا يخدم مطلب مطلب 16 عملياً بدون فحص شبكة فعّال (خارج النطاق).

**ربط الخطورة:** `event.risk_score = clamp(severity_normalized × (criticality/5) × confidence)` — أصل حرج بتنبيهاً متوسطاً قد يتقدّم على أصل عادي بتنبيهاً عالٍ. هذه نقطة نقاش قوية في المناقشة.

---

## 10. مخطط المستخدم والصلاحيات (User / RBAC Schema)

**النموذج:** RBAC كلاسيكي (`User → Roles → Permissions`) + **نطاق بيانات (Data Scope)** على مستوى مجموعة الأصول.

```jsonc
// Permission
{ "code": "events:read", "resource": "events", "action": "read" }

// Role
{ "name": "SOC_Analyst_L1", "is_system": true,
  "permissions": ["dashboard:read","events:read","alerts:read","alerts:write",
                  "assets:read","health:read"],
  "data_scope": { "asset_group_ids": ["grp-all"], "severity_max": "critical" } }

// User
{ "id": "user-7", "username": "a.ali", "email": "a.ali@corp.local",
  "full_name": "Ahmed Ali", "password_hash": "$argon2id$...",
  "is_active": true, "is_locked": false, "failed_attempts": 0,
  "roles": ["SOC_Analyst_L2"], "mfa_enabled": false,
  "last_login_at": "2026-09-22T06:00:00Z",
  "created_at": "...", "password_changed_at": "..." }
```

**الأدوار المُهيّأة مسبقاً (System Roles):**

| الدور | الوصف | صلاحياته الأساسية |
|---|---|---|
| `SuperAdmin` | كل شيء + إدارة النظام | `*` |
| `SOC_Admin` | إدارة القواعد والمصادر والمستخدمين | كل ما عدا `system:admin` |
| `SOC_Analyst_L2` | تحليل، إغلاق، تعديل أصول | `events:*`, `alerts:*`, `assets:write` |
| `SOC_Analyst_L1` | Triage فقط | `events:read`, `alerts:read/write`, `assets:read` |
| `Auditor` | قراءة سجلات التدقيق فقط | `audit:read`, `login_audit:read` |
| `ReadOnly` | مشاهدة فقط | `*:read` |
| `Integrator` | حساب آلي للتسليم | `handoff:read`, `events:read` (بدون UI) |

**قواعد إلزامية:**
- كلمة السر: Argon2id، حد أدنى 12 حرفاً، رفض الكلمات الشائعة.
- قفل الحساب: 5 محاولات فاشلة → قفل 15 دقيقة (يُسجَّل بـ `reason: "exceeded_attempts"`).
- Access Token: 15 دقيقة. Refresh Token: 8 ساعات (قابل للإبطال، مُخزَّن مُهشَّراً في `sessions`).
- **التدقيق (مطلب 19):** كل محاولة دخول — ناجحة أو فاشلة أو مقفلة — تُكتب في `login_audit` مع Geolocation و`user_agent`. كل عملية كتابة عبر API تُكتب في `audit_log` مع القيمة قبل وبعد.
- لا يوجد مسار لتصعيد الصلاحية: `user_roles` لا يمكن أن يمنح صلاحية غير موجودة في `SuperAdmin`، وكل منح يُدقَّق (`granted_by`).

---

## 11. مخطط التنبيه الأوّلي (Preliminary Alert Schema)

> **تعريف:** "التنبيه الأوّلي" = ناتج مطابقة قاعدة مباشرة على حدث واحد أو على نافذة تكرار قصيرة. **لا** يتضمّن ربطاً بين مصادر مختلفة ولا استنتاجاً ولا قراراً — تلك مسؤولية المشروعين 2 و3. المشروع يضمن **شكله الموحّد وقابليته للاستهلاك الآلي**، لا عمق تحليله.

```jsonc
{
  "alert_id": "alert-018f...",
  "event_id": "018f2a3c-...",         // الحدث المُشغِّل الأول
  "related_event_ids": ["018f...","018f..."],   // كل الأحداث ضمن نافذة التكرار
  "rule": { "id": "5710", "name": "...", "level": 5, "groups": ["..."] },
  "title": "Brute Force Attempt Against srv-db-01",
  "description": "5 failed SSH logins for non-existent users from 203.0.113.44 within 10 min.",
  "severity": "high",                 // info|low|medium|high|critical
  "severity_score": 7,
  "risk_score": 78,
  "status": "new",                    // new|acknowledged|in_progress|closed|false_positive|suppressed
  "dedup_key": "5710|203.0.113.44|srv-db-01|3600",
  "occurrence_count": 5,
  "first_seen": "2026-09-22T07:45:00Z",
  "last_seen":  "2026-09-22T07:55:00Z",

  "asset": { "asset_id": "asset-0042", "name": "srv-db-01",
             "criticality": 5, "environment": "production" },

  "assignment": { "assignee_id": "user-7", "assigned_by": "user-2", "assigned_at": "..." },
  "acknowledgement": { "by": "user-7", "at": "...", "comment": "Investigating" },
  "closure": { "by": "user-7", "at": "...", "reason": "false_positive",
               "comment": "Pen-test scheduled — approved activity",
               "fp_label": { "label": "false_positive", "confidence": "high" } },

  "mitre": { "tactic": ["Credential Access"], "technique": ["T1110"] },
  "evidence": { "raw_refs": ["01J8X..."], "event_ids": ["018f..."], "count": 5 },

  "sla": { "due_at": "2026-09-22T11:45:00Z", "breached": false },
  "notifications_sent": [ { "channel": "webhook", "target": "sub-1", "at": "..." } ],
  "tags": ["brute_force"], "labels": {},
  "created_at": "...", "updated_at": "..."
}
```

**دورة الحياة:**
```
new ──ack──► acknowledged ──start──► in_progress ──► closed
 │                                        │
 └────────────────► false_positive ◄──────┘   (يُنتج سجل FP في fp_feedback)
                    suppressed (يدوي أو بفلتر اشتراك)
```
**كل انتقال يُسجَّل** في `audit_log` مع المنفّذ والوقت — مطلب أساسي لإثبات قابلية التدقيق (Auditability) في المناقشة.

---

## 12. هيكل مجلدات المشروع

### 12.1 المبدأ الحاكم

المجلدات العليا تحمل **القوالب التصريحية** (Declarative Artifacts): إعدادات،
سياسات، مواصفات، تعيينات. وكل **الكود التنفيذي** يعيش في
`backend/app/modules/<domain>/`.

سبب الفصل: المواصفة التصريحية تُراجَع ويُستشهد بها في التقرير بمعزل عن الكود،
وتُعدَّل بلا إعادة بناء صورة Docker (لأنها مُثبَّتة كأحجام للقراءة فقط)، ويمكن
لغير المبرمج قراءتها. ولا يوجد مجلد بلا وظيفة تنفيذية: كل واحد منها إمّا
يُثبَّت في حاوية (rules → Wazuh، collectors → syslog-ng/Filebeat)، أو يُربط
كحجم للقراءة في حاوية الـ API (`normalization/`, `authentication/`,
`assets/`, `schemas/`)، أو يُقرأ بهجرة Alembic (`database/`)، أو ترصده
Elasticsearch كقوالب فهارس (`ops/elasticsearch/`).

### 12.2 الشجرة الفعلية

★ = مجلد يخصّ تخصص المشروع (لا يُغطّيه أي مكوّن جاهز)

```
soc-platform/
├── README.md                      ← نقطة الدخول: المهمة، التشغيل السريع، القواعد
├── .env.example                   ← مرجع كل متغيّر — يُنسخ إلى .env
├── Makefile                       ← أوامر مختصرة (اختياري فوق docker compose)
│
├── backend/                       ← ★ خدمة FastAPI — كل وصول للبيانات يمرّ منها
│   ├── Dockerfile
│   ├── pyproject.toml             ← الاعتماديات + ruff + pytest
│   └── app/
│       ├── main.py                ← create_app() + lifespan
│       ├── core/                  ← config, constants, logging, middleware,
│       │                            exceptions, clients, health
│       ├── db/                    ← Base + NAMING_CONVENTION + session
│       ├── schemas/               ← Pydantic (يُتحقق منها مقابل /schemas)
│       ├── api/v1/                ← router.py + endpoints/ (النظام فقط الآن)
│       └── modules/               ← ★ وحدة لكل نطاق — انظر 12.3
│
├── frontend/                      ← لوحة React اللحظية
│   ├── Dockerfile                 ← مرحلة بناء + nginx
│   ├── nginx.conf                 ← بلا تخزين مؤقت + مهلة SSE
│   └── src/
│       ├── App.tsx                ← المسارات
│       ├── components/            ← AppLayout
│       ├── pages/                 ← صفحة لكل مسار
│       ├── lib/                   ← config, api, systemApi
│       └── types/                 ← مُولَّد من OpenAPI لاحقاً
│
├── database/                      ← تهجيرات Alembic + alembic.ini
├── collectors/                    ← syslog-ng/ + filebeat/
├── parsers/                       ← decoders/ — مُثبَّتة في Wazuh
├── normalization/                 ← ★ تعيينات ECS لكل نوع مصدر
├── rules/                         ← ★ قواعد الكشف → التنبيه الأوّلي
├── dashboards/                    ← تعريفات اللوحات كبيانات
├── authentication/                ← سياسات RBAC وأدوار النظام
├── assets/                        ← تصنيف الأصول وقوالب الاستيراد
├── schemas/                       ← ★ JSON Schema — عقود التسليم
├── ops/                           ← elasticsearch/ (قوالب + ILM) + scripts/
├── tests/                         ← ★ fixtures/logs + integration + e2e
├── deployment/                    ← سكربتات النشر والنسخ الاحتياطي
└── documentation/                 ← ARCHITECTURE.md + ROADMAP.md + diagrams/
```

### 12.3 وحدة الخادم (Module)

كل وحدة هي مجلد مستقل تحت `backend/app/modules/` يتكوّن من:

```
modules/<domain>/
├── __init__.py
├── router.py        ← نقاط النهاية — بلا منطق، تُفوّض للخدمة
├── schemas.py       ← Pydantic للطلب والاستجابة
├── service.py       ← ★ منطق النطاق
├── repository.py    ← الوصول للبيانات (Elasticsearch أو PostgreSQL)
└── README.md        ← غرض الوحدة وحالتها
```

**قاعدة الاعتمادية:** `api → modules → core`. لا استيراد عكسي، ولا استيراد
بين وحدة وأخرى إلا عبر `service`.

**الوحدات وأرقام مراحلها:**

| الوحدة | المرحلة | الوحدة | المرحلة |
|---|---|---|---|
| ingestion | 1 | alerts | 6 |
| parsers | 2 | assets | 7 |
| normalization | 3 | authentication | 8 |
| quality | 4 | audit | 8 |
| events | 5 | sources_health | 10 |
| | | handoff | 11 |

**لا يُنشأ مجلد وحدة قبل بدء مرحلتها** — المجلد الفارغ يُوهم بإنجاز غير موجود.

**قاعدة معمارية:** كل مسار منطقي في الكود يقابل مطلباً مرقّماً في وثيقة المشروع — يسهّل ربط الفصول بالكود في التقرير النهائي.

---

## 13. معمارية Docker

```yaml
# مبدأ: Profiles — تشغيل ما تحتاجه فقط
profiles:
  core:        [elasticsearch, postgres, redis]            # الطبقة الأساسية
  app:         [api, frontend]                             # التطبيق
  security:    [wazuh-manager]                             # الفك والقواعد
  collectors:  [syslog-ng, filebeat]                       # التجميع
  optional:    [kibana]                                    # تحقيق نصي فقط
  wazuh-dashboard: [wazuh-indexer, wazuh-dashboard]        # واجهة Wazuh الرسمية
```

> `wazuh-dashboard` بروفايل اختياري يتطلب Wazuh Indexer منفصلاً. منفذ
> Indexer الداخلي 9200 غير منشور على المضيف، لذا لا يتعارض مع Elasticsearch؛
> لكنه يزيد استهلاك الذاكرة والتخزين. الوضع الافتراضي يبقي `INDEXER_URL`
> فارغاً، وعند تفعيل البروفايل يُوجّه تنبيهات Wazuh الأصلية إلى فهرس Wazuh.
>
> **لا `worker` منفصل بعد.** المهام الخلفية (مراقبة الصحة، التسليم) تُنفَّذ
> داخل الـ API عند مراحلها؛ ويُفصَل عامل مستقل عند ظهور حاجة حقيقية للتحجيم
> الأفقي (المرحلة 10 و11).

| الخدمة | Image | البروفايل | الشبكة | المنافذ | الحد | Healthcheck |
|---|---|---|---|---|---|---|
| الخدمة | Image | البروفايل | الشبكة | المنافذ المنشورة والربط | الحد | Healthcheck |
|---|---|---|---|---|---|---|
| `elasticsearch` | `elasticsearch:8.17.0` | core | `soc-backend` | 9200 → `127.0.0.1` | 2g | `_cluster/health` |
| `postgres` | `postgres:16-alpine` | core | `soc-backend` | 5432 → `127.0.0.1` | 1g | `pg_isready` |
| `redis` | `redis:7-alpine` | core | `soc-backend` | 6379 → `127.0.0.1` | 768m | `redis-cli ping` |
| `api` | `backend/Dockerfile` | app | `soc-frontend`+`soc-backend`+`soc-ingest` | 8000 → `127.0.0.1` | 1g | `/system/health/live` |
| `frontend` | `frontend/Dockerfile` | app | `soc-frontend` | 5173 → `127.0.0.1` | 256m | `wget /healthz` |
| `wazuh-manager` | `wazuh/wazuh-manager:4.9.2` | security | `soc-backend`+`soc-ingest` | 1514 → `0.0.0.0` · 1515 و55000 → `127.0.0.1` | 2g | `wazuh-control status` |
| `syslog-ng` | `balabit/syslog-ng:4.8.1` | collectors | `soc-ingest` | 514/udp · 601/tcp · 6514/tcp → `0.0.0.0` | 256m | `syslog-ng-ctl stats` |
| `filebeat` | `beats/filebeat:8.17.0` | collectors | `soc-backend`+`soc-ingest` | — | 512m | **بلا فحص — عن قصد** |
| `kibana` | `kibana:8.17.0` | optional | `soc-backend`+`soc-frontend` | 5601 → `127.0.0.1` | 1g | `/api/status` |

**الشبكات (عزل مقصود):**
- `soc-ingest` — المصادر والمُجمِّعات فقط (`internal: true`: لا إنترنت ولا
  وصول لـ PostgreSQL).
- `soc-backend` — الطبقة الداخلية (`internal: true`: ES, PG, Redis, Wazuh, API).
- `soc-frontend` — الـ API والواجهة فقط. الشبكة الوحيدة المتصلة بالعالم.

**مبادئ ملزمة:**
1. **فصل المنافذ الإدارية عن منافذ الاستقبال** — بمتغيّرين:
   `SOC_BIND_ADDR=127.0.0.1` للمنافذ الإدارية (قواعد بيانات، فهارس، لوحات،
   API)، و`SOC_INGEST_BIND_ADDR=0.0.0.0` لمنافذ استقبال السجلات (الأجهزة
   الحقيقية هي التي تتصل بنا). الجدول الكامل لكل منفذ في
   [docker/PORTS.md](../docker/PORTS.md).
2. **لا كلمة سر نصّية في ملف التنسيق** — `POSTGRES_PASSWORD` يُقرأ من `.env`
   عبر حارس `${VAR:?...}`، فإن غاب فشل التشغيل برسالة تشرح الأمر الصحيح.
   البديل — قيمة افتراضية مكتوبة — يعني منصة تقلع بكلمة سر يعرفها كل قارئ
   للمستودع، وهذه أشهر ثغرة في مشاريع التخرّج.
3. **`--env-file` إلزامي في كل أمر** — لأن `.env` في جذر المستودع لا بجانب
   ملف التنسيق، ونسختان تعنيان تباعداً صامتاً.
4. **حدود موارد صريحة** لكل خدمة — المجموع ≈ **8.8 GB**، و`core + app`
   وحدهما ≈ 4.3 GB (فهرس الموارد في [docker/README.md](../docker/README.md)).
5. **الانتظار بأقل قدر لازم** — الـ API ينتظر PostgreSQL و Redis **صحّيين**،
   وElasticsearch **مبدوءاً** فقط: انتظار 60 ثانية إقلاعه يُبطئ كل تشغيل بلا
   داعٍ، والـ API يتعامل مع تأخّره بنفسه ويُبلّغ عنه بصدق في `/system/health`.
   أما `frontend` فينتظر الـ API **صحّياً** — لأن Nginx يُحلّ اسم `api` عند
   الإقلاع ويرفض العمل إن غاب، فهذا شرط صلب لا ترتيب شكلي.
6. **Volumes مسمّاة** (`pg-data`, `redis-data`, `es-data`, `wazuh-data`,
   `wazuh-logs`, `syslog-data`) — `docker compose down -v` يعيد بيئة نظيفة.
7. **المجلدات التصريحية مُثبَّتة في الحاويات** — `rules/` و`parsers/` داخل
   Wazuh، و`normalization/` و`authentication/` و`assets/` و`schemas/` و
   `database/` داخل الـ API للقراءة فقط. تعديل مواصفة تطبيع لا يحتاج إعادة
   بناء صورة.
8. **`stop_grace_period` سخيّ للإغلاق الآمن** — 120 ثانية لـ Elasticsearch
   (يفرّغ الفهارس من الذاكرة)، و60 ثانية لـ PostgreSQL وWazuh، و30 لـ API.
   القيمة الافتراضية 10 ثوانٍ تقتل العملية قتلاً.
9. **لا TLS بين Wazuh وIndexer** — لأنه لا يوجد Indexer. TLS الخاص
   بـ syslog (6514) مُعلَّق في `syslog-ng.conf` بشرح: تشغيل TLS بلا شهادة
   يمنع syslog-ng من الإقلاع أصلاً.

**حجم الطلب المتوقع:** `core + security + collectors + app` ≈ **7 GB** —
وهي خطة العرض الأكاديمي، وKibana وحدها معطَّلة.

**الإثبات:** [docker/VERIFICATION.md](../docker/VERIFICATION.md) — معايير
القبول لكل فحص ونتائجه، مولَّدة من `deployment/scripts/verify-infra.sh` لا
مكتوبة بيد.

---

## 14. نقاط التكامل بين Wazuh و Elasticsearch و Logstash و Graylog والتطبيق

### 14.1 Wazuh Agent → Wazuh Manager
| البند | القيمة |
|---|---|
| البروتوكول | TCP 1514، مشفّر بمفتاح كل وكيل (`client.keys`) |
| الاتجاه | Outbound من الوكيل فقط (لا منفذ وارد على المضيف المراقب) |
| التسجيل | `POST /agents` على Manager API (55000) أو `manage_agents` |
| المجموعات | `agent-groups/` — إعدادات مختلفة لكل عائلة (windows/linux/web) |
| الحالة | نبضة كل 10 ثوان → تُقرأ في health monitor |

### 14.2 المصادر غير الوكيلية → Elasticsearch (العملية المباشرة)
| المصدر | المسار |
|---|---|
| أجهزة الشبكة | `Device → syslog-ng:514/udp → /var/log/remote/<dev>/<date>.log → Filebeat → soc-raw-*` |
| جدار الحماية | نفس المسار + Profile خاصة (FortiGate/pfSense/Cisco ASA) + TLS 6514 |
| Web Server | Filebeat `nginx`/`apache` module على المضيف → `soc-raw-*` |
| Application | Filebeat `filestream` على ملفات JSON → `soc-raw-*` (يُفكّ تلقائياً) |
| Database | Filebeat `postgresql`/`mysql` module + سجلات التدقيق → `soc-raw-*` |
| Wazuh Alerts | Filebeat على Manager يقرأ `alerts.json` → `soc-wazuh-alerts-*` |

### 14.3 Wazuh Manager → التطبيق المخصّص (ثلاث قنوات بديلة)

| القناة | الآلية | متى تُستخدم |
|---|---|---|
| **A — Filebeat (الافتراضية)** | `alerts.json` → ES → الـ Normalizer يقرأ من `soc-wazuh-alerts-*` | ✅ الافتراضي: مرن، لا يفوّت شيئاً، قابل لإعادة المعالجة |
| **B — Integrator Script** | Wazuh `integration` يستدعي `custom-normalizer` بـ JSON على stdin → يدفع إلى `POST /api/v1/ingest/event` | للأحداث عالية الأهمية الفورية (Critical) |
| **C — Wazuh API Pull** | الـ Worker يستدعي `GET /alerts` من Manager API 55000 دورياً | بيانات تاريخية / إعادة بناء |

**القرار:** نبدأ بـ **A** (الأكثر متانة)، ونضيف **B** لاحقاً كمسار سريع للتنبيهات الحرجة فقط.

### 14.4 Logstash — قرار الاستخدام
**لا يُستخدم Logstash في المسار الحرج.** المسار الافتراضي هو Filebeat → Elasticsearch مباشرة، لأن Filebeat أخفّ بكثير ويغطي الحاجة. 
يُضاف Logstash **فقط** إذا ظهرت حاجة تجهيز معقّد لا يغطيه Normalizer الخاص بنا (مثال: تحويل CEF/LEEF معقّد من عدة مورّدين). في هذه الحالة يُحوَّل دورة حياة الـ Logstash إلى `docker/stacks/collectors/logstash/` ويوضع **في نفس المرحلة** بين Filebeat و ES — بدون تغيير أي عقد آخر.

### 14.5 Graylog — تكامل اختياري (خارج المسار الحرج)
Graylog يُوضع كـ **طبقة استقبال ثانية** لمصادر GELF/Syslog غير القياسية:
```
Source → Graylog (input) → Stream/Output → HTTP/GELF Forwarder → POST /api/v1/ingest/raw
```
يُشغَّل تحت `--profile optional` فقط. **المبرر المكتوب للتقرير:** تجنّب مصدرَي حقيقة، وتوفير ~2GB RAM، وعدم تكرار مسؤولية فك التركيب بين Graylog Extractors وWazuh Decoders.

### 14.6 التطبيق المخصّص ↔ Elasticsearch
| العملية | الفهرس | نوع الصلاحية |
|---|---|---|
| حفظ السجل الخام | `soc-raw-*` | write |
| قراءة تنبيهات Wazuh | `soc-wazuh-alerts-*` | **read-only** (لا يكتب التطبيق هنا إطلاقاً) |
| كتابة الأحداث المُطبَّعة | `soc-events-*` | write |
| كتابة/تحديث التنبيهات | `soc-alerts-*` | write |
| حجر الأحداث الفاسدة | `soc-quarantine-*` | write |
| بحث الواجهة | كل ما سبق | read (مُقيَّد بالصلاحيات) |

**قاعدة:** التطبيق يستخدم **حساب ES منفصل بصلاحيات محدودة** — لا يستخدم حساب `elastic` superuser. هذا بند أمني يجب إثباته في المناقشة.

### 14.7 التطبيق ↔ PostgreSQL
SQLAlchemy 2.0 (async) + Alembic. كل البيانات الوصفية (القسم 4.2). التحقق من المخطط عبر Pydantic v2.

### 14.8 التطبيق ↔ Wazuh API
قراءة فقط: قائمة الوكلاء وحالتهم، القواعد، Syscheck (FIM)، حالة الـ Manager. تُخزَّن مؤقتاً في Redis (TTL 60s) لتقليل الحمل.

### 14.9 الواجهة ↔ التطبيق
REST + JWT. SSE لبث التنبيهات الحيّة. لا اتصال مباشر بأي خدمة أخرى.

### 14.10 التسليم للمشروع 2 والمشروع 3 (مطلب 21) — مخرج المشروع الأهم

**ما يُسلَّم بالضبط:** الحدث الموحّد (`normalized-event.v1`) **+ التنبيه الأوّلي** (`alert.v1`) المرتبط به، مع `raw_ref` الذي يسمح للمشروع المستقبِل بالوصول للسجل الخام عند الحاجة. لا تُسلَّم سجلات خام غير موحّدة إلا بطلب صريح.

**نموذج التسليم:** مستهلكان مستقلان تماماً، لكل واحد اشتراكه وفِلتره وموضعه (Cursor) الخاص:

| | المشروع 2 | المشروع 3 |
|---|---|---|
| الاشتراك | `handoff_subscriptions.consumer = "project_2"` | `handoff_subscriptions.consumer = "project_3"` |
| الفلتر | مُعرَّف في `filters(jsonb)` مستقلاً لكل مشروع | مستقل تماماً |
| الصيغة | اختيارية لكل اشتراك: `full` (كل الحقول) / `core` (الحقول الأساسية فقط) | مستقلة |
| Cursor | `cursor` خاص لكل اشتراك (`since=`) | مستقل |
| التأثير | **لا يعرف أحدهما عن الآخر — تعطيل أحدهما لا يؤثر على الآخر** | — |

> **يجب تحديد متطلبات المشروعين 2 و3 بدقة قبل تثبيت الفلاتر** — `filters` مبنيّة لتستوعب أي منهما دون تغيير في المخطط أو الكود. (سؤال مفتوح للمشرف — انظر نهاية الوثيقة.)

**قنوات التسليم (ثلاث، قابلة للاستخدام معاً):**

| الصيغة | الاستخدام | الثبات |
|---|---|---|
| `GET /handoff/events?since=<cursor>&consumer=` → **NDJSON** | السحب الآلي (Pull) | ✅ الافتراضي — الأكثر متانة |
| **Webhook Push** مع HMAC-SHA256 في `X-SOC-Signature` | الدفع الفوري للمشروع المهتم بزمن استجابة منخفض | عند تحقق فلتر |
| **Kafka topic** `soc.normalized.events.v1` (اختياري) | إن احتاج أحد المشروعين معالجة بثّية | يُضاف دون تغيير المخطط |
| **ملف `/schemas/handoff-event.v1.schema.json`** | العقد الرسمي المُسلَّم للمشروعين كتابةً | ★ وثيقة العقد |

**ضمانات العقد (يجب إثباتها في المناقشة):**

| الضمان | التطبيق |
|---|---|
| **At-least-once** | لا يضيع حدث؛ قد يتكرر عند إعادة المحاولة |
| **Idempotency** | `event_id` (UUIDv7) ثابت — المستهلك يزيل التكرار بنفسه، والـ Cursor يمنع التكرار في المسار الطبيعي |
| **الترتيب** | مرتَّب تصاعدياً بـ `@timestamp` ثم `event_id` داخل كل مشروع |
| **الإصدار** | `event_version` صريح؛ ترقية المخطط **إضافية فقط (Additive-only)**؛ فترة إشعار للإهمال (Deprecation) لا تقل عن إصدارين |
| **الأمان** | يُسلَّم حساب من نوع `Integrator` فقط: API Key + `scopes` محدودة + تحديد معدّل لكل مشروع |
| **التدقيق** | كل عملية تسليم (نجاح/فشل/عدد الأحداث) تُسجَّل في `audit_log` |
| **إعادة المحاولة** | Backoff تصاعدي + عدّاد `failures` + تعطيل تلقائي عند تكرّر الفشل (دون إيقاف خط المعالجة) |
| **الإثبات** | سكربت مستهلك مرجعي (مهمة 107) يجتاز التحقق من 1000 حدث بنسبة 100% |

---

## 15. استراتيجية الاختبار

**الهرم:** 60% وحدة، 30% تكامل، 10% من الطرفين.

| المستوى | النطاق | الأدوات | أمثلة محددة |
|---|---|---|---|
| **وحدة** | Normalizer لكل نوع مصدر، Validator، حساب risk_score، dedup_key، RBAC dependencies، دوال المصادقة | pytest + fixtures من `tests/fixtures/logs/` | "سطر FortiGate بترتيب حقول مختلف → نفس الحدث المُطبَّع"، "JWT منتهي → 401"، "مستخدم بلا `assets:write` → 403" |
| **عقد (Contract)** | كل استجابة API مقابل JSON Schema + الصلاحيات | pytest + jsonschema | "GET /events يعيد حقول المخطط الإلزامية"، "schema drift بين `/schemas` و Pydantic = فشل البناء" |
| **تكامل** | خط كامل عبر Docker Compose | pytest + testcontainers | "حقن سجل في syslog-ng → خلال 30ث يوجد مستند في `soc-events-*`"، "إيقاف redis → لا فقدان أحداث" |
| **إعادة معالجة (Replay)** | كل عيّنات `fixtures/logs/` تُمرَّر عبر خط المعالجة | سكربت `replay_fixtures.py` | يثبت أن كل مصدر مدعوم يُعالَج فعلاً + يمنع الانحدار (Regression) |
| **أمن** | مصفوفة RBAC كاملة، تلاعب JWT، حقن ES DSL، IDOR، Brute-force | pytest + يدوي | "كل دور × كل نقطة نهاية = متوقع 200/403" — جدول يُعرض في المناقشة |
| **أداء** | Replay بضغط (1000 EPS) | Locust + سكربت حقن | قياس زمن الوصول P95، EPS المستقبَل، عدم فقدان |
| **واجهة** | مسارات حرجة | Playwright | login → search → open alert → mark FP → تحقق من التحديث في الواجهة |

**بنية الاختبار الحاسمة:** مجلد `tests/fixtures/logs/` يحتوي **عيّنة حقيقية واحدة على الأقل لكل مصدر من الـ 8 المذكورة في النطاق** (Windows EVTX/JSON، Linux syslog+auditd، Router، Firewall، Nginx، Apache، تطبيق JSON، PostgreSQL audit). هذا المجلد هو **الدليل المادي** على تغطية النطاق في المناقشة، ونقطة التشغيل لكل من الاختبارات والتوثيق والتجربة الحيّة.

---

## 16. مراحل التنفيذ (Implementation Phases)

| المرحلة | الاسم | المخرج القابل للتحقق | الاعتماد |
|---|---|---|---|
| **0** | الأساس والبيئة | `docker compose up --profile core` يعمل + `/system/health` = 200 | — |
| **1** | التجميع | كل مصدر من الـ 8 يولّد مستنداً في `soc-raw-*` | 0 |
| **2** | الفك والتحليل | Wazuh يولّد تنبيهات لكل عائلة قواعد | 1 |
| **3** | التطبيع | كل تنبيه → حدث مطابق لـ `normalized-event.v1` | 2 |
| **4** | التحقق والجودة + الحفظ الخام | DLQ + درجة جودة + سلسلة Hash قابلة للتحقق | 3 |
| **5** | التخزين والبحث | `GET /events` يبحث ويصفّح ويجمّع | 4 |
| **6** | التنبيهات | دورة الحياة كاملة + تسجيل FP | 5 |
| **7** | الأصول | CRUD + استكشاف تلقائي + Timeline | 5 |
| **8** | المصادقة و RBAC | مصفوفة صلاحيات كاملة + تدقيق دخول | 5 |
| **9** | الواجهة | كل الصفحات مربوطة بالـ API الحقيقي | 5–8 |
| **10** | صحة المصادر | كشف الصمت + EPS + لوحة الصحة | 4 |
| **11** | التسليم | NDJSON + Webhook + اختبار عقد | 6 |
| **12** | التقوية والتحقق النهائي | اختبار حمل + مصفوفة أمنية + سيناريو عرض | الكل |

> **ملاحظة الترتيب:** المراحل 6، 7، 8، 10 **مستقلة عن بعضها** بعد المرحلة 5 ويمكن تنفيذها بالتوازي أو إعادة ترتيبها حسب توفر الوقت. المرحلة 9 تحتاج الواجهات الخلفية جاهزة (أو Mock API مؤقت لبدء العمل فيها بالتوازي).

---

## 17. خارج النطاق (صريحاً)

| مستبعد | سبب الاستبعاد | الجهة المسؤولة عنه |
|---|---|---|
| AI/ML · UEBA · كشف الشذوذ | لا تعلّم آلي في هذا المشروع | **المشروع 2 / 3** — يستهلكان `soc-events-*` + `fp_feedback` المُسلَّمين من هنا |
| الربط والتحليل المتقدّم بين الأحداث (Correlation) | مشروعنا يُنشئ **التنبيه الأوّلي** فقط بقواعد مباشرة | **المشروع 2** — يستهلك `soc-events-*` + `soc-alerts-*` |
| استجابة آلية · SOAR · حجب تلقائي | لا تنفيذ إجراءات على الشبكة | **المشروع 3** — يستهلك التنبيه الأوّلي عبر `/handoff/events` |
| المعالجة الذاتية (Autonomous Remediation) | خطر تشغيلي | **المشروع 3** |
| فحص الشبكة الفعّال (Active Scanning) | تغيير سلوك بيئة الإنتاج | أداة إدارة أصول منفصلة |

**ملاحظة للتقرير:** كل بند مستبعد هنا **له نقطة تسليم مُعرَّفة** (مخطط + نقطة نهاية API + اشتراك تسليم) في هذا المشروع، أي أن الاستبعاد تصميمي وليس نقصاً. هذا ما يجعل البيئة "معيارية" فعلاً: المشروع 1 يَجمَع ويُوحّد ويُنشئ التنبيه الأوّلي ويُسلّم؛ والمشروعان 2 و3 يبنيان فوق مخرجاته دون أن يُعيدا بناء طبقة الجمع.

---

## 18. المخاطر والتخفيف

| المخاطرة | الاحتمال | الأثر | التخفيف |
|---|---|---|---|
| استهلاك موارد (Wazuh+ES+PG على جهاز واحد) | مرتفع | مرتفع | Profiles + حدود موارد + إيقاف Kibana + تشغيل تدريجي بالبروفايلات |
| تشابك المخططات بين المصادر | مرتفع | مرتفع | `/schemas` كمصدر حقيقة وحيد + اختبار Contract في CI |
| فقدان أحداث عند انقطاع ES | متوسط | مرتفع | Redis Stream مع Backoff + إعادة محاولة + قياس |
| حجم سجل خام يفوق التوقّع | متوسط | متوسط | ILM + Rollover عند 50GB + تقليل Cold |
| تأخير الواجهة عن الـ API | متوسط | منخفض | Mockoon/OpenAPI Mock للبدء المتوازي على الواجهة |
| انفجار التنبيهات (Alert Fatigue) | مرتفع | متوسط | Dedup Key + نافذة تكرار + `risk_score` مركّب + False-Positive Feedback |
| أمن Elasticsearch في بيئة التطوير | متوسط | مرتفع | `xpack.security` معطَّل للتطوير وموثّق بتحذير صريح + جدول تشديد في [docker/README.md](../docker/README.md) — **يُغلق قبل أي نشر** |

---

## 19. أسئلة مفتوحة تحتاج قراراً قبل التنفيذ

| # | السؤال | الأثر | متى يجب حسمه |
|---|---|---|---|
| 1 | **ما هو المشروع 2 بالضبط؟** (تحليل/ربط؟ تعلّم آلي؟ UEBA؟) وما حقوله المطلوبة من التسليم؟ | يحدّد `filters` الاشتراك وصيغة التسليم (`full` أم `core`) | قبل المهمة 102 |
| 2 | **ما هو المشروع 3؟** وهل يحتاج دفعاً فورياً (Webhook) أم سحباً دورياً؟ | يحدّد إن كان الـ Webhook إلزامياً أم اختيارياً | قبل المهمة 104 |
| 3 | ما بيئة التشغيل النهائية للمناقشة (نفس جهاز التطوير؟ موارد متاحة؟) | يحدّد حدود Docker والبروفايلات المُشغَّلة | قبل المهمة 113 |
| 4 | هل المشروعان 2 و3 يعملان على **نفس المُضيف** أم مضيفين منفصلين؟ | يحدّد إن كنا نحتاج Kafka أو يكفي HTTP | قبل المهمة 103 |

### ✅ قرارات محسومة

| البند | القرار | التاريخ | الأثر |
|---|---|---|---|
| **المخطط الموحّد** | **ECS (Elastic Common Schema)** — مع إضافة جذر `soc.*` للحقول الخاصة بالمشروع | 2026-09-22 | يثبّت شكل كل الـ Normalizers (المرحلة 3). مبرَّر لأن Wazuh 4.x يُصدر حقول ECS أصلاً → تحويل أقصر، وأقل عرضة للخطأ، وأقرب لمخزن Elasticsearch. |
| **مخزن الأحداث** | Elasticsearch كمخزن وحيد | 2026-09-22 | Graylog وLogstash خارج المسار الحرج |
| **قاعدة البيانات الوصفية** | PostgreSQL | 2026-09-22 | لا حدث أمني عالي الحجم فيها |

> **نتيجة قرار ECS:** المهمة 28 صارت **غير محجوزة** — يمكن تنفيذها في أي وقت. المخطط في القسم 8 هو الأساس المعتمد، وتُضاف إليه حقول `soc.*` الخاصة بالمشروع كما هو موثّق. ما زال السؤالان 1 و2 مفتوحين ويُستحسن طرحهما على المشرف، لكنهما **لا يحجبان** أي مرحلة — فالتسليم مصمَّم ليكون مستقلاً عن طبيعة كل مستهلك.

---

*نهاية وثيقة التحليل — خارطة التنفيذ التفصيلية المرقّمة في [ROADMAP.md](ROADMAP.md).*
