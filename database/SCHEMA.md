# مخطط قاعدة البيانات — وصف متوافق مع ERD

> **حالة التحقق: ⚠️ لم يُنفَّذ أي تهجير بعد.**
> هذا الوصف **مُشتقّ من قراءة ملفات النماذج والتهجيرات**، لا من قاعدة بيانات
> قائمة. كل رقم أو اسم قيد فيه قابل للتحقق بالأمر:
>
> ```bash
> cd database && alembic upgrade head && alembic check
> ```
>
> والتقرير المُولَّد من التنفيذ الفعلي يوضع في `database/VERIFICATION.md`.
> الفرق بين «مُشتقّ» و«مُثبَت» مقصود إظهاره، لأن وصف مخطط لم يُنفَّذ بعد لا
> يجوز أن يُقدَّم كأنه واقع.

---

## ١. المبدأ الحاكم: مخزنان لا مخزن واحد

قاعدة البيانات هذه **ليست** مخزن السجلات. هي مخزن **البيانات الوصفية
والحالة**، والسجلات عالية الحجم في Elasticsearch. الحدّ الفاصل في §4.1 من
`documentation/ARCHITECTURE.md`:

| | PostgreSQL | Elasticsearch |
|---|---|---|
| المحتوى | مستخدمون، أدوار، أصول، قواعد، حالة التنبيهات، تدقيق، إعدادات | السجل الخام، الأحداث الموحّدة (ECS)، مستندات التنبيه |
| الحجم | 10³–10⁵ صف | 10⁵–10⁷ مستند/شهر |
| الخصائص | ACID، تحويلات، قيود مرجعية | بحث نصّي، تجميعات، ILM |
| الاحتفاظ | دائم | بدورة حياة ILM |

**والقاعدة المشتقّة:** لا يُخزَّن في PostgreSQL شيء يتغيّر مع كل حدث.
لهذا لا يحمل جدول `assets` عمود `last_seen` ولا `risk_score` — راجع §٨.

---

## ٢. رسم ERD

أُقسِّم الرسم إلى نطاقات ليبقى مقروءاً. المفاتيح الأجنبية من `ActorMixin`
(`created_by`, `updated_by` → `users.id`) **تُعرض مرة واحدة** في نطاق
الهوية ولا تُكرَّر في كل جدول، وإلا صار الرسم شبكة مستحيلة القراءة.

### ٢.١ الهوية والصلاحيات والتدقيق

```mermaid
erDiagram
    users ||--o{ user_roles : "يُمنح"
    roles ||--o{ user_roles : "يُمنح لـ"
    roles ||--o{ role_permissions : "يملك"
    permissions ||--o{ role_permissions : "مضمَّن في"
    roles ||--o{ role_data_scopes : "نطاق رؤيته"
    asset_groups ||--o{ role_data_scopes : "يُرى عبر"
    users ||--o{ sessions : "يفتح"
    users ||--o{ api_keys : "يملك"
    users ||--o{ login_audit : "محاولاته"
    users ||--o{ audit_log : "أفعاله"
    api_keys ||--o{ audit_log : "أفعاله الآلية"
    users ||--o{ users : "created_by / updated_by (ActorMixin — على 8 جداول أخرى)"

    users {
        uuid id PK "UUIDv7"
        varchar username UK "فريد بين الأحياء فقط"
        varchar email UK "فريد بين الأحياء فقط"
        varchar password_hash "Argon2id"
        varchar full_name
        bool is_active "معطَّل مؤقتاً"
        bool is_locked "مقفل بعد 5 محاولات"
        int failed_attempts "منذ آخر نجاح"
        timestamptz locked_until
        timestamptz last_login_at
        timestamptz password_changed_at
        bool mfa_enabled
        varchar mfa_secret "يُحجب في الـ API"
        timestamptz created_at
        timestamptz updated_at
        timestamptz deleted_at "حذف ناعم"
        uuid created_by FK
        uuid updated_by FK
    }

    roles {
        uuid id PK
        varchar name UK "مقيّد بالأدوار السبعة إن كان نظامياً"
        text description
        bool is_system "لا يُحذف"
        varchar severity_max "سقف خطورة — NULL بلا سقف"
        timestamptz created_at
        timestamptz updated_at
    }

    permissions {
        uuid id PK
        varchar code UK "resource:action"
        varchar resource "مشتقّ من code"
        varchar action "مشتقّ من code"
        text description
        timestamptz created_at
        timestamptz updated_at
    }

    role_permissions {
        uuid role_id PK,FK
        uuid permission_id PK,FK
        timestamptz created_at "granted_at"
    }

    user_roles {
        uuid user_id PK,FK
        uuid role_id PK,FK
        uuid granted_by FK "من منح — لا تصعيد صامت"
        timestamptz created_at "granted_at"
    }

    role_data_scopes {
        uuid role_id PK,FK
        uuid asset_group_id PK,FK
        timestamptz created_at
    }

    sessions {
        uuid id PK
        uuid user_id FK
        varchar refresh_token_hash UK "الرمز لا يُخزَّن خاماً"
        inet ip
        text user_agent
        timestamptz expires_at "8 ساعات"
        timestamptz revoked_at
        timestamptz created_at "issued_at"
        timestamptz updated_at
    }

    api_keys {
        uuid id PK
        varchar name
        varchar prefix "بادئة ظاهرة للتعرّف"
        varchar key_hash UK
        text_array scopes "⊆ كتالوج الصلاحيات، وغير فارغة"
        uuid owner_id FK
        timestamptz last_used_at
        int usage_count
        timestamptz expires_at "NULL = بلا انتهاء"
        timestamptz revoked_at
        bool is_active
        timestamptz created_at
        timestamptz updated_at
    }

    login_audit {
        bigint id PK "Identity"
        uuid user_id FK "NULL لمحاولة باسم غير موجود"
        varchar username_attempted "ما كُتب فعلاً"
        varchar result "success|failure|locked|..."
        varchar reason
        inet ip
        text user_agent
        varchar geo_country "فارغ حتى تفعيل GeoIP محلية"
        varchar geo_city
        timestamptz created_at "at"
    }

    audit_log {
        bigint id PK "Identity"
        uuid user_id FK "NULL لفعل النظام"
        varchar actor_type "user|api_key|system"
        uuid api_key_id FK
        varchar action
        varchar resource_type
        varchar resource_id "نصّي: alert_id, rule_id"
        jsonb before "القيمة كاملة"
        jsonb after "القيمة كاملة"
        inet ip
        varchar request_id "مفتاح الربط بالسجلات"
        timestamptz created_at "at"
    }
```

### ٢.٢ الأصول

```mermaid
erDiagram
    asset_groups ||--o{ asset_groups : "parent_id (هرم)"
    assets ||--o{ asset_identifiers : "يُعرَّف بـ"
    asset_groups ||--o{ asset_group_members : "تحوي"
    assets ||--o{ asset_group_members : "منضوي في"

    asset_groups {
        uuid id PK
        varchar name UK "فريد بين الأحياء"
        uuid parent_id FK "RESTRICT — لا مجموعة لها فروع تُحذف"
        text description
        bool is_system "grp-all تمثّل المخزون كله"
        timestamptz created_at
        timestamptz updated_at
        timestamptz deleted_at
        uuid created_by FK
        uuid updated_by FK
    }

    assets {
        uuid id PK
        varchar name UK "srv-db-01 — فريد بين الأحياء"
        varchar display_name
        varchar fqdn
        varchar asset_type "windows_host|linux_host|network_device|firewall|web_server|application|database|unknown"
        varchar subtype "postgresql, nginx, iis"
        smallint criticality "1-5 ★ مضاعِف الخطورة"
        varchar exposure
        varchar environment
        varchar status "unknown = مرشّح لم يعتمده محلل"
        varchar discovery_source "manual|agent|syslog|import"
        varchar owner_name
        varchar owner_email
        varchar department
        varchar business_unit
        varchar site
        varchar rack
        varchar room
        varchar network_zone
        smallint vlan
        cidr network_segment "نوعه يمنع كتابة /33"
        varchar os_family
        varchar os_distribution
        varchar os_version
        varchar os_kernel
        varchar os_architecture
        text_array compliance_scope
        text_array tags "GIN — tags @> ARRAY['pii']"
        bool logs_expected "توقّع إعداد لا قياس"
        numeric expected_eps "توقّع إعداد لا قياس"
        int silence_threshold_min "توقّع إعداد لا قياس"
        timestamptz created_at "first_seen"
        timestamptz updated_at
        timestamptz deleted_at
        uuid created_by FK
        uuid updated_by FK
    }

    asset_identifiers {
        bigint id PK
        uuid asset_id FK "CASCADE"
        varchar identifier_type "ip|hostname|fqdn|mac|agent_id|..."
        varchar value
        bool is_primary "أساسي واحد لكل نوع لكل أصل"
        varchar source "agent|syslog|manual"
        timestamptz created_at
    }

    asset_group_members {
        uuid asset_group_id PK,FK
        uuid asset_id PK,FK
        timestamptz created_at
    }
```

**لماذا `asset_identifiers` جدول لا مصفوفة على `assets`؟** لأن الاستكشاف
التلقائي يسأل «هل رأينا هذا الـ IP؟» عند **كل حدث** يحمل IP. الجواب يحتاج
فهرساً فريداً على `(identifier_type, value)` — والمصفوفة تحتاج فهرس GIN
للبحث فيها، و**لا تستطيع منع تسجيل نفس الـ IP على أصلين**، وهو الخطأ الذي
يُنتج «أصلين لكل جهاز» في أول أسبوع تشغيل.

### ٢.٣ المصادر والمُجمِّعات والقواعد

```mermaid
erDiagram
    collectors ||--o{ log_sources : "يجمع لـ"
    rules ||..o{ alerts_state : "يُشغِّل (بلا مفتاح أجنبي — عن قصد)"

    collectors {
        uuid id PK
        varchar collector_id UK "مُعرّف الوكيل في نظامه — رقم Wazuh"
        varchar name
        varchar type "wazuh_agent|syslog_ng|filebeat|beats|..."
        varchar host
        varchar version
        int expected_interval_sec "أساس كشف الصمت"
        timestamptz last_heartbeat
        varchar status "active|silent|error|unknown"
        text notes
        bool is_active
        timestamptz created_at
        timestamptz updated_at
        timestamptz deleted_at
        uuid created_by FK
        uuid updated_by FK
    }

    log_sources {
        uuid id PK
        varchar name UK "فريد بين الأحياء"
        varchar source_type "windows_event|linux_syslog|network_device|firewall|web_server|application|database|..."
        uuid collector_id FK "NULL لمصدر بلا وكيل"
        varchar external_key UK "جزئي — أساس التسجيل التلقائي"
        varchar host
        varchar original_format "json|syslog_rfc5424|cef|leef|apache_combined|..."
        varchar parser_ref "المُفكِّك المكلَّف"
        varchar environment
        int expected_interval_sec "يتقدّم على فترة المُجمِّع"
        bool is_active "تعطيل تشغيلي ≠ حذف ناعم"
        text_array tags
        timestamptz last_event_at "أساس كشف الصمت"
        text notes
        timestamptz created_at
        timestamptz updated_at
        timestamptz deleted_at
        uuid created_by FK
        uuid updated_by FK
    }

    rules {
        varchar rule_id PK "مُعرّف Wazuh نفسه: 5710, 100201"
        varchar name
        text description
        smallint level "0-15 — تُحدِّثه المزامنة"
        text_array groups "GIN"
        text_array mitre_tactics
        text_array mitre_techniques "GIN"
        varchar decoder
        varchar filename
        varchar source "wazuh|custom"
        bool is_enabled "★ قرار محلل — لا تلمسه المزامنة"
        varchar severity_override "★ قرار محلل — لا تلمسه المزامنة"
        timestamptz last_synced_at "يكشف انقطاع المزامنة"
        timestamptz created_at
        timestamptz updated_at
    }
```

**`rules` بلا مفتاح أجنبي إليه من `alerts_state` — قرار مقصود.** لو وُجد،
لكان أول تنبيه يصل من قاعدة لم تُزامَن بعد **مرفوضاً** — أي أن تأخّر مزامنة
بيانات وصفية يمنع تسجيل حادثة أمنية. الربط يقع عند الاستعلام (`LEFT JOIN`).

**و`rules` هو الاستثناء الوحيد للمفتاح النصّي:** `rule_id` هو مُعرّف Wazuh
(`5710`)، واختراع مُعرّف خاص بنا كان سيضيف جدول ربط بلا قيمة.

### ٢.٤ التنبيهات ودورة حياتها

```mermaid
erDiagram
    assets ||--o{ alerts_state : "يقع على"
    users ||--o{ alerts_state : "assignee / assigned_by / ack_by / closed_by"
    alerts_state ||--o{ alert_notes : "تعليقاته"
    alerts_state ||--o{ fp_feedback : "وسوم FP"
    assets ||--o{ fp_feedback : "عن"
    users ||--o{ fp_feedback : "المحلل"

    alerts_state {
        varchar alert_id PK "★ قيمة العقد المُسلَّم — نصّ بنصّ"
        varchar event_id "مُعرّف الحدث في ES"
        text_array related_event_ids "أدلة التنبيه"
        varchar rule_id "بلا FK — عن قصد"
        smallint rule_level "0-15"
        varchar title
        text description
        varchar severity "critical|high|medium|low|info"
        smallint severity_score "1-15"
        smallint risk_score "0-100 ★ مخزَّن لا محسوب"
        varchar confidence
        varchar status "new|acknowledged|in_progress|closed|false_positive|suppressed"
        varchar dedup_key "rule|ip|asset|window"
        int occurrence_count "عدد الرصد في النافذة"
        timestamptz first_seen
        timestamptz last_seen "≥ first_seen"
        uuid asset_id FK "NULL حتى يعرفه الإثراء"
        uuid assignee_id FK
        uuid assigned_by FK
        timestamptz assigned_at
        uuid ack_by FK
        timestamptz ack_at
        text ack_comment
        uuid closed_by FK
        timestamptz closed_at
        varchar close_reason "مُعدَّد لا نص حرّ"
        text close_comment
        timestamptz sla_due_at
        bool sla_breached
        text_array tags "GIN"
        timestamptz created_at
        timestamptz updated_at
    }

    alert_notes {
        bigint id PK
        varchar alert_id FK "CASCADE"
        uuid user_id FK "RESTRICT — الكاتب جزء من قيمة الدليل"
        text body "مرفوض إن كان فراغاً"
        timestamptz created_at
    }

    fp_feedback {
        bigint id PK
        varchar alert_id FK "RESTRICT — بيانات التحليل لا تُفقد بحذف التنبيه"
        varchar rule_id "عمود مفهرس — عليه /rules/{id}/fp-rate"
        uuid asset_id FK
        uuid analyst_id FK
        varchar label "false_positive|benign_true_positive|..."
        varchar confidence
        text reason
        jsonb features "GIN (jsonb_path_ops) — سمات قابلة للتوسّع"
        timestamptz created_at
    }
```

**`alert_id` مفتاح نصّي لا UUID، ولا يرث `UUIDPrimaryKey`.** مُعرّفه هو
**قيمة العقد المُسلَّم** للمشروعين 2 و3 (§11) بشكله النصّي `alert-018f...`.
لو خزّنّا UUID وربطناه بمُعرّف آخر في التسليم، لأمكن أن يختلف ما نسلّمه عمّا
نخزّنه — وهو **فشل عقد** لا فشل تخزين.

**و`risk_score` مخزَّن لا محسوب.** الحساب
`clamp(normalized(level) × criticality/5 × confidence)` يعتمد على خطورة
الأصل **لحظة التنبيه**. إعادة حسابه بعد شهر — والأصل قد رُقّي إلى «حرج» —
تعطي رقماً آخر عمّا رآه المحلل وأصدر عليه قراره.

**والتنبيه لا يُحذف ولا يُخفى:** لا `deleted_at` أصلاً. حالته تُعبّر عن نهاية
دورة حياته، وإضافة مسار إخفاء ثانٍ كانت ستُربك المدقّق.

### ٢.٥ الجودة والتسليم والإعدادات

```mermaid
erDiagram
    users ||--o{ dlq_records : "من أصلح"

    dlq_records {
        uuid id PK "مُعرّف سجل الطابور"
        varchar event_id UK "★ مفتاح إعادة معالجة آمنة التكرار"
        varchar raw_ref "مرجع السجل الخام"
        varchar reason "مفتوح عن قصد — لا CHECK"
        text message
        varchar validation_status "valid|partial|invalid"
        varchar source_type
        jsonb payload "الحدث الفاسد كاملاً"
        jsonb schema_errors "قائمة {path, message}"
        int retry_count
        timestamptz last_retry_at
        text last_error
        bool resolved
        timestamptz resolved_at
        uuid resolved_by FK
        timestamptz created_at
        timestamptz updated_at
    }

    system_settings {
        varchar key PK "منقوط: alerts.dedup_window_sec"
        varchar value_type "string|int|float|bool|json"
        jsonb value "بنوعه الأصلي"
        varchar secret_ref "اسم متغيّر بيئة — لا سرّ"
        bool is_secret "القيمة تُقنَّع في /system/info"
        varchar category "alerts|quality|retention|handoff|general"
        text description
        bool is_editable "false = يُدار من الكود"
        timestamptz created_at
        timestamptz updated_at
        uuid created_by FK
        uuid updated_by FK
    }

    integrations {
        uuid id PK
        varchar code UK "wazuh_api, elasticsearch, smtp_default"
        varchar name
        varchar kind "wazuh|elasticsearch|redis|smtp|webhook|kafka|syslog"
        text description
        jsonb config "بلا أسرار"
        varchar secret_ref "اسم متغيّر بيئة"
        bool is_enabled
        varchar status "available|unavailable|degraded|not_configured"
        timestamptz last_check_at
        text last_error
        timestamptz created_at
        timestamptz updated_at
        uuid created_by FK
        uuid updated_by FK
    }

    handoff_subscriptions {
        uuid id PK
        varchar name UK
        varchar consumer "project_2|project_3"
        varchar channel "pull_ndjson|webhook|kafka"
        varchar target_url "NULL لقناة القراءة"
        varchar secret_hash "هاش للتحقق القادم"
        varchar secret_ref "اسم متغيّر بيئة للتوقيع الصادر"
        jsonb filters "{} يعني كل شيء"
        varchar format "full|core"
        varchar cursor "★ عليه عدم التكرار والفقدان"
        timestamptz cursor_updated_at
        bool is_active
        timestamptz last_delivery_at
        varchar last_status
        text last_error
        int failures "الإجمالي — للعرض"
        int consecutive_failures "المتتالية — لقاطع الدائرة"
        timestamptz disabled_at
        varchar disabled_reason
        timestamptz created_at
        timestamptz updated_at
        timestamptz deleted_at
        uuid created_by FK
        uuid updated_by FK
    }
```

**`dlq_records` له `id` **و** `event_id`.** السؤالان مختلفان: `event_id` يجيب
«هل هذا الحدث محجور؟» — وهو ما يحتاج قيداً فريداً لإعادة معالجة آمنة التكرار؛
و`id` يجيب «أي سجلّ في الطابور أعرضه؟» — وهو ما يحتاج مُعرّفاً ثابتاً يُشار
إليه في الواجهة. لو كان `event_id` هو المفتاح، لتغيّر مُعرّف السجل عند إعادة
معالجة حدث أُعيد إصداره، ولتعذّر على المحلل الإشارة إلى سجل رآه أمس.

**و`reason` بلا قيد `CHECK` — استثناء مقصود.** قائمة أسباب الفشل **مفتوحة
بطبيعتها**: كل قاعدة تحقّق جديدة تضيف سبباً. تقييدها كان يجعل إضافة قاعدة
تحقّق تتطلّب تهجيراً — أي أن تصميم المخطط يعيق تطوّر منطق التحقق.

---

## ٣. جدول العلاقات والدلالات

| من | إلى | العلاقة | ON DELETE | السبب |
|---|---|---|---|---|
| `user_roles.user_id` | `users.id` | N:1 | **CASCADE** | حذف الحساب يُلغي منحه |
| `user_roles.role_id` | `roles.id` | N:1 | **CASCADE** | المنح تابع للدور |
| `user_roles.granted_by` | `users.id` | N:1 | **RESTRICT** | «من منح؟» يجب أن يبقى له جواب |
| `role_permissions.role_id` | `roles.id` | N:1 | **CASCADE** | الربط تابع للدور |
| `role_permissions.permission_id` | `permissions.id` | N:1 | **RESTRICT** | لا تُحذف صلاحية يستخدمها دور — الحذف الصامت كان سيُفرغ أدواراً |
| `role_data_scopes.role_id` | `roles.id` | N:1 | **CASCADE** | النطاق قرار يخصّ الدور |
| `role_data_scopes.asset_group_id` | `asset_groups.id` | N:1 | **CASCADE** | وإلا بقي نطاق يشير إلى لا شيء |
| `sessions.user_id` | `users.id` | N:1 | **CASCADE** | لا جلسة بلا صاحب |
| `api_keys.owner_id` | `users.id` | N:1 | **CASCADE** | سحب الحساب يسحب مفاتيحه |
| `login_audit.user_id` | `users.id` | N:1 | **RESTRICT** | سجل الدخول يمنع حذف المستخدم |
| `audit_log.user_id` | `users.id` | N:1 | **RESTRICT** | سجل التدقيق يمنع حذف الفاعل |
| `audit_log.api_key_id` | `api_keys.id` | N:1 | **RESTRICT** | الفاعل الآلي يبقى معروفاً |
| `asset_groups.parent_id` | `asset_groups.id` | N:1 ذاتي | **RESTRICT** | لا تُحذف مجموعة لها فروع |
| `asset_identifiers.asset_id` | `assets.id` | N:1 | **CASCADE** | المُعرّف صفة للأصل |
| `asset_group_members.*` | `asset_groups.id`, `assets.id` | N:N | **CASCADE** | العضوية تتبع طرفيها |
| `log_sources.collector_id` | `collectors.id` | N:1 | **RESTRICT** | لا يُحذف مُجمِّع له مصادر مسجَّلة |
| `alerts_state.asset_id` | `assets.id` | N:1 | **RESTRICT** | الأصل يُحذف ناعماً، فالقيد حارس لا يُفعَّل — لكنه يمنع حذفاً فعلياً يُفقد التنبيه سياقه |
| `alerts_state.assignee_id` / `assigned_by` / `ack_by` / `closed_by` | `users.id` | N:1 | **RESTRICT** | من قرّر يبقى معروفاً |
| `alert_notes.alert_id` | `alerts_state.alert_id` | N:1 | **CASCADE** | التعليق جزء من التنبيه |
| `alert_notes.user_id` | `users.id` | N:1 | **RESTRICT** | الكاتب جزء من قيمة الدليل |
| `fp_feedback.alert_id` | `alerts_state.alert_id` | N:1 | **RESTRICT** | بيانات الوسم دليل تحليلي لا يُفقد |
| `fp_feedback.asset_id` / `analyst_id` | `assets.id`, `users.id` | N:1 | **RESTRICT** | الوسم يُنسب لصاحبه |
| `dlq_records.resolved_by` | `users.id` | N:1 | **RESTRICT** | من أصلح يبقى في سجل الإصلاح |
| `*.created_by` / `*.updated_by` (8 جداول) | `users.id` | N:1 | **RESTRICT** | ملكية الصف ودليل التدقيق |

**قراءة النمط:** `CASCADE` في مواضع **التبعية البنيوية** (ربط تابع، جلسة
تابعة، عضوية)، و`RESTRICT` في كل موضع **يُفقد قراراً بشرياً أو دليلاً**.
و`RESTRICT` هنا حارس لا يُفعَّل عملياً — لأن المستخدمين والأصول تُحذف ناعماً —
لكنه يجعل الحذف الفعلي مستحيلاً عن طريق الخطأ.

---

## ٤. تعيين أسماء الأعمدة إلى عقد التسليم

وثيقة المعمارية §11 وبعض المخططات تستخدم أسماء أعمدة **مفاهيمية**. لم
نُنشئ عموداً ثانياً بنفس المعنى — لأن عمودين لنفس الحقيقة يتباعدان. التعيين:

| الاسم في العقد / الوثيقة | العمود الفعلي | الجدول |
|---|---|---|
| `issued_at` (الجلسة) | `created_at` | `sessions` |
| `at` (سجل الدخول) | `created_at` | `login_audit` |
| `at` (سجل التدقيق) | `created_at` | `audit_log` |
| `granted_at` (منح الدور) | `created_at` | `user_roles` |
| `granted_at` (منح الصلاحية) | `created_at` | `role_permissions` |
| `first_seen` (الأصل) | `created_at` | `assets` |
| `due_at` (SLA) | `sla_due_at` | `alerts_state` |
| `risk.score` | يُحسب من `alerts_state` لا يُخزَّن | — |
| `ip_addresses[]` / `hostnames[]` | جدول `asset_identifiers` | `asset_identifiers` |
| `last_seen` (الأصل) | يُحسب من ES لا يُخزَّن | — |

سبب التوحيد: `created_at` عمود واحد بمعنى واحد عبر الجدول كله، فيمكن كتابة
فهرس واحد وسياسة واحدة. والأسماء المفاهيمية تبقى في **طبقة الـ API** حيث
يُترجَم المخطط إلى عقد التسليم — لا في قاعدة البيانات.

---

## ٥. قواعد التصميم المطبَّقة

| القاعدة | التطبيق | المُثبِت |
|---|---|---|
| كل قيمة قيدية من `constants.py` | لا نصّ حرّ في أي جدول | `enum_check()` في `mixins.py` + `test_enum_constraints_match_constants` |
| كل قيد له اسم صريح | `NAMING_CONVENTION` (`ix`/`uq`/`ck`/`fk`/`pk`) في `base.py` | أسماء قابلة للتنبّؤ في `downgrade()` |
| الحذف الناعم لا يحجز الأسماء | فهارس فريدة **جزئية** `WHERE deleted_at IS NULL` | `test_soft_delete_partial_unique_indexes_exist` |
| كل جدول يدخله تدقيق زمني | `created_at` دائماً؛ `updated_at` لما يُعدَّل؛ لا `updated_at` فيما يُضاف فقط | `TimestampMixin` / `CreatedAtMixin` في `base.py` |
| المُضاف فقط لا يُحرَّر بنيوياً | `login_audit`، `audit_log`، `alert_notes`، `asset_identifiers` — بلا `updated_at` | غياب العمود يجعل التعديل مستحيلاً لا ممنوعاً |
| المفاتيح: UUIDv7 لما يُعرض، رقمي لما لا يُشارَك | `UUIDPrimaryKey` (10 جداول) / `BigIntPrimaryKey` (3) / نصّي (3) | `mixins.py` |
| الأزمنة كلها `TIMESTAMPTZ` | لا `TIMESTAMP` عارياً | استعلام `information_schema` في التحقق |
| لا أسرار في الجداول | `secret_ref` اسم متغيّر بيئة، `*_hash` للتحقق | قيود نمط على `secret_ref` |
| الحالة تُعبَّر عنها بأعمدة حقيقية | `status` + `is_active` + `deleted_at` دلالات مختلفة | §٧ |
| آلة الحالة في قاعدة البيانات | تنبيه «مغلق» بلا وقت/سبب مرفوض من القاعدة | `ck_alerts_state_closed_requires_details` |

**المفاتيح الثلاثة النصّية — بقرار لا بتهاون:** `alerts_state.alert_id` (قيمة
العقد المُسلَّم)، `rules.rule_id` (مُعرّف Wazuh)، `system_settings.key` (اسم
الإعداد المنقوط). الثلاثة **معروفة قبل الإدراج** ولا تُولَّد، فالمفتاح المولَّد
يضيف رحلة بلا قيمة.

---

## ٦. الفهارس — لماذا هذه بالذات

| الفهرس | الغرض | النوع |
|---|---|---|
| `ix_alerts_state_open_queue` | ★ طابور الترياج | **جزئي** على `risk_score, last_seen` بـ`WHERE status IN (مفتوح)` |
| `ix_dlq_records_pending` | طابور الحجر غير المُعالَج | **جزئي** `WHERE NOT resolved` |
| `ix_assets_active_criticality` | شاشة الأصول | **جزئي** `WHERE deleted_at IS NULL` |
| `uq_*_name_active` ×4 | تحرير الاسم بعد الحذف الناعم | **فريد جزئي** |
| `uq_asset_identifiers_type_value` | ★ «أي أصل هذا الـ IP؟» | فريد كامل — يمنع أصلين لنفس المُعرّف |
| `uq_asset_identifiers_primary` | أساسي واحد لكل نوع | **جزئي** `WHERE is_primary` |
| `uq_log_sources_external_key` | منع تكرار المصادر آلياً | **جزئي** `WHERE external_key IS NOT NULL` |
| `ix_assets_tags`, `ix_alerts_state_tags`, `ix_rules_groups`, `ix_rules_mitre_techniques` | بحث بالاحتواء `@>` | **GIN** |
| `ix_fp_feedback_features` | `features @> '{...}'` | **GIN `jsonb_path_ops`** |
| `ix_fp_feedback_rule_created` | `GET /rules/{id}/fp-rate` | btree مركّب |

**لماذا الفهارس الجزئية هنا بالذات؟** لأنها تحلّ مشكلة نموّ حقيقية: فهرس
طابور التنبيهات المفتوحة **لا يحمل ما أُغلق**، فيبقى في الذاكرة بينما يتراكم
تاريخ سنوات في الجدول. وفهرس كامل على نفس الأعمدة كان سيتباطأ مع الوقت —
وهو تباطؤ لا يظهر في التطوير (بيانات قليلة) ويظهر في التشغيل.

**و`risk_score` لا `severity` في ترتيب الطابور:** الأول رقم له سلّم حقيقي
(0–100)، والثاني نصّ ترتيبه الأبجدي (`critical` قبل `low`) لا ترتيبه الدلالي.

---

## ٧. ثلاثة أعمدة تبدو متشابهة وليست كذلك

| العمود | الجدول | الدلالة | مثال |
|---|---|---|---|
| `is_active = false` | `users`, `log_sources`, `collectors`, `api_keys` | **إيقاف مؤقت** يُستعاد بضغطة | «أوقفنا استقبال هذا المصدر مؤقتاً» |
| `is_locked` / `locked_until` | `users` | **قفل أمني** من النظام بعد محاولات فاشلة | يُرفع تلقائياً أو يدوياً |
| `deleted_at` | الجداول التي ترث `SoftDeleteMixin` | **خرج من المخزون** — يبقى للتدقيق | لا يُستعاد عادةً |
| `revoked_at` / `expires_at` | `sessions`, `api_keys` | **دلالة زمنية لا إخفائية** | الصف يبقى ظاهراً: قائمة «الجلسات النشطة» هي الصفوف غير المُبطَلة |
| `status` | `alerts_state` | **آلة حياة التنبيه** — لا إخفاء | `closed`, `false_positive`, `suppressed` |

دمجها في عمود واحد كان سيمحو فروقاً يسأل عنها المشرف في المناقشة والمدقّق
عند مراجعة الحسابات.

---

## ٨. ما رُفض ولماذا

| المرفوض | مصدره | سبب الرفض |
|---|---|---|
| `assets.risk_score`, `assets.open_alerts`, `assets.critical_alerts` | ARCHITECTURE §9 | **حالة ثانية لنفس الحقيقة** تتباعد عند أول عملية فشلت في منتصفها (تنبيه أُغلق ولم يُنقص العدّاد). تُحسب من الفهرس الجزئي على التنبيهات المفتوحة — أرقام حقيقية دائماً |
| `assets.last_seen` | ARCHITECTURE §9 | يتغيّر مع **كل حدث** — أي كتابة في PostgreSQL لكل حدث، وهو عكس قرار الفصل بين المخزنين (§4.1) نصاً |
| `assets.ip_addresses[]` / `hostnames[]` | ARCHITECTURE §9 | المصفوفة لا تمنع نفس الـ IP على أصلين، وتحتاج GIN للبحث. بديلها `asset_identifiers` بفهرس فريد |
| جدول `saved_searches` | ROADMAP 51 | مؤجّل — لا يُنشأ جدول قبل مرحلته. ورفضٌ صريح أفضل من جدول فارغ يبدو مُنفَّذاً |
| جدول lookup لكل مُعدَّد | — | 16 جدولاً لأربعة أسطر في كل واحد، مقابل `CHECK` لا يكلف شيئاً ويقرأه المراجع في التهجير |
| `models.py` داخل كل وحدة | — | عقد الوحدة في `modules/__init__.py` لا يحمل `models.py`: المخطط **وحدة مرجعية واحدة**، والمفاتيح الأجنبية تعبر المجالات |
| ملف SQL بذر يدوي في `database/` | — | كان يُنتج **موضعاً ثانياً** نكتب فيه أسماء الأدوار. البذر في `backend/app/db/seed.py` يترجم `constants.py` |
| `deleted_at` على `alerts_state` | — | طريقة إخفاء ثانية لا يعرفها المدقّق. حالة التنبيه تُعبّر عن نهايته |
| `updated_at` على `login_audit` / `audit_log` / `alert_notes` | — | غياب العمود يجعل التعديل **مستحيلاً بنيوياً**، لا ممنوعاً بالاتفاق |
| مفتاح أجنبي `alerts_state.rule_id` → `rules` | — | تأخّر مزامنة بيانات وصفية يجب ألا يمنع تسجيل حادثة أمنية |
| مفتاح أجنبي من `alerts_state` أو `fp_feedback` إلى ES | — | قاعدة بيانات لا تستطيع ضمان مفتاح في مخزن آخر؛ نوعه UUID لن يزيد إلا فشلاً. `event_id` نصّ |

---

## ٩. البذر — استكمال المخطط لا بيانات تجريبية

يُنفَّذ من [`backend/app/db/seed.py`](../backend/app/db/seed.py) عند إقلاع
التطبيق (`main.lifespan`)، بمعاملة واحدة. قاعدة العمل:

> **البذر يستعيد البنية ولا يمسّ السياسة.**

| الجدول | سلوك البذر | التصنيف |
|---|---|---|
| `permissions` | **إدراج فقط** — لا تحديث ولا حذف | كتالوج يملكه الكود |
| `roles` | إدراج + استعادة `is_system` فقط | `description` و`severity_max` ملك الإنسان |
| `role_permissions` | **مطابقة تامة** — إضافة **وحذف** | مجموعة صلاحيات دور نظام = عقد لا تفضيل |
| `role_data_scopes` | ★ **يُزرع مرة واحدة، ثم لا يُلمس أبداً** | قرار أمني بشري |
| `asset_groups` | `grp-all` بمُعرّف ثابت، مع `where` على `DO UPDATE` | مجموعة نظامية |

**★ الأثر الأمني لصفّ `role_data_scopes`:** قاعدة الفشل المُغلق تعني أن دوراً
بلا صفّ نطاق **لا يرى شيئاً**. فالبذر يزرع `grp-all` لكل دور لتلافي «منصة
مثبَّتة لا تعرض شيئاً لأحد». لكنه يتجاهل **أي دور له صفّ واحد بأي مجموعة** —
فمن ضيّق رؤية `SOC_Analyst_L1` إلى «خوادم الفرع»، ثم أُعيد إقلاع المنصة،
**لا** يعيد البذر منحه المخزون كله. لولا هذا الشرط لكانت إعادة تشغيل خدمة
تصعيدَ صلاحية صامتاً لا يُسجَّل ولا يظهر في تقرير.

المُثبِت: `test_seed_never_re_grants_narrowed_data_scope` و
`test_seed_is_idempotent` في
[`backend/tests/integration/test_db_contract.py`](../backend/tests/integration/test_db_contract.py).

---

## ١٠. التهجيرات — لماذا اثنان لا ستّة ولا واحد

| التهجير | ينشئ | العدد |
|---|---|---|
| `0001_identity_and_config` | الهوية والصلاحيات والجلسات والتدقيق والإعدادات | 11 جدولاً |
| `0002_assets_alerts_ops` | الأصول والمصادر والقواعد والتنبيهات والجودة والتسليم | 13 جدولاً |
| `0003_audit_actions` | ⚠️ **لا جدول** — يُعيد بناء `ck_audit_log_action` | 14 قيمة بدل 11 |

**التقسيم يتبع الرسم البياني للاعتماديات لا ترتيب مراحل العمل.**
`role_data_scopes` يشير إلى `asset_groups` (في 0002) رغم أنه جدول هوية،
و`alerts_state` يشير إلى `assets` و`users` معاً. وهذا **الدليل الملموس** على
أن مخطط هذا المشروع **وحدة مرجعية واحدة** لا ستّ وحدات مستقلّة — المفاتيح
الأجنبية تعبر المجالات، فترتيب الإنشاء يفرضه الرسم البياني.

**ولماذا ليس تهجيراً واحداً؟** لأن فصل الهوية عن البقية يجعل `downgrade()`
قابلاً للتنفيذ نصفه: من أراد إسقاط جداول التنبيهات يفعل ذلك بلا لمس
المستخدمين. ومع `FK` إلى `users` في 12 جدولاً، كان الإسقاط الواحد سيصير
عملية كسرية بلا فائدة.

### ⚠️ و`0003` ليس من جنس `0001` و`0002` — وهو الفرق الذي يُسأل عنه

التهجيران الأولان **إنشاء**: كل واحد يبني مجموعته لأن الرسم البياني يفرضه.
و`0003_audit_actions` **استبدال**: لا جدول واحد فيه، بل `DROP CONSTRAINT`
ثم `ADD CONSTRAINT` بـ14 قيمة بدل 11. وسببه أن المرحلة 5 (Prompt 06) أضافت
`PASSWORD_CHANGE` و`ACCOUNT_ACTIVATED` و`ACCOUNT_DEACTIVATED` إلى
`constants.AuditAction`، و`ck_audit_log_action` يقصر العمود على قائمة قيم —
فبلا تهجير **ترفض قاعدة البيانات كتابة الفعل الجديد**.

وبهذا يصير عدد التهجيرات ثلاثة، ولا يتعارض ذلك مع حجّة «لماذا اثنان»:
تلك الحجّة تخصّ **تقسيم الإنشاء**، وهذا تهجير تالٍ لسبب آخر تماماً.

━━━ ⚠️ ولماذا هذا التهجير بالتحديد يفشل صامتاً بلا رقابة؟ ━━━

لأن **`alembic check` لا يقارن قيود `CHECK`**. فإضافة قيمة إلى
`constants.AuditAction` بلا تهجير لا يُنتج أي تحذير من Alembic — ويتكشّف
العطل أول محاولة كتابة فعل جديد وقت التشغيل، أي في الإنتاج. والرقابة
المعوِّضة `test_enum_constraints_match_constants` في `test_db_contract.py`،
وهي تحتاج قاعدة بيانات حيّة — ولهذا يقابلها `test_migration_contract.py`
الذي لا يحتاجها ويفحص أن نصّ التهجير يحمل القيم الـ14 نفسها.

⚠️ **وحالة هذا التهجير كحالة أخويه: مكتوب ولم يُنفَّذ.** لا `alembic upgrade
head` شُغِّل، فمجموع DDL غير المُنفَّذ في المستودع الآن ثلاثة تهجيرات لا
اثنان — وهذا مذكور في `documentation/ROADMAP.md` تحت «حالة التنفيذ» لا
مسكوتاً عنه.

### ⚠️ استثناء مقصود: القيم مكتوبة نصاً في التهجيرات

التهجير لا يستورد `constants.py` — بل يكتب القيم نصاً. هذا **خرق مقصود**
لقاعدة «لا تُكتب القيم نصاً في أي ملف آخر»، وسببه **ثبات التهجير**: لو استورد
التهجير التعداد، لأدّت إضافة قيمة جديدة إليه إلى تغيير **ما يُنشئه تهجير قديم**
— أي أن تهجيراً نُفِّذ في 2026 يُنتج شيئاً آخر في 2027، وهذا يُبطل قابلية
إعادة إنتاج البيئة.

**والرقابة المعوِّضة** هي اختبار الانحراف:
`test_enum_constraints_match_constants` يعيد اشتقاق المجموعة المتوقَّعة من
`constants.py` ويقارنها بما خزّنته PostgreSQL في 34 قيداً + قيدين جزئيين +
15 حدّاً رقمياً. فتعديل قيمة واحدة في `constants.py` يُسقط الاختبار حتى
يُكتب تهجير يستبدل القيد — **التباعد يصير فشلاً ظاهراً لا خطأً صامتاً**.

### 🔍 خلل حقيقي كشفه هذا التمرين

`ApiKey` كان يحمل قيدين باسم واحد: `name="scopes"` و
`empty_text_array_check("scopes")` (وسيطاته الافتراضية تسمّي القيد باسم
العمود). وباصطلاح `NAMING_CONVENTION` يصير الاثنان `ck_api_keys_scopes` —
فيرفض PostgreSQL إنشاء الجدول بـ«قيد بهذا الاسم موجود».

التهجير كان **صحيحاً** (`ck_api_keys_scopes_non_empty`)، والنموذج كان
مخالفاً — فالنموذج أُصلح. وهذا بالضبط ما وُجد `test_db_contract` لأجله: قارن
النموذج بالتهجير وبقاعدة البيانات، فأظهر التباعد **قبل** تنفيذ أي شيء.

---

## ١١. القيود المعروفة — مُعلَنة لا مخفيّة

| القيد | التطبيق | الأثر |
|---|---|---|
| منع الحلقات في هرم `asset_groups` | `ck_asset_groups_no_self_parent` يمنع الحالة المباشرة فقط | الحلقات العميقة (أ جدّ نفسه) مسؤولية طبقة الخدمة — غير قابلة للتعبير في `CHECK` بلا استعلام على الشجرة عند كل كتابة |
| `reason` في `dlq_records` مفتوح | لا `CHECK` | يمنع كشف خطأ إملائي في رمز السبب — مقبول لأن العمود تشخيصي لا يُسلَّم |
| `geo_country` / `geo_city` فارغان | العمودان موجودان، لا مُعبِّئ | شبكة المشروع معزولة بلا إنترنت، وخدمة تحويل IP إلى موقع تحتاج مصدر بيانات. سكّانه الآن كان ادّعاء قدرة غير موجودة |
| `saved_searches` غير موجود | — | مؤجّل إلى مرحلته (المهمة 51) |
| جدول `role_data_scopes` فارغ لدور = لا رؤية | فشل مُغلق في `identity.py` | مقصود أمنياً؛ والمُثبِت اختبار IDOR في المرحلة 12 |
| `api_keys.prefix` مُعلَن بلا فهرس | `__table_args__` في `identity.py` يفهرس `owner_id` وحده | البحث بالبادئة **مسح كامل للجدول**. ولا أثر له اليوم لأن مصادقة `X-API-Key` غير مُنفَّذة أصلاً (المرحلة 5، بند مؤجَّل) — فالفهرس يُضاف مع التهجير الذي يُنفِّذها، لا قبله |
| `users.mfa_enabled` و`mfa_secret` موجودان وغير مستعملين | لا كود يقرأهما | العمودان مهيّآن للمهمة 82 (MFA TOTP) **الاختيارية**، ولم تُنفَّذ. ووجودهما لا يعني قدرةً: عرضهما في واجهة الإدارة كان ادّعاءً |
| لا `alerts_state.organization_id` | — | المشروع أحادي المنشأة؛ تعدّد الجهات تمديد مستقبلي لا وهمي |

---

## ١٢. أوامر العمل

```bash
# من جذر المستودع
cd database

alembic upgrade head        # إنشاء كل الجداول
alembic current             # التهجير المُطبَّق حالياً
alembic check               # انحراف النماذج عن قاعدة البيانات (يكشف تهجيراً منسياً)
alembic history --verbose   # سلسلة التهجيرات

alembic downgrade base      # إسقاط كل شيء — للاختبار في بيئة نظيفة
alembic upgrade head        # وإعادة الإنشاء

# الاختبارات — من مجلد backend/
cd ../backend
pytest tests/unit -v                    # بلا قاعدة بيانات
pytest tests/integration -v             # يحتاج PostgreSQL مُهاجَراً
pytest tests/integration/test_db_contract.py -v   # ★ عقد القاعدة
```

**ما يقوله `alembic check` وما لا يقوله:** يقارن `Base.metadata` بقاعدة
البيانات ويكشف جدولاً أو عموداً أو فهرساً ناقصاً. **ولا يقارن قيود `CHECK`** —
وهذا بالضبط سبب وجود `test_db_contract.py` مكتوباً باليد.
