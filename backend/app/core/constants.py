"""المفردات المشتركة للنظام.

هذه التعدادات (Enums) هي **العقد اللفظي** بين كل طبقات المشروع: المُجمِّعات
تُصنّف المصادر بها، والمُطبِّعات تُنتجها، والتخزين يفهرسها، والواجهة تعرضها،
والتسليم للمشروعين 2 و3 يستخدمها.

قاعدة إلزامية: لا تُكتب هذه القيم نصاً (string literal) في أي ملف آخر —
يُستورد التعداد دائماً. تغيير قيمة هنا يجب أن ينتشر تلقائياً في كل مكان.

⚠️ تغيير أي قيمة نصية هنا = تغيير في العقد المُسلَّم للمشروعين 2 و3.
   أي تعديل يستلزم مراجعة `normalization/` ورفع `event_version`.
"""

from __future__ import annotations

from enum import StrEnum


# ═══════════════════════════════════════════════════════════════════
# المصادر — أساس التصنيف في كل النظام
# ═══════════════════════════════════════════════════════════════════
class SourceType(StrEnum):
    """عائلات المصادر المدعومة في نطاق المشروع.

    العائلات المدعومة هي: Windows، Linux، أجهزة الشبكة (Router/Switch)،
    جدار الحماية، خادم الويب، التطبيق، وخدمات DNS/DHCP/VPN.
    القيمة ``database`` محفوظة للتوافق التاريخي فقط ولم تعد عائلة جمع مدعومة.

    القيمة تُخزَّن في `collector.source_type` في الحدث الموحّد، وفي مسار ملف
    السجل الخام، وفي تعيينات التطبيع. إضافة عائلة جديدة = مجلد تعيين جديد +
    قيم جديدة هنا.
    """

    WINDOWS = "windows"
    LINUX = "linux"
    NETWORK_DEVICE = "network_device"
    FIREWALL = "firewall"
    WEB_SERVER = "web_server"
    APPLICATION = "application"
    DATABASE = "database"  # legacy only — not an active log family
    DNS = "dns"
    DHCP = "dhcp"
    VPN = "vpn"
    UNKNOWN = "unknown"


class CollectorType(StrEnum):
    """آلية الجمع — تحدّد الشكل الذي يصل به السجل قبل فكّ الترميز."""

    WAZUH_AGENT = "wazuh_agent"
    SYSLOG_NG = "syslog_ng"
    FILEBEAT = "filebeat"
    WINLOGBEAT = "winlogbeat"
    API_PUSH = "api_push"
    MANUAL = "manual"


class OriginalFormat(StrEnum):
    """صيغة السجل كما وصل حرفياً — تحدّد أي مُفكِّك ترميز يُستخدم."""

    JSON = "json"
    SYSLOG_RFC3164 = "syslog_rfc3164"
    SYSLOG_RFC5424 = "syslog_rfc5424"
    CEF = "cef"
    LEEF = "leef"
    CSV = "csv"
    WINDOWS_EVTX = "windows_evtx"
    PLAIN = "plain"


# ═══════════════════════════════════════════════════════════════════
# الحدث المُوحَّد
# ═══════════════════════════════════════════════════════════════════
class ValidationStatus(StrEnum):
    """نتيجة طبقة التحقق — مطلب "Data validation and quality checking".

    valid   : مطابق كامل للمخطط → الفهرس الطبيعي
    partial : مطابق مع حقول إسقاط مسجّلة → الفهرس الطبيعي + علم
    invalid : فاشل → فهرس الحجر (quarantine) بسبب صريح
    """

    VALID = "valid"
    PARTIAL = "partial"
    INVALID = "invalid"


class SeverityLabel(StrEnum):
    """تصنيف الخطورة المعروض — مشتقّ من `rule.level` (1-15) في Wazuh."""

    INFO = "info"          # 1-3
    LOW = "low"            # 4-6
    MEDIUM = "medium"      # 7-9
    HIGH = "high"          # 10-12
    CRITICAL = "critical"  # 13-15


class EventKind(StrEnum):
    """نوع المستند — يفصل السجل العادي عن التنبيه في نفس الفهرس."""

    EVENT = "event"
    ALERT = "alert"
    METRIC = "metric"


class EventOutcome(StrEnum):
    """نتيجة الحدث كما يعرّفها ECS في `event.outcome`."""

    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


class PipelineStage(StrEnum):
    """مراحل رحلة الحدث — تُسجَّل في `soc.pipeline.stages`.

    وجود هذه المراحل في المستند هو الدليل المادي على أن كل طبقة نُفِّذت
    فعلاً على هذا الحدث تحديداً — لا مجرد وجود كود لها في المستودع.
    """

    COLLECTED = "collected"
    DECODED = "decoded"
    NORMALIZED = "normalized"
    ENRICHED = "enriched"
    VALIDATED = "validated"
    INDEXED = "indexed"
    QUARANTINED = "quarantined"


# ═══════════════════════════════════════════════════════════════════
# التنبيه الأوّلي
# ═══════════════════════════════════════════════════════════════════
class AlertStatus(StrEnum):
    """دورة حياة التنبيه في اللوحة — من الإنشاء إلى الإغلاق."""

    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    IN_PROGRESS = "in_progress"
    CLOSED = "closed"
    FALSE_POSITIVE = "false_positive"
    SUPPRESSED = "suppressed"


class AlertSeverity(StrEnum):
    """الخطورة النهائية بعد دمج `rule.level` مع `asset.criticality`."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ClosureReason(StrEnum):
    """سبب الإغلاق — مُعدَّد لا نص حر، حتى يمكن قياسه وتحليله آلياً."""

    FALSE_POSITIVE = "false_positive"
    TRUE_POSITIVE_RESOLVED = "true_positive_resolved"
    TRUE_POSITIVE_ESCALATED = "true_positive_escalated"
    DUPLICATE = "duplicate"
    ACCEPTED_RISK = "accepted_risk"
    BENIGN_ACTIVITY = "benign_activity"


class FpLabel(StrEnum):
    """وسم المحلل على التنبيه عند الإغلاق — القسم 4.3 من وثيقة المعمارية.

    تُخزَّن في `fp_feedback.label`. الوسم **مُعدَّد لا نص حر** لأن الغرض من
    الجدول أن يكون بيانات منظّمة قابلة للعدّ والتحليل، لا صندوق ملاحظات.
    """

    FALSE_POSITIVE = "false_positive"
    TRUE_POSITIVE = "true_positive"
    UNCERTAIN = "uncertain"


class Confidence(StrEnum):
    """ثقة المحلل في وسمه.

    ثلاث درجات لا نسبة مئوية: المحلل يقرّر «عالية/متوسطة/منخفضة»، وتحويلها
    إلى رقم يمنح دقّة زائفة لا أساس لها. الرقم — حين يُحتاج في حساب
    `risk_score` — يُشتقّ عند الاستخدام من هذه الدرجة.
    """

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


# ═══════════════════════════════════════════════════════════════════
# الأصول
# ═══════════════════════════════════════════════════════════════════
class AssetType(StrEnum):
    """تصنيف الأصل — يحدّد التعيين المطلوب وقواعد الضبط."""

    SERVER = "server"
    WORKSTATION = "workstation"
    LAPTOP = "laptop"
    NETWORK_DEVICE = "network_device"
    FIREWALL = "firewall"
    WEB_SERVER = "web_server"
    DATABASE = "database"
    APPLICATION = "application"
    CONTAINER = "container"
    UNKNOWN = "unknown"


class AssetStatus(StrEnum):
    """حالة الأصل — `UNKNOWN` = مرشّح لم يُعتمد بعد (استكشاف تلقائي)."""

    ACTIVE = "active"
    INACTIVE = "inactive"
    MAINTENANCE = "maintenance"
    RETIRED = "retired"
    UNKNOWN = "unknown"


class AssetCriticality:
    """سلّم أولوية الأصل (1-5) — مضاعِف خطورة التنبيه.

    ثابت لا تعداد: القيمة رقم يُستخدم في حساب `risk_score` مباشرة.
    """

    VERY_LOW = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5
    MIN = 1
    MAX = 5


class SourceProtocol(StrEnum):
    """بروتوكول استقبال السجل — ما يُفتح له منفذ على المُجمِّع.

    الفصل UDP/TCP أساسي: UDP وحيد الاتجاه بلا تأكيد (يفقد عند الزحام)،
    وTCP موثوق بإعادة إرسال، وTLS مشفّر فوق TCP. من يختار النوع يتحمّل
    عواقبه، فاختيار UDP لسجل تدقيق حسّاس قرار أمني يُدوَّن لا إعداد عابر.
    """

    UDP = "udp"
    TCP = "tcp"
    TLS = "tls"


class SourceStatus(StrEnum):
    """حالة مصدر السجل — من الإنشاء إلى التشغيل.

    هذه حالة **التحقّق والتفعيل** (Workflow UC-03)، لا حالة الصحة —
    الصحة في `health_status` (تُدار من المرحلة 10).

        unverified  أُنشئ ولم يُختبر اتصاله بعد — لا يجوز تفعيليه
        verified    اجتاز التحقق من الإعداد واختبار الاتصال — جاهز للتفعيل
        failed      فشل اختبار الاتصال أو فشل التحقق — تظهر التشخيصات
        active      مفعّل ويعمل — هو `enabled` الحالي مع تحقّق سابق
        disabled    عُطِّل صراحةً أو أُبقي غير مفعّل — لا يُستقبل منه سجل
    """

    UNVERIFIED = "unverified"
    VERIFIED = "verified"
    FAILED = "failed"
    ACTIVE = "active"
    DISABLED = "disabled"


class ConfigurationStatus(StrEnum):
    """حالة التحقق من الإعداد — هل يُقبل البناء الشكلي للمصدر.

    `pending`   لم يُتحقَّق بعد
    `validated` التحقق الشكلي نجح — الحقول متّسقة (منفذ ضمن المدى، البروتوكول
                يطابق النوع، الوجهة مشروطة منطقياً)
    `invalid`   فشل التحقق — يُرفض الطلب ويُعرض السبب
    """

    PENDING = "pending"
    VALIDATED = "validated"
    INVALID = "invalid"


class DiscoverySource(StrEnum):
    """كيف عُرف الأصل — يفرّق بين مُدار يدوياً ومُستنتَج آلياً."""

    AGENT = "agent"
    SYSLOG = "syslog"
    MANUAL = "manual"
    CSV_IMPORT = "csv_import"
    API = "api"


class Environment(StrEnum):
    """بيئة التشغيل — تؤثر على وزن الخطورة."""

    PRODUCTION = "production"
    STAGING = "staging"
    DEVELOPMENT = "development"
    TEST = "test"


class Exposure(StrEnum):
    """مدى تعرّض الأصل للشبكة الخارجية — يرفع وزن خطورته في التصنيف."""

    INTERNAL = "internal"
    EXTERNAL = "external"
    BOTH = "both"


# ═══════════════════════════════════════════════════════════════════
# المصادقة والصلاحيات
# ═══════════════════════════════════════════════════════════════════
class SystemRole(StrEnum):
    """الأدوار المُهيّأة مسبقاً. التعريف التفصيلي في `authentication/policies/`."""

    SUPER_ADMIN = "SuperAdmin"
    SOC_ADMIN = "SOC_Admin"
    ANALYST_L2 = "SOC_Analyst_L2"
    ANALYST_L1 = "SOC_Analyst_L1"
    AUDITOR = "Auditor"
    READ_ONLY = "ReadOnly"
    INTEGRATOR = "Integrator"


class Permission(StrEnum):
    """صلاحيات بصيغة `resource:action` — الوحدة الأساسية في RBAC."""

    DASHBOARD_READ = "dashboard:read"

    EVENTS_READ = "events:read"
    EVENTS_WRITE = "events:write"
    EVENTS_EXPORT = "events:export"

    ALERTS_READ = "alerts:read"
    ALERTS_WRITE = "alerts:write"

    ASSETS_READ = "assets:read"
    ASSETS_WRITE = "assets:write"

    SOURCES_READ = "sources:read"
    SOURCES_WRITE = "sources:write"

    RULES_READ = "rules:read"
    RULES_WRITE = "rules:write"

    QUALITY_READ = "quality:read"
    QUALITY_REPROCESS = "quality:reprocess"

    HEALTH_READ = "health:read"
    HEALTH_WRITE = "health:write"

    USERS_ADMIN = "users:admin"
    AUDIT_READ = "audit:read"
    HANDOFF_READ = "handoff:read"
    HANDOFF_ACK = "handoff:ack"
    HANDOFF_ADMIN = "handoff:admin"
    SYSTEM_ADMIN = "system:admin"


class LoginResult(StrEnum):
    """نتيجة محاولة الدخول — مطلب "Login auditing"."""

    SUCCESS = "success"
    FAILED = "failed"
    LOCKED = "locked"
    DISABLED = "disabled"
    MFA_REQUIRED = "mfa_required"


class AuditAction(StrEnum):
    """أنواع العمليات المُدقَّقة — كل كتابة عبر الـ API تُنتج إحداها.

    ━━━ `PASSWORD_CHANGE` و`ACCOUNT_ACTIVATED`/`ACCOUNT_DEACTIVATED` ━━━

    أُضيفت في المرحلة 5 (Prompt 06) لأن النصّ يعدّها **أحداثاً قائمة بذاتها**
    يجب تسجيلها. والسؤال المشروع: ألا تكفي `UPDATE` على `resource_type="user"`؟
    لا — لأن `UPDATE` تصف *ماذا تغيّر في الصف*، وهذه تصف **واقعة أمنية**:
    «غُيّرت كلمة سر هذا الحساب» و«أُعيد تفعيل هذا الحساب» سؤالان يُطرحان في
    التحقيق مباشرةً، والوصول إليهما عبر `before`/`after` تفصيل زائدة عن
    الحاجة يجعل كل استعلام تحقيقي مسحاً لسجل التدقيق كله.

    ⚠️ **إضافة أي قيمة هنا تقتضي تهجيراً جديداً** يستبدل `ck_audit_log_action`
    — وإلا رفضت قاعدة البيانات كتابة الفعل الجديد. وهذا ما فعله التهجير
    `0003_audit_actions`. و`alembic check` **لا يكشف** هذا التباعد (لا يقارن
    قيود CHECK) — الرقابة في `test_db_contract.py`.

    ━━━ الترتيب ━━━

    الأحداث الثلاثة موضوعة بعد `LOGOUT` لا في نهاية القائمة: التجميع
    الدلالي (أحداث الحساب معاً) يجعل نصّ القيد المُولَّد مقروءاً، والترتيب
    هنا **لا يؤثر على أي سلوك** — فالقيد يقارن بالانتماء لا بالترتيب.
    """

    CREATE = "create"
    UPDATE = "update"
    DELETE = "delete"
    LOGIN = "login"
    LOGOUT = "logout"
    PASSWORD_CHANGE = "password_change"
    ACCOUNT_ACTIVATED = "account_activated"
    ACCOUNT_DEACTIVATED = "account_deactivated"
    EXPORT = "export"
    ACKNOWLEDGE = "acknowledge"
    ASSIGN = "assign"
    CLOSE = "close"
    REPROCESS = "reprocess"
    HANDOFF_DELIVER = "handoff_deliver"
    CONNECTIVITY_TEST = "connectivity_test"


# ═══════════════════════════════════════════════════════════════════
# التسليم الآلي للمشروعين 2 و3
# ═══════════════════════════════════════════════════════════════════
class HandoffConsumer(StrEnum):
    """المستهلكون المُعرَّفون. لكل واحد اشتراكه وفِلتره وموضعه المستقل."""

    PROJECT_1 = "project_1"
    PROJECT_2 = "project_2"
    PROJECT_3 = "project_3"


class HandoffResource(StrEnum):
    """مجموعة البيانات التي يسحبها المستهلك.

    EVENTS     : الأحداث الموحّدة (بعد التطبيع والتحقق)
    ALERTS     : التنبيهات الأولية الناتجة عن الأحداث الموحّدة فقط
    RAW_EVENTS : السجلات الخام — للمشروع 3 فقط، واشتراك منفصل
    """

    EVENTS = "events"
    ALERTS = "alerts"
    RAW_EVENTS = "raw_events"


class HandoffFormat(StrEnum):
    """حجم/شكل الحمولة المُسلَّمة.

    FULL : كل الحقول — للمستهلك الذي يحتاج تحليلاً عميقاً
    CORE : الحقول الأساسية فقط — لمستهلك يحتاج قراراً سريعاً
    P2   : صيغة صيد التهديدات (MITRE/CTI)
    P3   : صيغة التحليل الجنائي (DFIR)
    """

    FULL = "full"
    CORE = "core"
    P2 = "p2"
    P3 = "p3"


class HandoffChannel(StrEnum):
    """قناة التسليم."""

    PULL_NDJSON = "pull_ndjson"
    WEBHOOK = "webhook"
    KAFKA = "kafka"


class HandoffDeliveryStatus(StrEnum):
    """نتيجة محاولة تسليم — تُسجَّل في سجل التدقيق."""

    PENDING = "pending"
    DELIVERED = "delivered"
    FAILED = "failed"
    DISABLED = "disabled"


# ═══════════════════════════════════════════════════════════════════
# صحة المصادر والمُجمِّعات
# ═══════════════════════════════════════════════════════════════════
class CollectorHealth(StrEnum):
    """حالة المُجمِّع — `SILENT` هي الإشارة التشغيلية الأهم."""

    ACTIVE = "active"
    SILENT = "silent"
    DEGRADED = "degraded"
    OFFLINE = "offline"
    UNKNOWN = "unknown"


class DependencyStatus(StrEnum):
    """حالة اعتمادية خارجية (PostgreSQL / Redis / Elasticsearch)."""

    OK = "ok"                          # متصلة وسليمة
    DEGRADED = "degraded"              # متصلة لكنها في حالة غير مثالية
    UNAVAILABLE = "unavailable"        # لا يمكن الوصول إليها
    NOT_CONFIGURED = "not_configured"  # لم تُضبَط أصلاً — ليس خطأ تشغيلياً


# ═══════════════════════════════════════════════════════════════════
# مفردات داخلية — لا تظهر في العقد المُسلَّم للمشروعين 2 و3
# ═══════════════════════════════════════════════════════════════════
# لماذا هنا رغم أنها ليست عقداً خارجياً؟ لأن قاعدة «مصدر واحد للقيم»
# لا تفرّق بين قيمة تُسلَّم وقيمة يُقيَّد بها عمود. لو كُتبت هذه القيم
# نصاً داخل التهجيرات، لنشأ مصدر ثانٍ يتباعد صامتاً: تُضاف قيمة هنا —
# أو تُحذف — وتبقى قاعدة البيانات تقبل القديم. اختبار الانحراف في
# `tests/integration/test_db_contract.py` يقرأ هذا الملف ويقارنه بالقيود
# الفعلية في قاعدة البيانات، فأي تباعد يصبح فشلاً ظاهراً لا خطأً صامتاً.
#
# ⚠️ تعديل أي قيمة أدناه = تهجير جديد لتحديث قيد CHECK. لا يمسّ العقد الخارجي.


class AssetIdentifierType(StrEnum):
    """نوع مُعرّف الأصل — الطريق الذي يربط الحدث بأصله (المهمة 34).

    هذا الجدول هو ما يجعل «أصل غير معروف» سؤالاً له جواب: عند وصول حدث
    يحمل IP، يُبحث في `asset_identifiers` بقيد فريد على (النوع، القيمة).
    """

    IP = "ip"
    MAC = "mac"
    HOSTNAME = "hostname"
    FQDN = "fqdn"


class SettingValueType(StrEnum):
    """نوع قيمة إعداد النظام — يحدّد عرضها في واجهة الإدارة والتحقق منها.

    `JSON` للقيم المركّبة (قوائم، كائنات)، وباقي الأنواع قيم قياسية.
    """

    STRING = "string"
    INT = "int"
    FLOAT = "float"
    BOOL = "bool"
    JSON = "json"


class IntegrationKind(StrEnum):
    """نوع التكامل الخارجي المُسجَّل — يحدّد كيف يُفحص وكيف يُستخدم."""

    WAZUH = "wazuh"
    ELASTICSEARCH = "elasticsearch"
    SYSLOG_SOURCE = "syslog_source"
    SMTP = "smtp"
    WEBHOOK = "webhook"
    KAFKA = "kafka"


class ActorType(StrEnum):
    """من نفّذ العملية المُدقَّقة.

    يفرّق فعل الإنسان عن فعل الحساب الآلي: تسليم آلي عبر API Key له
    مسؤولية مختلفة عن تعديل يدوي — والخلط بينهما في سجل التدقيق يجعل
    السجل غير قابل للاستناد إليه.
    """

    USER = "user"
    API_KEY = "api_key"
    SYSTEM = "system"


class RuleSource(StrEnum):
    """من أين جاءت القاعدة.

    يفرّق مجموعة قواعد Wazuh الرسمية عن قواعدنا في `rules/` — وهذا فرق
    عملي: الأولى تُستبدل عند ترقية Wazuh، والثانية تبقى وتُصان مع المشروع.
    """

    WAZUH = "wazuh"
    CUSTOM = "custom"
