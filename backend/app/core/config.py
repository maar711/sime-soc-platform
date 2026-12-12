"""الإعدادات المركزية للنظام.

مصدر الحقيقة الوحيد لكل قيم التهيئة. لا يُقرأ أي متغيّر بيئة مباشرة خارج
هذا الملف (لا `os.environ` في أي مكان آخر) — حتى يبقى الإعداد قابلاً
للتدقيق من نقطة واحدة.

ترتيب الأولوية (الأعلى يفوز):
    1. متغيّرات البيئة الحقيقية (Docker / المُنسّق)
    2. ملف `.env` في جذر المستودع
    3. القيم الافتراضية المُعلنة هنا
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import quote_plus

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# جذر المستودع = backend/app/core/config.py ← ثلاثة مستويات للأعلى
# داخل الحاوية يصبح /app — وملف .env يُمرَّر عبر متغيّرات بيئة Compose
# في هذه الحالة، لأن الملف قد لا يكون موجوداً على القرص.
_REPO_ROOT = Path(__file__).resolve().parents[3]
_ENV_FILE = _REPO_ROOT / ".env"

SECRET_PLACEHOLDER = "dev-only-change-me-openssl-rand-hex-32"


def _config(prefix: str = "") -> SettingsConfigDict:
    """إعداد موحّد لكل مجموعة — يضمن قراءة كل المجموعات لنفس ملف .env."""
    return SettingsConfigDict(
        env_file=_ENV_FILE,
        env_file_encoding="utf-8",
        env_prefix=prefix,
        extra="ignore",
        case_sensitive=False,
    )


# ═══════════════════════════════════════════════════════════════════
# التطبيق
# ═══════════════════════════════════════════════════════════════════
class AppSettings(BaseSettings):
    """هوية التطبيق وسلوكه العام."""

    model_config = _config("SOC_")

    name: str = "SOC Platform API"
    version: str = "0.1.0"
    env: Literal["development", "staging", "production"] = "development"
    debug: bool = False

    api_v1_prefix: str = "/api/v1"
    request_id_header: str = "X-Request-ID"

    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    log_format: Literal["console", "json"] = "console"

    secret_key: str = SECRET_PLACEHOLDER
    cors_origins: str = "http://localhost:5173,http://localhost"

    # ─── النقل والتشغيل الآمن ────────────────────────────────────────
    # في الإنتاج يُفعَّل التحويل إلى HTTPS افتراضياً؛ ويمكن تعطيله صراحةً
    # خلف وكيل عكسي ينهي TLS بنفسه.
    require_https: bool = False
    # لا تُقرأ X-Forwarded-* إلا من وكيل موثوق. العناوين الخاصة (Docker/LAN)
    # تُعدّ وكلاء افتراضياً؛ العميل القادم من الإنترنت لا يستطيع تزويرها.
    trust_proxy_headers: bool = True
    trusted_proxy_ips: str = "127.0.0.1,::1"
    max_request_bytes: int = 5 * 1024 * 1024

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def trusted_proxy_ip_set(self) -> frozenset[str]:
        return frozenset(
            ip.strip() for ip in self.trusted_proxy_ips.split(",") if ip.strip()
        )

    @property
    def is_production(self) -> bool:
        return self.env == "production"

    @model_validator(mode="after")
    def _guard_production_secrets(self) -> AppSettings:
        """يمنع الإقلاع في الإنتاج بقيم تطوير — فشل مبكر أفضل من ثغرة صامتة."""
        if not self.is_production:
            return self

        if self.secret_key == SECRET_PLACEHOLDER:
            raise ValueError(
                "SOC_SECRET_KEY لا يزال بالقيمة الافتراضية للتطوير. "
                "ولّد مفتاحاً حقيقياً: openssl rand -hex 32"
            )
        if self.debug:
            raise ValueError(
                "SOC_DEBUG=true ممنوع في الإنتاج — وضع التصحيح يكشف تفاصيل داخلية."
            )
        if "*" in self.cors_origin_list:
            raise ValueError(
                "SOC_CORS_ORIGINS لا يجوز أن يحوي '*' مع allow_credentials=true."
            )
        return self


# ═══════════════════════════════════════════════════════════════════
# JWT — توقيع رموز الوصول والتحقّق منها
# ═══════════════════════════════════════════════════════════════════
class JwtSettings(BaseSettings):
    """إعداد رموز الوصول — المرحلة 5 (Prompt 06).

    ━━━ لماذا `secret_key` منفصل عن `SOC_SECRET_KEY`؟ ━━━

    فصل المفاتيح (Key Separation) مبدأ لا ترف: مفتاح يوقّع التوكنات ومفتاح
    يُستخدم لأغراض أخرى — تسرّب أحدهما لا يُسقط الآخر، وتدوير أحدهما لا
    يُبطل الآخر. ولو كانا مفتاحاً واحداً، لصار كل تعديل على أي استخدام
    ثانوي سبباً لإبطال كل جلسات المنصة.

    ━━━ ⚠️ ولماذا `algorithm` نوعه `Literal["HS256"]`؟ ━━━

    لأن هذا **قيد لا توثيق**: قيمة أخرى تُفشل الإقلاع. والغرض منه منع
    `alg: none` ومنع هجوم خلط الخوارزميات (RS256 ← HS256) من طبقة الإعداد
    لا من الكود — فيبقى الحارس قائماً حتى لو نُسي في موضع الاستخدام.
    """

    model_config = _config("JWT_")

    secret_key: str = SECRET_PLACEHOLDER
    algorithm: Literal["HS256"] = "HS256"

    # مدد الصلاحية من authentication/README.md — access 15 دقيقة، refresh 8 ساعات
    access_ttl_minutes: int = Field(default=15, gt=0)
    refresh_ttl_hours: int = Field(default=8, gt=0)

    issuer: str = "soc-platform"
    audience: str = "soc-platform-api"

    @property
    def access_ttl_seconds(self) -> int:
        """يُعاد في `expires_in` لاستجابة الدخول — العميل يحسب بها موعد التجديد."""
        return self.access_ttl_minutes * 60

    @property
    def refresh_ttl_seconds(self) -> int:
        return self.refresh_ttl_hours * 3600


# ═══════════════════════════════════════════════════════════════════
# سياسة المصادقة — القفل وتعقيد كلمة السر
# ═══════════════════════════════════════════════════════════════════
class AuthSettings(BaseSettings):
    """حدود القفل وتعقيد كلمة السر — ROADMAP 69 و73.

    ━━━ لماذا في `.env` لا في `system_settings`؟ ━━━

    جدول `system_settings` مخصّص لما يغيّره المحلل **أثناء التشغيل** (سقف
    SLA، نافذة إزالة التكرار). أما هذه فحدود أمنية: تغييرها يجب أن يكون
    قراراً يُراجَع ويُنشَر، لا حقل يُحرَّر من واجهة الإدارة — وإلا صار
    إضعاف سياسة كلمة السر تغييراً في نموذج بدل تغييراً في إصدار. وهي نفس
    القاعدة المنصوصة في رأس `db/models/system.py`: ما يخصّ تشغيل العملية
    وأمنها يبقى في `.env`.
    """

    model_config = _config("AUTH_")

    max_failed_attempts: int = Field(default=5, ge=1)
    lockout_minutes: int = Field(default=15, ge=1)
    password_min_length: int = Field(default=12, ge=8)
    # أصناف الأحرف المطلوبة من أصل أربعة: كبيرة، صغيرة، رقم، رمز
    password_min_classes: int = Field(default=3, ge=1, le=4)

    # ─── استعادة كلمة السر — رموز مؤقتة أحادية الاستخدام ────────────
    # الرمز لا يُخزَّن خاماً: يُخزَّن SHA-256 له في Redis مع TTL.
    password_reset_ttl_minutes: int = Field(default=30, ge=5, le=120)
    password_reset_token_bytes: int = Field(default=32, ge=32, le=64)
    # لا يُعاد الرمز في الاستجابة افتراضياً (منع تعداد الحسابات).
    # يُفعَّل في بيئة تطوير معزولة للاختبار الآلي فقط.
    expose_reset_token: bool = False
    password_reset_max_per_hour: int = Field(default=5, ge=1, le=100)

    @property
    def lockout_seconds(self) -> int:
        return self.lockout_minutes * 60

    @property
    def password_reset_ttl_seconds(self) -> int:
        return self.password_reset_ttl_minutes * 60


# ═══════════════════════════════════════════════════════════════════
# التحصين الأمني للـ API — الرؤوس، الحدود، والحماية من CSRF
# ═══════════════════════════════════════════════════════════════════
class SecuritySettings(BaseSettings):
    """حدود الحماية المطبَّقة على كل طلب قبل وصوله إلى منطق المجال.

    كل قيمة قابلة للضبط من البيئة (`SOC_SECURITY_*`) لأنها **سياسة** لا
    ثابتاً برمجياً: بيئة المناقشة تحتاج حدوداً أكفأ من بيئة الإنتاج.
    """

    model_config = _config("SOC_SECURITY_")

    headers_enabled: bool = True
    hsts_seconds: int = Field(default=31_536_000, ge=0)
    csp_policy: str = (
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    )

    rate_limit_enabled: bool = True
    rate_limit_window_seconds: int = Field(default=60, ge=1, le=3600)
    rate_limit_general: int = Field(default=300, ge=1)
    rate_limit_auth: int = Field(default=30, ge=1)
    rate_limit_login: int = Field(default=10, ge=1)
    rate_limit_ingest: int = Field(default=120, ge=1)

    csrf_enabled: bool = True
    csrf_cookie_name: str = "soc_csrf"
    csrf_header_name: str = "X-CSRF-Token"
    # طلبات غير المتصفح (وكيل/سكربت) قد لا ترسل Origin؛ تُقبل إن غاب
    # الاثنان، وتُرفض إن وُجد Origin غير موثوق أو Sec-Fetch-Site=cross-site.
    csrf_require_origin: bool = False

    @property
    def window(self) -> int:
        return self.rate_limit_window_seconds


# ═══════════════════════════════════════════════════════════════════
# PostgreSQL — البيانات الوصفية
# ═══════════════════════════════════════════════════════════════════
class PostgresSettings(BaseSettings):
    """قاعدة البيانات العلائقية: مستخدمون، أدوار، أصول، تنبيهات، تدقيق.

    لا تُخزَّن هنا أحداث أو سجلات عالية الحجم — تلك في Elasticsearch.
    """

    model_config = _config("POSTGRES_")

    host: str = "postgres"
    port: int = 5432
    db: str = "soc_platform"
    user: str = "soc_app"
    password: str = "dev-only-change-me"
    pool_size: int = 10
    pool_timeout: int = 30
    # اختياري: رابط read replica. عند تركه فارغاً تعود قراءات التقارير إلى الأساسي.
    replica_dsn: str = ""

    @property
    def dsn(self) -> str:
        """رابط SQLAlchemy غير المتزامن (asyncpg)."""
        return (
            f"postgresql+asyncpg://{self.user}:{quote_plus(self.password)}"
            f"@{self.host}:{self.port}/{self.db}"
        )


# ═══════════════════════════════════════════════════════════════════
# Redis — الطابور والتخزين المؤقت والنبضات
# ═══════════════════════════════════════════════════════════════════
class RedisSettings(BaseSettings):
    """Redis: طابور المعالجة، التخزين المؤقت للوحة، نبضات المُجمِّعات،
    نافذة إزالة تكرار التنبيهات."""

    model_config = _config("REDIS_")

    host: str = "redis"
    port: int = 6379
    db: int = 0
    password: str = ""
    socket_timeout: int = 5

    @property
    def dsn(self) -> str:
        auth = f":{quote_plus(self.password)}@" if self.password else ""
        return f"redis://{auth}{self.host}:{self.port}/{self.db}"


# ═══════════════════════════════════════════════════════════════════
# Elasticsearch — مخزن السجلات والأحداث والتنبيهات
# ═══════════════════════════════════════════════════════════════════
class ElasticsearchSettings(BaseSettings):
    """المخزن الوحيد عالي الحجم: سجل خام + أحداث موحّدة + تنبيهات أوّلية.

    ملاحظة أمنية: في الإنتاج يجب ضبط ELASTICSEARCH_USER/PASSWORD بحساب
    محدود الصلاحية — لا حساب superuser. الوضع الافتراضي هنا للتطوير فقط
    (Elasticsearch بلا مصادقة).
    """

    model_config = _config("ELASTICSEARCH_")

    hosts: str = "http://elasticsearch:9200"
    user: str = ""
    password: str = ""
    verify_certs: bool = False
    request_timeout: int = 10
    max_retries: int = 3

    @property
    def host_list(self) -> list[str]:
        return [h.strip() for h in self.hosts.split(",") if h.strip()]

    @property
    def is_configured(self) -> bool:
        return bool(self.host_list)

    @property
    def basic_auth(self) -> tuple[str, str] | None:
        return (self.user, self.password) if self.user else None


# ═══════════════════════════════════════════════════════════════════
# بادئات الفهارس — مرتبطة بإصدار المخطط لا بإصدار الكود
# ═══════════════════════════════════════════════════════════════════
class IndexSettings(BaseSettings):
    """أسماء الفهارس مُمركزة هنا — لا اسم فهرس مكتوب نصاً في أي مكان آخر.

    يخدم مباشرة قرار "الإضافات فقط للأمام": ترقية المخطط = فهرس جديد
    (`soc-events-v2-*`) وليس تعديل الموجود، فيبقى التاريخ قابلاً للقراءة.
    """

    model_config = _config("SOC_INDEX_")

    raw_prefix: str = "soc-raw"
    events_prefix: str = "soc-events"
    alerts_prefix: str = "soc-alerts"
    quarantine_prefix: str = "soc-quarantine"
    wazuh_alerts_pattern: str = "soc-wazuh-alerts-*"


# ═══════════════════════════════════════════════════════════════════
# Wazuh — محرّك الفك والتحليل وتوليد التنبيه الأوّلي
# ═══════════════════════════════════════════════════════════════════
class WazuhSettings(BaseSettings):
    """Wazuh Manager: فك الترميز ومطابقة القواعد عبر واجهته البرمجية.

    التطبيق **لا يكتب** في فهارس Wazuh إطلاقاً — قراءة فقط.
    """

    model_config = _config("WAZUH_")

    api_url: str = "https://wazuh-manager:55000"
    api_user: str = "wazuh-wui"
    api_password: str = "dev-only-change-me"
    api_verify_tls: bool = False
    alerts_file: str = "/var/ossec/logs/alerts/alerts.json"

    @property
    def is_configured(self) -> bool:
        return bool(self.api_url and self.api_user and self.api_password)


class WazuhIndexerSettings(BaseSettings):
    """Optional Wazuh Indexer connection used by the health report."""

    model_config = _config("WAZUH_INDEXER_")

    url: str = "https://wazuh.indexer:9200"
    user: str = "admin"
    password: SecretStr = SecretStr("")
    verify_tls: bool = False

    @property
    def is_configured(self) -> bool:
        return bool(self.url and self.password.get_secret_value())


class WazuhArchiveSettings(BaseSettings):
    """Reads archived Wazuh events and checkpoints the last processed byte.

    Wazuh evaluates its own rules before writing the archive record. Not every
    match is worth a platform alert: built-in rules fire on routine SCA,
    inventory, package, and generic FIM activity. ``min_alert_level`` is the
    first gate; the optional allowlists and the default suppresslists below are
    the second gate. An explicit allow wins over both the level threshold and
    the suppresslists, so a low-level rule can still be promoted deliberately.
    """

    model_config = _config("WAZUH_ARCHIVE_")

    path: Path = Path("/var/ossec/logs/archives/archives.json")
    cursor_path: Path = Path("/var/lib/sime-wazuh-bridge/archives.cursor")
    poll_interval_seconds: float = Field(default=2.0, gt=0, le=60)
    batch_size: int = Field(default=200, ge=1, le=2000)
    min_alert_level: int = Field(default=7, ge=0, le=15)
    # Comma-separated rule IDs or groups. Empty allowlists mean "no allowlist".
    alert_rule_ids: str = ""
    alert_groups: str = ""
    # Comma-separated rule IDs or groups that are known to be noisy. The
    # default set suppresses generic FIM checksum changes (550, 553), FIM audit
    # summaries (517), listening-port inventory (533), Windows shutdown (60116),
    # and medium-severity vulnerability findings (23504). The tuned local rules
    # raise the important paths and severities instead.
    suppress_rule_ids: str = "517,533,550,553,60116,23504"
    suppress_groups: str = "sca,syscollector,ciscat,dpkg,systemd,hostinfo"

    @staticmethod
    def _csv(value: str) -> frozenset[str]:
        return frozenset(item.strip() for item in value.split(",") if item.strip())

    @property
    def allowed_rule_ids(self) -> frozenset[str]:
        return self._csv(self.alert_rule_ids)

    @property
    def allowed_groups(self) -> frozenset[str]:
        return self._csv(self.alert_groups)

    @property
    def suppressed_rule_ids(self) -> frozenset[str]:
        return self._csv(self.suppress_rule_ids)

    @property
    def suppressed_groups(self) -> frozenset[str]:
        return self._csv(self.suppress_groups)


# ═══════════════════════════════════════════════════════════════════
# المُجمِّعات
# ═══════════════════════════════════════════════════════════════════
class CollectorSettings(BaseSettings):
    """منافذ استقبال السجلات من المصادر غير الوكيلية (شبكة، جدار، أجهزة)."""

    model_config = _config("SYSLOG_")

    udp_port: int = 514
    tcp_port: int = 601
    tls_port: int = 6514


class AgentIngestSettings(BaseSettings):
    """SIME endpoint-agent intake — per-agent enrollment or a shared secret.

    Endpoints only need to push raw logs to ``/ingest/agent/*`` and must not be
    able to read the platform. By default an endpoint enrolls once and receives
    a token derived from ``agent_id`` and a server-side master (``enrollment_key``
    or ``token``); the master never reaches the endpoint. Set
    ``enrollment_enabled=false`` to require the legacy shared token instead.
    """

    model_config = _config("SIME_AGENT_")

    enabled: bool = True
    token: SecretStr | None = None
    previous_token: SecretStr | None = None
    # Zero-touch enrollment: an endpoint asks for a per-agent token instead of
    # being handed the shared secret. The master key is the enrollment key when
    # set, otherwise the shared token. The derived token is never the master.
    enrollment_enabled: bool = True
    enrollment_key: SecretStr | None = None
    enrollment_lan_only: bool = True
    heartbeat_interval_seconds: int = Field(default=60, ge=10, le=3600)
    max_batch_records: int = Field(default=500, ge=1, le=2000)
    auto_register_sources: bool = True
    # Separate from the human `/ingest/raw` bucket: many endpoints can share a
    # NAT address in a lab, and one heartbeat + one batch every few seconds per
    # agent adds up quickly.
    rate_limit_per_minute: int = Field(default=600, ge=60, le=100_000)

    def valid_tokens(self) -> tuple[str, ...]:
        """Return the accepted shared secrets, current first, skipping empty values."""
        values: list[str] = []
        for candidate in (self.token, self.previous_token):
            if candidate is not None:
                secret = candidate.get_secret_value().strip()
                if secret:
                    values.append(secret)
        return tuple(values)

    def master_secret(self) -> str:
        """Key used to derive per-agent enrollment tokens.

        The enrollment key wins so deployments can rotate the shared token
        without invalidating every enrolled endpoint. The shared token is the
        fallback, which makes the existing onboarding flow zero-config.
        """
        for candidate in (self.enrollment_key, self.token):
            if candidate is not None:
                secret = candidate.get_secret_value().strip()
                if secret:
                    return secret
        return ""

    @property
    def can_enroll(self) -> bool:
        return (
            self.enabled
            and self.enrollment_enabled
            and bool(self.master_secret())
        )

    @property
    def is_configured(self) -> bool:
        """True when agent intake can authenticate requests (shared or enrolled)."""
        return bool(self.valid_tokens()) or bool(self.master_secret())


class HealthCheckSettings(BaseSettings):
    """Internal service endpoints used by the system health report."""

    model_config = _config("SOC_HEALTH_")

    frontend_url: str = "http://frontend/healthz"
    filebeat_url: str = "http://filebeat:5066"
    syslog_host: str = "syslog-ng"
    kibana_url: str = "http://kibana:5601/api/status"
    wazuh_dashboard_url: str = "https://wazuh.dashboard:5601/api/status"


# ═══════════════════════════════════════════════════════════════════
# تسليم الأحداث للمنصة التالية
# ═══════════════════════════════════════════════════════════════════
class HandoffSettings(BaseSettings):
    """إعدادات دفع Webhook — الأسرار تبقى في البيئة لا في قاعدة البيانات."""

    model_config = _config("HANDOFF_")

    poll_interval_seconds: float = Field(default=1.0, gt=0, le=60)
    batch_size: int = Field(default=200, ge=1, le=500)
    request_timeout_seconds: float = Field(default=5.0, gt=0, le=60)
    retry_base_seconds: float = Field(default=1.0, gt=0)
    retry_max_seconds: float = Field(default=300.0, gt=0)
    max_consecutive_failures: int = Field(default=8, ge=1)
    webhook_allowed_hosts: str = ""
    webhook_secrets: dict[str, SecretStr] = Field(default_factory=dict)

    @property
    def allowed_webhook_hosts(self) -> frozenset[str]:
        return frozenset(
            host.strip().rstrip(".").lower()
            for host in self.webhook_allowed_hosts.split(",")
            if host.strip()
        )

    @model_validator(mode="after")
    def _retry_window_is_valid(self) -> HandoffSettings:
        if self.retry_max_seconds < self.retry_base_seconds:
            raise ValueError("HANDOFF_RETRY_MAX_SECONDS must be >= HANDOFF_RETRY_BASE_SECONDS")
        return self


# ═══════════════════════════════════════════════════════════════════
# الجذر
# ═══════════════════════════════════════════════════════════════════
class Settings(BaseSettings):
    """نقطة الوصول الوحيدة للإعدادات: `from app.core.config import get_settings`."""

    model_config = _config()

    app: AppSettings = Field(default_factory=AppSettings)
    jwt: JwtSettings = Field(default_factory=JwtSettings)
    auth: AuthSettings = Field(default_factory=AuthSettings)
    security: SecuritySettings = Field(default_factory=SecuritySettings)
    postgres: PostgresSettings = Field(default_factory=PostgresSettings)
    redis: RedisSettings = Field(default_factory=RedisSettings)
    elasticsearch: ElasticsearchSettings = Field(default_factory=ElasticsearchSettings)
    index: IndexSettings = Field(default_factory=IndexSettings)
    wazuh: WazuhSettings = Field(default_factory=WazuhSettings)
    wazuh_indexer: WazuhIndexerSettings = Field(default_factory=WazuhIndexerSettings)
    wazuh_archive: WazuhArchiveSettings = Field(default_factory=WazuhArchiveSettings)
    collector: CollectorSettings = Field(default_factory=CollectorSettings)
    agent_ingest: AgentIngestSettings = Field(default_factory=AgentIngestSettings)
    health: HealthCheckSettings = Field(default_factory=HealthCheckSettings)
    handoff: HandoffSettings = Field(default_factory=HandoffSettings)

    # ─── مسارات المجلدات التصريحية ───────────────────────────────────
    # هذه المجلدات تحمل المواصفات التي يقرأها التطبيق وقت التشغيل:
    # مواصفات تعيين ECS، سياسات RBAC، تصنيف الأصول.
    @property
    def repo_root(self) -> Path:
        return _REPO_ROOT

    @property
    def normalization_dir(self) -> Path:
        """مواصفات تعيين ECS لكل نوع مصدر — المرحلة 3."""
        return _REPO_ROOT / "normalization"

    @property
    def authentication_dir(self) -> Path:
        """سياسات RBAC وأدوار النظام — المرحلة 8."""
        return _REPO_ROOT / "authentication"

    @property
    def assets_dir(self) -> Path:
        """تصنيف الأصول وقوالب الاستيراد — المرحلة 7."""
        return _REPO_ROOT / "assets"

    @model_validator(mode="after")
    def _guard_jwt_secret_in_production(self) -> Settings:
        """يمنع الإقلاع في الإنتاج بمفتاح توقيع افتراضي.

        الفحص هنا لا داخل `JwtSettings`: تلك المجموعة لا تعرف `app.env`،
        وقاعدة تربط بين مجموعتين موضعها الجذر — تماماً كما أن حارس
        `SOC_SECRET_KEY` في `AppSettings` لأنه يقرأ `env` بنفسه.
        """
        if self.app.is_production and self.jwt.secret_key == SECRET_PLACEHOLDER:
            raise ValueError(
                "JWT_SECRET_KEY لا يزال بالقيمة الافتراضية للتطوير. "
                "ولّد مفتاحاً حقيقياً: openssl rand -hex 32"
            )
        return self

    def safe_dump(self) -> dict[str, object]:
        """نسخة قابلة للعرض من الإعدادات — الأسرار مُقنَّعة.

        تُستخدم في `/system/info`. لا تُعِد الإعدادات الخام أبداً عبر الـ API.
        """
        return {
            "app": {
                "name": self.app.name,
                "version": self.app.version,
                "env": self.app.env,
                "debug": self.app.debug,
                "log_level": self.app.log_level,
            },
            "postgres": {
                "host": self.postgres.host,
                "port": self.postgres.port,
                "db": self.postgres.db,
                "user": self.postgres.user,
                "password": "***" if self.postgres.password else "",
            },
            "jwt": {
                "algorithm": self.jwt.algorithm,
                "access_ttl_minutes": self.jwt.access_ttl_minutes,
                "refresh_ttl_hours": self.jwt.refresh_ttl_hours,
                "issuer": self.jwt.issuer,
                "audience": self.jwt.audience,
                "secret_key": "***" if self.jwt.secret_key else "",
            },
            "auth": {
                "max_failed_attempts": self.auth.max_failed_attempts,
                "lockout_minutes": self.auth.lockout_minutes,
                "password_min_length": self.auth.password_min_length,
                "password_min_classes": self.auth.password_min_classes,
                "password_reset_ttl_minutes": self.auth.password_reset_ttl_minutes,
            },
            "security": {
                "headers_enabled": self.security.headers_enabled,
                "hsts_seconds": self.security.hsts_seconds,
                "rate_limit_enabled": self.security.rate_limit_enabled,
                "rate_limit_general": self.security.rate_limit_general,
                "rate_limit_auth": self.security.rate_limit_auth,
                "rate_limit_login": self.security.rate_limit_login,
                "rate_limit_ingest": self.security.rate_limit_ingest,
                "csrf_enabled": self.security.csrf_enabled,
                "max_request_bytes": self.app.max_request_bytes,
                "require_https": self.app.require_https,
            },
            "redis": {
                "host": self.redis.host,
                "port": self.redis.port,
                "db": self.redis.db,
                "password": "***" if self.redis.password else "",
            },
            "elasticsearch": {
                "hosts": self.elasticsearch.host_list,
                "user": self.elasticsearch.user,
                "password": "***" if self.elasticsearch.password else "",
            },
            "index": {
                "raw_prefix": self.index.raw_prefix,
                "events_prefix": self.index.events_prefix,
                "alerts_prefix": self.index.alerts_prefix,
                "quarantine_prefix": self.index.quarantine_prefix,
            },
            "wazuh": {
                "api_url": self.wazuh.api_url,
                "api_user": self.wazuh.api_user,
                "api_password": "***" if self.wazuh.api_password else "",
                "configured": self.wazuh.is_configured,
            },
            "wazuh_indexer": {
                "url": self.wazuh_indexer.url,
                "user": self.wazuh_indexer.user,
                "password": "***" if self.wazuh_indexer.password.get_secret_value() else "",
                "configured": self.wazuh_indexer.is_configured,
            },
            "collector": {
                "syslog_udp_port": self.collector.udp_port,
                "syslog_tcp_port": self.collector.tcp_port,
                "syslog_tls_port": self.collector.tls_port,
            },
            "agent": {
                "enabled": self.agent_ingest.enabled,
                "configured": self.agent_ingest.is_configured,
                "enrollment_enabled": self.agent_ingest.enrollment_enabled,
                "enrollment_lan_only": self.agent_ingest.enrollment_lan_only,
                "enrollment_key": "***" if self.agent_ingest.enrollment_key else "",
                "heartbeat_interval_seconds": self.agent_ingest.heartbeat_interval_seconds,
                "max_batch_records": self.agent_ingest.max_batch_records,
                "rate_limit_per_minute": self.agent_ingest.rate_limit_per_minute,
                "token": "***" if self.agent_ingest.valid_tokens() else "",
            },
        }


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """الإعدادات ككائن وحيد (Singleton) — مقروءة مرة واحدة عند أول استخدام.

    مخزَّن مؤقتاً بـ lru_cache. في الاختبارات: `get_settings.cache_clear()`.
    """
    return Settings()
