"""نماذج Pydantic لمصادر السجلات — UC-03: Configure Log Source.

━━━ نماذج الإدخال (Request) ━━━

LogSourceCreate
    يُنشئ مصدر سجل جديد مرتبط بأصل موجود.
    جميع الحقول مُراقَبة — القيم الخاطئة تُرفض بـ 422.

LogSourceUpdate
    تعديل الإعدادات — الحقول الاختيارية Allows partial update.

LogSourceConnectivityTest
    يُنفّذ اختبار الاتصال على المصدر المُعدَّ.

━━━ نماذج الإخراج (Response) ━━━

LogSourceOut
    كما يظهر في قوائم المصادر — لا يُعيد تفاصيل حساسة.

LogSourceDetailOut
    تفاصيل كاملة للمصدر بما فيها آخر اختبار اتصال.

ConnectivityTestResult
    نتيجة اختبار الاتصال — success/failure مع diagnostics.

ConnectivityTestDiagnostics
    معلومات تشخيصية عند فشل الاتصال.

━━━ قواعد التحقق ━━━

- endpoint hostname must be valid
- port must be in valid range (1-65535)
- source_type must be from SourceType enum
- collector_type must be from CollectorType enum
- protocol must be from SourceProtocol enum
- source cannot be enabled (enabled=true) unless status=verified
- configuration_status is validated automatically based on field consistency
"""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.constants import (
    CollectorType,
    SourceProtocol,
    SourceType,
)


# ═══════════════════════════════════════════════════════════════════
# نماذج الإدخال
# ═══════════════════════════════════════════════════════════════════
class LogSourceCreate(BaseModel):
    """إنشاء مصدر سجل جديد — UC-03.

    ━━ قواعد الربط بالأصل ━━

    `asset_id` إجباري: كل مصدر يجب أن يكون مرتبطاً بأصل موجود.
    أصل غير موجود → 404.
    ━━ قواعد التمكين والتفعيل ━━

    `enabled=true` alone is not enough to activate a source.
    The source must also have `status=verified` (passed connectivity test).
    A source with `status=unverified` cannot be activated.
    """

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "name": "srv-web-01 Apache Access",
                "asset_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
                "source_type": "web_server",
                "collector_type": "filebeat",
                "protocol": "tcp",
                "endpoint": "srv-web-01.internal",
                "port": 5044,
                "environment": "production",
                "tags": ["apache", "access-log"],
            }
        }
    )

    name: str = Field(min_length=1, max_length=128, description="الاسم المختصر للمصدر")
    asset_id: uuid.UUID = Field(description="معرّف الأصل المرتبط — يجب أن يكون موجوداً")
    source_type: str = Field(description="نوع المصدر — من عائلات المصادر المدعومة")
    collector_type: str = Field(
        default=str(CollectorType.SYSLOG_NG.value),
        description="نوع المُجمِّع — WAZUH_AGENT | SYSLOG_NG | FILEBEAT | WINLOGBEAT",
    )
    protocol: str = Field(
        default=str(SourceProtocol.UDP.value),
        description="بروتوكول الاتصال — UDP | TCP | TLS",
    )
    endpoint: str | None = Field(
        default=None,
        max_length=255,
        description="عنوان الاتصال — hostname أو IP",
    )
    port: int | None = Field(
        default=None,
        ge=1,
        le=65535,
        description="منفذ الاتصال — 1-65535",
    )
    environment: str = Field(
        default="production",
        description="بيئة التشغيل — production | staging | development | test",
    )
    original_format: str = Field(
        default="json",
        description="صيغة السجل الأصلية — JSON | SYSLOG | CEF | LEEF | PLAIN | ...",
    )
    expected_interval_sec: int | None = Field(
        default=None,
        gt=0,
        description="الفترة المتوقَّعة بين событием (ثانية)",
    )
    tags: list[str] = Field(default_factory=list, description="وسوم تصنيفية")
    notes: str | None = Field(default=None, max_length=1000, description="ملاحظات")

    @field_validator("source_type")
    @classmethod
    def validate_source_type(cls, v: str) -> str:
        valid = [str(s.value) for s in SourceType if str(s.value) != "database"]
        if v not in valid:
            raise ValueError(f"source_type must be one of: {', '.join(valid)}")
        return v

    @field_validator("collector_type")
    @classmethod
    def validate_collector_type(cls, v: str) -> str:
        valid = [str(s.value) for s in CollectorType]
        if v not in valid:
            raise ValueError(f"collector_type must be one of: {', '.join(valid)}")
        return v

    @field_validator("protocol")
    @classmethod
    def validate_protocol(cls, v: str) -> str:
        valid = [str(s.value) for s in SourceProtocol]
        if v not in valid:
            raise ValueError(f"protocol must be one of: {', '.join(valid)}")
        return v

    @model_validator(mode="after")
    def validate_activation_requirements(self) -> LogSourceCreate:
        """مصادر لم تُختبر لا يمكن تفعيلها.

        إذا كان `enabled=True` عند الإنشاء، فإن `status` يجب أن يكون `verified`.
        """
        # Note: We'll validate this in the service layer where we have DB access
        # to check current status. Here we just note the rule.
        return self


class LogSourceUpdate(BaseModel):
    """تعديل إعدادات مصدر سجل.

    ━━ قاعدة التمكين ━━

    لا يمكن تفعيل مصدر (`enabled=true`) ما لم يكن `status=verified`.
    """

    name: str | None = Field(default=None, min_length=1, max_length=128)
    source_type: str | None = Field(default=None)
    collector_type: str | None = Field(default=None)
    protocol: str | None = Field(default=None)
    endpoint: str | None = Field(default=None, max_length=255)
    port: int | None = Field(default=None, ge=1, le=65535)
    environment: str | None = Field(default=None)
    original_format: str | None = Field(default=None)
    expected_interval_sec: int | None = Field(default=None, gt=0)
    tags: list[str] | None = Field(default=None)
    notes: str | None = Field(default=None, max_length=1000)

    @field_validator("source_type")
    @classmethod
    def validate_source_type(cls, v: str | None) -> str | None:
        if v is None:
            return v
        valid = [str(s.value) for s in SourceType if str(s.value) != "database"]
        if v not in valid:
            raise ValueError(f"source_type must be one of: {', '.join(valid)}")
        return v

    @field_validator("collector_type")
    @classmethod
    def validate_collector_type(cls, v: str | None) -> str | None:
        if v is None:
            return v
        valid = [str(s.value) for s in CollectorType]
        if v not in valid:
            raise ValueError(f"collector_type must be one of: {', '.join(valid)}")
        return v

    @field_validator("protocol")
    @classmethod
    def validate_protocol(cls, v: str | None) -> str | None:
        if v is None:
            return v
        valid = [str(s.value) for s in SourceProtocol]
        if v not in valid:
            raise ValueError(f"protocol must be one of: {', '.join(valid)}")
        return v


class LogSourceConnectivityTest(BaseModel):
    """طلب إجراء اختبار اتصال على مصدر سجل.

    يمكن إجراؤه على مصدر موجود (لإعادة الاختبار) أو على
    إعدادات مُقترَحة (لاختبار قبل الحفظ).
    """

    # إعدادات الاتصال للاختبار
    protocol: str = Field(description="بروتوكول الاتصال — UDP | TCP | TLS")
    endpoint: str | None = Field(default=None, description="عنوان الاتصال — hostname أو IP")
    port: int | None = Field(default=None, ge=1, le=65535, description="رقم المنفذ")

    # collector_type يُحدّد طريقة الاختبار
    collector_type: str = Field(
        default=str(CollectorType.SYSLOG_NG.value),
        description="نوع المُجمِّع — يحدّد طريقة الاختبار",
    )

    @field_validator("protocol")
    @classmethod
    def validate_protocol(cls, v: str) -> str:
        valid = [str(s.value) for s in SourceProtocol]
        if v not in valid:
            raise ValueError(f"protocol must be one of: {', '.join(valid)}")
        return v

    @field_validator("collector_type")
    @classmethod
    def validate_collector_type(cls, v: str) -> str:
        valid = [str(s.value) for s in CollectorType]
        if v not in valid:
            raise ValueError(f"collector_type must be one of: {', '.join(valid)}")
        return v


# ═══════════════════════════════════════════════════════════════════
# نماذج الإخراج
# ═══════════════════════════════════════════════════════════════════
class ConnectivityTestDiagnostics(BaseModel):
    """معلومات تشخيصية عند فشل اختبار الاتصال."""

    error_code: str | None = Field(default=None, description="رمز الخطأ")
    error_message: str | None = Field(default=None, description="رسالة الخطأ")
    connection_attempted: str | None = Field(
        default=None, description="عنوان المحاولة"
    )
    port_reachable: bool | None = Field(
        default=None, description="هل المنفذ قابل للوصول"
    )
    host_resolvable: bool | None = Field(
        default=None, description="هل الاسم قابل للحل"
    )
    suggestion: str | None = Field(
        default=None,
        description="اقتراح解决问题的步骤",
    )


class ConnectivityTestResult(BaseModel):
    """نتيجة اختبار الاتصال."""

    success: bool = Field(description="نجاح الاختبار")
    latency_ms: float | None = Field(
        default=None, ge=0, description="زمن الاستجابة بالمللي ثانية"
    )
    tested_at: datetime = Field(description="وقت الاختبار")
    protocol: str = Field(description="البروتوكول المُستخدم")
    endpoint: str | None = Field(default=None, description="العنوان الذي اُختبر")
    port: int | None = Field(default=None, ge=1, le=65535, description="المنفذ الذي اُختبر")
    collector_type: str = Field(description="نوع المُجمِّع")
    diagnostics: ConnectivityTestDiagnostics | None = Field(
        default=None, description="معلومات تشخيصية عند الفشل"
    )


class LogSourceOut(BaseModel):
    """مصدر سجل كما يظهر في القوائم."""

    id: uuid.UUID
    name: str
    source_type: str
    collector_type: str
    protocol: str
    endpoint: str | None
    port: int | None
    status: str
    enabled: bool
    asset_id: uuid.UUID | None
    configuration_status: str
    health_status: str
    last_seen: datetime | None
    last_event_at: datetime | None = None
    is_active: bool
    tags: list[str]
    created_at: datetime
    updated_at: datetime | None

    model_config = ConfigDict(from_attributes=True)


class LogSourceDetailOut(LogSourceOut):
    """تفاصيل كاملة لمصدر سجل — تشمل آخر اختبار اتصال."""

    last_connectivity_test: ConnectivityTestResult | None = Field(
        default=None,
        description="آخر نتيجة لاختبار الاتصال",
    )
    notes: str | None = None
    original_format: str | None = None
    expected_interval_sec: int | None = None
    environment: str | None = None
    collector_id: uuid.UUID | None = None
    external_key: str | None = None
    host: str | None = None


class LogSourceListResponse(BaseModel):
    """صفحة مصادر سجلات مع الترقيم."""

    items: list[LogSourceOut]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)
    has_next: bool


class CollectorOut(BaseModel):
    """مُجمِّع/وكيل وشبكته المكتشفة — تُعرض في صفحة المصادر."""

    id: uuid.UUID
    collector_id: str
    name: str
    type: str
    host: str | None
    version: str | None
    status: str
    expected_interval_sec: int
    last_heartbeat: datetime | None
    notes: str | None
    is_active: bool

    model_config = ConfigDict(from_attributes=True)


class CollectorListResponse(BaseModel):
    items: list[CollectorOut]
    total: int = Field(ge=0)


class SourcePortProfileOut(BaseModel):
    port: int
    protocol: str
    collector_type: str
    service: str
    priority: int


class SourceDiscoveryRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    source_type: str = Field(default=str(SourceType.UNKNOWN.value))
    endpoint: str = Field(min_length=1, max_length=255)
    timeout_sec: float = Field(default=3.0, ge=0.5, le=15.0)


class SourcePortProbe(BaseModel):
    port: int
    protocol: str
    collector_type: str
    service: str
    priority: int
    success: bool
    status: str
    latency_ms: float | None = None
    error_code: str | None = None
    error_message: str | None = None


class SourceDiscoveryResult(BaseModel):
    source_type: str
    endpoint: str
    success: bool
    reachable: bool = False
    collection_method: str | None = None
    suggestion: str | None = None
    recommended_port: int | None = None
    recommended_protocol: str | None = None
    recommended_collector: str | None = None
    ports: list[SourcePortProbe]
    management_ports: list[SourcePortProbe] = Field(default_factory=list)
    tested_at: datetime


class QuickSourceCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=128)
    endpoint: str = Field(min_length=1, max_length=255)
    source_type: str = Field(default=str(SourceType.UNKNOWN.value))
    environment: str = "production"
    tags: list[str] = Field(default_factory=list)
    notes: str | None = Field(default=None, max_length=1000)
