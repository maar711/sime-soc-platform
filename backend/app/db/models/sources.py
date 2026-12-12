"""جداول المُجمِّعات ومصادر السجلات — المرحلة 10 في خارطة التنفيذ.

━━━ الفرق بين الجدولين — وهو أصل الحاجة إليهما ━━━

النموذجان يبدوان متطابقين، والفرق بينهما هو ما يمنع خلطاً يظهر لاحقاً في
لوحة صحة المصادر:

    collectors   الآلية التي جمعت (وكيل Wazuh، syslog-ng، Filebeat)
    log_sources  الأصل المنطقي الذي أُنتج السجل (جدار، خادم Windows، تطبيق)

وكيل Wazuh واحد على خادم واحد يجمع سجلات نظام التشغيل **وسجلات تطبيق** —
فهما مصدران مختلفان لهما مُجمِّع واحد. وخلطهما في جدول واحد كان سيجعل
«المصدر» يعني شيئين، فتختلط صحة الآلية بصحة المصدر المنطقي: وكيل يعمل
بصحة تامة ومصدر متوقف عن الإرسال يظهر «سليماً» — وهو أسوأ خطأ ممكن في
لوحة صحة المصادر، لأنها بالضبط اللوحة التي تُكتشف بها المصادر الصامتة.

`collectors` موجود في وثيقة المعمارية (§4.2)، و`log_sources` يطلبه Prompt 04
صراحةً («log sources, collectors») ويرتبط به `/sources/health` في §5.

━━━ UC-03: Configure Log Source ━━━

كل LogSource في UC-03 must:
- Be associated with an existing Asset (asset_id FK)
- Support collector_type: Wazuh Agent, Syslog, Filebeat/Winlogbeat
- Track configuration_status (pending/validated/invalid)
- Track health_status (active/silent/degraded/offline/unknown)
- Support connectivity testing before activation
- Cannot be activated unless connectivity test passed (status=verified)
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    SmallInteger,
    String,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.constants import (
    CollectorHealth,
    CollectorType,
    ConfigurationStatus,
    Environment,
    OriginalFormat,
    SourceProtocol,
    SourceStatus,
    SourceType,
)
from app.db.base import Base, TimestampMixin
from app.db.mixins import (
    ActorMixin,
    SoftDeleteMixin,
    UUIDPrimaryKey,
    enum_check,
    positive_check,
    server_default_empty_text_array,
)


class Collector(UUIDPrimaryKey, TimestampMixin, SoftDeleteMixin, ActorMixin, Base):
    """مُجمِّع — آلية جمع السجلات ونبضتها.

    `expected_interval_sec` هو ما يحوّل «آخر نبضة قبل ساعتين» إلى حكم:
    وكيل يُرسل كل 5 دقائق وآخر نبضة له قبل ساعتين **صامت**، وآخر يُرسل كل
    6 ساعات وحالته سليمة. بلا هذا العمود يحتاج المشغّل إلى معرفة كل مصدر
    على حدة، وهي معرفة تُفقد عند أول إجازة.
    """

    __tablename__ = "collectors"
    __table_args__ = (
        enum_check("type", CollectorType),
        enum_check("status", CollectorHealth),
        positive_check("expected_interval_sec"),
        Index("ix_collectors_status", "status"),
        # فهرس كشف الصمت: الاستعلام يبحث عن مُجمِّعات تجاوزت مهلتها
        Index("ix_collectors_last_heartbeat", "last_heartbeat"),
        {
            "comment": (
                "سجل المُجمِّعات ونبضاتها — expected_interval_sec يحوّل "
                "«آخر نبضة» إلى حكم صمت/سليمة"
            )
        },
    )

    collector_id: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        unique=True,
        comment="مُعرّف المُجمِّع في نظامه — رقم وكيل Wazuh مثلاً، لا مُعرّفنا",
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    type: Mapped[str] = mapped_column(String(32), nullable=False)
    host: Mapped[str | None] = mapped_column(String(255), nullable=True)
    version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    expected_interval_sec: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        server_default=text("300"),
        comment="الفترة المتوقَّعة بين نبضتين — أساس كشف الصمت",
    )
    last_heartbeat: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, comment="آخر نبضة وصلت — تُحدَّث من /heartbeat"
    )
    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        server_default=text(f"'{CollectorHealth.UNKNOWN.value}'"),
    )
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("true")
    )


class LogSource(UUIDPrimaryKey, TimestampMixin, SoftDeleteMixin, ActorMixin, Base):
    """مصدر سجلات — كيان منطقي، لا مكان ملف.

    ━━━ `external_key`: العمود الذي يمنع تكرار المصادر ━━━

    السؤال العملي: كيف نعرف أن مصدراً وصلنا منه سجل هو **نفس** مصدر رأيناه
    أمس؟ بمقارنة الاسم؟ اسم المُضيف وحده لا يكفي (خادم فيه Windows وتطبيق
    = مصدران)، والاسم الذي يكتبه الإنسان يتغيّر بتغيّر من كتبه.

    فلكل مصدر مفتاح خارجي مستقرّ يشتقّه الاقتناص من الحدث نفسه: رقم وكيل
    Wazuh، عنوان نظير syslog، مسار الملف الذي يقرأه Filebeat. عليه يقوم
    التسجيل التلقائي للمصادر — وقيده الجزئي الفريد يمنع إنشاء مصدرين لنفس
    المنشأ عند كل إعادة تشغيل.

    `is_active = false` مقابل الحذف الناعم: مصدر مُعطَّل هو قرار تشغيلي
    («أوقفنا استقباله مؤقتاً») يُستعاد بضغطة؛ والمحذوف ناعماً خرج من
    المخزون. الخلط بينهما يجعل استعادة مصدر عملية تدقيق بدل عملية إعداد.

    ━━━ UC-03: Configure Log Source ━━━

    كل LogSource must be associated with an Asset. The workflow is:
    1. Administrator selects Asset
    2. Selects collection type (Wazuh Agent, Syslog, Filebeat/Winlogbeat)
    3. Enters endpoint/protocol/port
    4. Validates configuration
    5. Performs connectivity test
    6. If successful → status becomes 'verified', can be activated
    7. If failed → status becomes 'failed', diagnostic info shown
    8. A source that is not verified (status=unverified) CANNOT be activated
    """

    __tablename__ = "log_sources"
    __table_args__ = (
        enum_check("source_type", SourceType),
        enum_check("collector_type", CollectorType),
        enum_check("protocol", SourceProtocol),
        enum_check("status", SourceStatus),
        enum_check("configuration_status", ConfigurationStatus),
        enum_check("health_status", CollectorHealth),
        enum_check("original_format", OriginalFormat),
        enum_check("environment", Environment),
        positive_check("expected_interval_sec"),
        Index(
            "uq_log_sources_name_active",
            "name",
            unique=True,
            postgresql_where=text("deleted_at IS NULL"),
        ),
        Index(
            "uq_log_sources_external_key",
            "external_key",
            unique=True,
            postgresql_where=text("external_key IS NOT NULL"),
        ),
        Index("ix_log_sources_collector_id", "collector_id"),
        Index("ix_log_sources_asset_id", "asset_id"),
        Index("ix_log_sources_source_type", "source_type"),
        Index("ix_log_sources_status", "status"),
        Index("ix_log_sources_enabled", "enabled"),
        Index("ix_log_sources_is_active", "is_active"),
        Index("ix_log_sources_last_event_at", "last_event_at"),
        Index("ix_log_sources_last_seen", "last_seen"),
        {
            "comment": (
                "مصادر السجلات — UC-03. يجب أن ترتبط بأصل موجود. "
                "لا يمكن تفعيل مصدر لم يجتز اختبار الاتصال (status != verified)"
            )
        },
    )

    name: Mapped[str] = mapped_column(String(128), nullable=False)
    source_type: Mapped[str] = mapped_column(
        String(32), nullable=False, comment="إحدى عائلات المصادر الثمانية المطلوبة"
    )

    # ─── UC-03: الربط بالأصل ────────────────────────────────────────
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True),
        ForeignKey("assets.id", ondelete="RESTRICT"),
        nullable=True,
        comment="الأصل المرتبط — RESTRICT يمنع حذف أصل له مصادر مسجّلة",
    )

    # ─── UC-03: نوع المُجمِّع ────────────────────────────────────────
    collector_type: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        server_default=text(f"'{CollectorType.SYSLOG_NG.value}'"),
        comment="WAZUH_AGENT | SYSLOG_NG | FILEBEAT | WINLOGBEAT",
    )

    # ─── UC-03: إعدادات الاتصال ─────────────────────────────────────
    protocol: Mapped[str] = mapped_column(
        String(8),
        nullable=False,
        server_default=text(f"'{SourceProtocol.UDP.value}'"),
        comment="UDP | TCP | TLS",
    )
    endpoint: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
        comment="عنوان الاتصال — hostname أو IP للمصدر",
    )
    port: Mapped[int | None] = mapped_column(
        SmallInteger,
        nullable=True,
        comment="منفذ الاتصال — NULL يعني المنفذ الافتراضي للنوع",
    )

    # ─── UC-03: حالة المصدر ──────────────────────────────────────────
    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        server_default=text(f"'{SourceStatus.UNVERIFIED.value}'"),
        comment=(
            "unverified=لم يُختبر بعد، verified=اجتاز الاختبار، "
            "failed=فشل الاختبار، active=مفعّل، disabled=معطَّل"
        ),
    )
    enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        server_default=text("false"),
        comment="مفعّل/معطَّل — لا يُستقبل منه سجل ما لم يكن enabled AND status=active",
    )
    last_seen: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        comment="آخر مرة وصل منها حدث من هذا المصدر",
    )

    # ─── UC-03: حالات التحقق ─────────────────────────────────────────
    configuration_status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        server_default=text(f"'{ConfigurationStatus.PENDING.value}'"),
        comment="pending=لم يُتحقّق، validated=نجح، invalid=فشل التحقق الشكلي",
    )
    health_status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        server_default=text(f"'{CollectorHealth.UNKNOWN.value}'"),
        comment="active | silent | degraded | offline | unknown",
    )

    # ─── الحقول الموجودة ─────────────────────────────────────────────
    collector_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True),
        ForeignKey("collectors.id", ondelete="RESTRICT"),
        nullable=True,
        comment="RESTRICT: لا يُحذف مُجمِّع ما دام مصدر مسجَّل عليه — وNULL لمصدر بلا وكيل",
    )
    external_key: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
        comment="مفتاح مستقرّ للمنشأ (معرّف الوكيل/عنوان النظير/مسار الملف) — أساس التسجيل التلقائي",
    )
    host: Mapped[str | None] = mapped_column(String(255), nullable=True)
    original_format: Mapped[str] = mapped_column(
        String(32), nullable=False, comment="صيغة السجل كما وصلت — تحدّد المُفكِّك"
    )
    parser_ref: Mapped[str | None] = mapped_column(
        String(128),
        nullable=True,
        comment="المُفكِّك أو المُطبِّع المكلَّف بهذا المصدر — اسم ملف أو مُعرّف مُفكِّك",
    )
    environment: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text(f"'{Environment.PRODUCTION.value}'")
    )
    expected_interval_sec: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
        comment="فترة متوقَّعة خاصة بالمصدر — تتقدّم على فترة المُجمِّع عند وجودها",
    )
    is_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("true")
    )
    tags: Mapped[list[str]] = mapped_column(
        ARRAY(Text), nullable=False, server_default=server_default_empty_text_array()
    )
    last_event_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        comment="آخر حدث وصل من هذا المصدر — أساس كشف الصمت في /sources/health",
    )
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
