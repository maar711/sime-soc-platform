"""جدول حجر الأحداث الفاسدة (DLQ) — المرحلة 4 في خارطة التنفيذ.

━━━ ما الذي يجعل هذا الجدول في PostgreSQL لا في Elasticsearch؟ ━━━

الحدث الفاسد **حدث**، ومكانه الطبيعي `soc-quarantine-*` — وهو هناك فعلاً.
لكن هذا الجدول يحمل شيئاً آخر: **حالة المعالجة**. «هل أُعيدت معالجته؟
كم مرة فشل؟ من أصلحه ومتى؟» — أسئلة معاملاتية (Transactional) تحتاج ACID
وضمان عدم إعادة المعالجة مرتين. تُخزَّن حيث التحويلات آمنة، أي هنا.

و`UNIQUE(event_id)` هو ما يجعل إعادة المعالجة **آمنة التكرار (Idempotent)**:
طلب إعادة معالجة يُرسل مرتين لا يُنتج سجلين ولا يعالج الحدث مرتين.

━━━ لماذا `reason` بلا قيد CHECK؟ ━━━

هذا استثناء **مقصود** لقاعدة «كل قيمة من constants.py»، وسببه أن قائمة
أسباب الفشل **مفتوحة بطبيعتها**: كل قاعدة تحقّق جديدة في المرحلة 4 تضيف
سبباً. لو قيّدناها بـ CHECK، لأصبحت إضافة قاعدة تحقّق تتطلّب تهجيراً —
أي أن تصميم المخطط يعيق تطوّر منطق التحقق، وهو مقلوب.

الفرق بينها وبين `validation_status`: الثاني **ثلاث قيم مغلقة** يعرّفها
العقد (`constants.ValidationStatus`) وتظهر في التسليم للمشروعين 2 و3،
فتقييده يحمي عقداً. والأول تشخيص داخلي لا يُسلَّم.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.constants import SourceType, ValidationStatus
from app.db.base import Base, TimestampMixin
from app.db.mixins import UUIDPrimaryKey, enum_check, non_negative_check


class DlqRecord(UUIDPrimaryKey, TimestampMixin, Base):
    """حدث فاسد في الحجر — مع حالة معالجته.

    `payload` كامل لا مختصر: الغرض من الحجر أن يُعاد الحدث إلى خط الأنابيب
    بعد إصلاح القاعدة. تخزين الحقول الناقصة فقط كان سيُنتج «إعادة معالجة»
    تعيد حدثاً مشوّهاً — أسوأ من عدم إعادة المعالجة، لأنها تُنتج ثقة زائفة.

    ⚠️ **لماذا `id` مستقلّ عن `event_id`؟** لأن السؤالين مختلفان: `event_id`
    يجيب «هل هذا الحدث محجور؟» — وهو ما يحتاج قيداً فريداً لإعادة معالجة
    آمنة التكرار؛ و`id` يجيب «أي سجلّ في الطابور أعرضه؟» — وهو ما يحتاج
    مُعرّفاً ثابتاً يُشار إليه في الواجهة. لو كان `event_id` هو المفتاح،
    لتغيّر مُعرّف السجل عند إعادة معالجة الحدث من مصدر آخر أُعيد إصداره،
    ولتعذّر على المحلل الإشارة إلى سجل رآه أمس.
    """

    __tablename__ = "dlq_records"
    __table_args__ = (
        enum_check("validation_status", ValidationStatus),
        enum_check("source_type", SourceType, allow_null=True),
        non_negative_check("retry_count"),
        CheckConstraint(
            "NOT resolved OR resolved_at IS NOT NULL",
            name="resolved_requires_time",
        ),
        # ★ فهرس الطابور: `/quality/quarantine` يعرض غير المُعالَج فقط.
        # جزئي فور استقرار النظام يبقى صغيراً (المُعالَج يتراكم بلا حد)
        # بينما الطابور الفعلي يفرغ — فالاستعلام لا يتباطأ مع تراكم التاريخ.
        Index(
            "ix_dlq_records_pending",
            "created_at",
            postgresql_where=text("NOT resolved"),
        ),
        Index("ix_dlq_records_reason", "reason"),
        Index("ix_dlq_records_source_type", "source_type"),
        {
            "comment": (
                "حجر الأحداث الفاسدة — يحمل حالة المعالجة (Transactional) "
                "بينما الحدث نفسه في soc-quarantine-*. UNIQUE(event_id) يجعل "
                "إعادة المعالجة آمنة التكرار"
            )
        },
    )

    event_id: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        unique=True,
        comment="مُعرّف الحدث في فهرس الحجر — مفتاح آمن التكرار لإعادة المعالجة",
    )
    raw_ref: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
        comment="مرجع السجل الخام الأصلي — مسار أو مُعرّف مستند في soc-raw-*",
    )

    reason: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        comment="رمز سبب الفشل — قائمة مفتوحة عن قصد (راجع رأس الملف)",
    )
    message: Mapped[str | None] = mapped_column(
        Text, nullable=True, comment="تفصيل السبب للنَاس لا للآلة"
    )
    validation_status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        server_default=text(f"'{ValidationStatus.INVALID.value}'"),
    )
    source_type: Mapped[str | None] = mapped_column(
        String(32), nullable=True, comment="لتجميع أسباب الفشل بالمصدر في /quality/summary"
    )

    payload: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB, nullable=True, comment="الحدث الفاسد كاملاً — يُعاد كما هو عند الإصلاح"
    )
    schema_errors: Mapped[list[Any] | None] = mapped_column(
        JSONB,
        nullable=True,
        comment="أخطاء jsonschema: قائمة {path, message} لمطابقة المخطط",
    )

    retry_count: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    last_retry_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    resolved: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_by: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
        comment="RESTRICT: سجل من أصلح — لا يُحذف الفاعل من سجل الإصلاح",
    )
