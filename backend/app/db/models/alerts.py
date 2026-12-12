"""جداول التنبيه الأوّلي ودورة حياته — المرحلة 6 في خارطة التنفيذ.

━━━ موقع هذه الجداول من المشروع ━━━

المشروع **يُنتج** التنبيه الأوّلي ويضمن شكله الموحّد وقابليته للاستهلاك
الآلي. ما يحدث للتنبيه بعد ذلك — الربط بين المصادر، الاستنتاج، القرار —
من اختصاص المشروعين 2 و3.

فجداول هذا الملف تحفظ **حالة** التنبيه، لا تحليله. وهي «المصدر الحقيقي
للحالة» بنصّ §4.2: مستند التنبيه في Elasticsearch يبقى سجلّ ما وقع، وهذه
الجداول تحمل ما آل إليه — من رآه، ومن أغلقه، وبأي سبب.

━━━ قراران يجب الدفاع عنهما ━━━

**١. لا مفتاح أجنبي من `rule_id` إلى جدول `rules`.** هذا يبدو خطأً في
التطبيع، وهو قرار مقصود: القواعد تأتي من Wazuh، وبياناتها تُزامَن دورياً.
لو وُجد المفتاح الأجنبي، لكان أول تنبيه يصل من قاعدة لم تُزامَن بعد
**مرفوضاً** — أي أن التأخير في مزامنة بيانات وصفية يمنع تسجيل حادثة أمنية.
وهذا مقلوب: البيانات الوصفية تخدم التنبيه، لا العكس. الربط يقع عند
الاستعلام (`LEFT JOIN`)، والتنبيه يُسجَّل دائماً.

**٢. `risk_score` مخزَّن لا محسوب.** الحساب `normalized(level) ×
(criticality/5) × confidence` يعتمد على خطورة الأصل **لحظة التنبيه**. إعادة
حسابه بعد شهر — والأصل قد رُقّي إلى «حرج» — تُعطي رقماً مختلفاً عمّا رآه
المحلل وأصدر عليه قراره. تخزينه يحفظ **حقيقة القرار** لا قيمة مشتقّة،
وإعادة حسابه تجعل سجل التنبيهات يتغيّر بأثر رجعي.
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
    SmallInteger,
    String,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.constants import (
    AlertSeverity,
    AlertStatus,
    ClosureReason,
    Confidence,
    FpLabel,
)
from app.db.base import Base, CreatedAtMixin, TimestampMixin
from app.db.mixins import (
    BigIntPrimaryKey,
    enum_check,
    int_range_check,
    positive_check,
    server_default_empty_text_array,
    text_not_blank,
)


# ─── الحالات التي تعني «التنبيه ما زال مفتوحاً» ─────────────────────
# تُستخدم في الفهرسة الجزئية وفي الاستعلامات. تُبنى من التعداد لا من نص،
# فإضافة حالة جديدة هنا لا تحتاج البحث عن كل موضع ذُكرت فيه نصاً.
_OPEN_STATUSES = (
    AlertStatus.NEW.value,
    AlertStatus.ACKNOWLEDGED.value,
    AlertStatus.IN_PROGRESS.value,
)
_OPEN_STATUS_SQL = ", ".join(f"'{s}'" for s in _OPEN_STATUSES)

_CLOSED_STATUSES = (AlertStatus.CLOSED.value, AlertStatus.FALSE_POSITIVE.value)
_CLOSED_STATUS_SQL = ", ".join(f"'{s}'" for s in _CLOSED_STATUSES)


class AlertState(TimestampMixin, Base):
    """حالة التنبيه الأوّلي — «المصدر الحقيقي للحالة» (المعمارية §4.2).

    ⚠️ **لا يرث `UUIDPrimaryKey` ولماذا:** مُعرّفه `alert_id` موجود في العقد
    المُسلَّم للمشروعين 2 و3 (§11) بشكله النصّي `alert-018f...`. المفتاح هنا
    هو **قيمة العقد نفسها** لا مُعرّفاً داخلياً يعاد ربطه. لو خزّنّا UUID في
    العمود وربطناه بمُعرّف آخر في التسليم، لأمكن أن يختلف ما نسلّمه عمّا
    نخزّنه — وهو فشل عقد لا فشل تخزين.

    ⚠️ **ولا يرث `SoftDeleteMixin`:** التنبيه لا يُحذف. حالته تُعبّر عن
    نهاية دورة حياته (`closed`, `false_positive`, `suppressed`)، وإضافة
    `deleted_at` كانت ستخلق طريقة ثانية للإخفاء لا يعرفها المُدقِّق.
    """

    __tablename__ = "alerts_state"
    __table_args__ = (
        enum_check("severity", AlertSeverity),
        enum_check("status", AlertStatus),
        enum_check("close_reason", ClosureReason, allow_null=True),
        int_range_check("severity_score", 1, 15, allow_null=True),
        # risk_score غير فارغ: الصيغة تُحسب دائماً — عند غياب الأصل تُستخدم
        # خطورة متوسطة افتراضية. NULL كان يعني «رقم بلا قيمة» ويُبقي
        # الترتيب بالأولوية معطّلاً لأول تنبيه يصل.
        int_range_check("risk_score", 0, 100),
        int_range_check("rule_level", 0, 16, allow_null=True),
        positive_check("occurrence_count"),
        # ─── ثوابت دورة الحياة (آلة حالة في قاعدة البيانات) ─────────
        # هذه القيود تمنع حالة مستحيلة: تنبيه «مغلق» بلا وقت إغلاق ولا سبب.
        # قيمة القيد أنها تحوّل قاعدة عمل إلى حقيقة بنيوية — لا يمكن خرقها
        # بخطأ في طبقة الخدمة، ولا بكتابة مباشرة في قاعدة البيانات.
        CheckConstraint("last_seen >= first_seen", name="last_seen_after_first"),
        CheckConstraint(
            f"status NOT IN ({_CLOSED_STATUS_SQL}) "
            "OR (closed_at IS NOT NULL AND close_reason IS NOT NULL)",
            name="closed_requires_details",
        ),
        CheckConstraint(
            f"closed_at IS NULL OR status IN ({_CLOSED_STATUS_SQL})",
            name="close_details_only_when_closed",
        ),
        # ─── الفهارس ────────────────────────────────────────────────
        # ★ الفهرس الأهم: طابور التنبيهات المفتوحة في اللوحة.
        # جزئي (لا يحمل ما أُغلق) فيبقى صغيراً وسريعاً، ومرتَّب بـ risk_score
        # لا بـ severity: الأول رقم له سلّم حقيقي (0-100)، والثاني نصّ ترتيبه
        # الأبجدي (critical قبل low) لا ترتيبه الدلالي.
        Index(
            "ix_alerts_state_open_queue",
            "risk_score",
            "last_seen",
            postgresql_where=text(f"status IN ({_OPEN_STATUS_SQL})"),
        ),
        Index("ix_alerts_state_dedup_key", "dedup_key"),
        Index("ix_alerts_state_status_seen", "status", "last_seen"),
        Index("ix_alerts_state_severity", "severity"),
        Index("ix_alerts_state_asset_id", "asset_id", "last_seen"),
        Index("ix_alerts_state_assignee", "assignee_id", "status"),
        Index("ix_alerts_state_rule_id", "rule_id"),
        Index("ix_alerts_state_first_seen", "first_seen"),
        # GIN: يسمح بـ `tags @> ARRAY['brute_force']` بفهرس
        Index("ix_alerts_state_tags", "tags", postgresql_using="gin"),
        {
            "comment": (
                "حالة التنبيه الأوّلي — المصدر الحقيقي للحالة. "
                "المفتاح هو قيمة العقد المُسلَّم (alert_id) لا مُعرّف داخلي، "
                "ورقم risk_score مخزَّن لأنه يحفظ حقيقة القرار لحظة اتخاذه"
            )
        },
    )

    # ─── الهوية — قيمة العقد المُسلَّم ───────────────────────────────
    alert_id: Mapped[str] = mapped_column(
        String(64),
        primary_key=True,
        comment="مُعرّف التنبيه كما يُسلَّم للمشروعين 2 و3 — نصّ بنصّ",
    )
    event_id: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
        comment="مُعرّف الحدث المُشغِّل في Elasticsearch — نصّ لأن مفتاحاً أجنبياً "
        "إلى مخزن آخر لا يمكن لقاعدة البيانات أن تضمنه، فنوعه UUID لن يزيد إلا فشلاً",
    )
    related_event_ids: Mapped[list[str]] = mapped_column(
        ARRAY(Text),
        nullable=False,
        server_default=server_default_empty_text_array(),
        comment="كل الأحداث ضمن نافذة التكرار — الأدلة التي بُني عليها التنبيه",
    )

    # ─── القاعدة المُشغِّلة (بلا مفتاح أجنبي — راجع رأس الملف) ───────
    rule_id: Mapped[str] = mapped_column(String(32), nullable=False)
    rule_level: Mapped[int | None] = mapped_column(
        SmallInteger, nullable=True, comment="مستوى قاعدة Wazuh لحظة التنبيه (0-15)"
    )
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    # ─── الخطورة والأولوية ──────────────────────────────────────────
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    severity_score: Mapped[int | None] = mapped_column(SmallInteger, nullable=True)
    risk_score: Mapped[int] = mapped_column(
        SmallInteger,
        nullable=False,
        comment="clamp(normalized(level) × criticality/5 × confidence) — مخزَّن لأن "
        "إعادة حسابه لاحقاً تعطي رقماً آخر عمّا رآه المحلل",
    )
    confidence: Mapped[str | None] = mapped_column(
        String(16), nullable=True, comment="ثقة مطابقة القاعدة — تدخل في حساب risk_score"
    )

    # ─── الحالة والتكرار ────────────────────────────────────────────
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text(f"'{AlertStatus.NEW.value}'")
    )
    dedup_key: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        comment="مثال: 5710|203.0.113.44|srv-db-01|3600 — نافذة إزالة التكرار",
    )
    occurrence_count: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("1"), comment="عدد مرات الرصد في النافذة"
    )
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    # ─── الأصل ──────────────────────────────────────────────────────
    # RESTRICT لا SET NULL: الأصل يُحذف ناعماً ولا يختفي، فالقيد حارس لا
    # يُفعَّل. لكنه يمنع حذفاً فعلياً يُفقد التنبيه سياقه.
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True),
        ForeignKey("assets.id", ondelete="RESTRICT"),
        nullable=True,
        comment="NULL حتى يعرفه الإثراء — وليس شرطاً لإنشاء التنبيه",
    )

    # ─── الإسناد والإقرار ───────────────────────────────────────────
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    assigned_by: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    assigned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ack_by: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    ack_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ack_comment: Mapped[str | None] = mapped_column(Text, nullable=True)

    # ─── الإغلاق ────────────────────────────────────────────────────
    closed_by: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    close_reason: Mapped[str | None] = mapped_column(
        String(32), nullable=True, comment="مُعدَّد لا نص حر — حتى يُقاس آلياً (المرحلة 6)"
    )
    close_comment: Mapped[str | None] = mapped_column(Text, nullable=True)

    # ─── اتفاقية مستوى الخدمة ──────────────────────────────────────
    sla_due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    sla_breached: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )

    tags: Mapped[list[str]] = mapped_column(
        ARRAY(Text), nullable=False, server_default=server_default_empty_text_array()
    )


class AlertNote(BigIntPrimaryKey, CreatedAtMixin, Base):
    """تعليق محلل على تنبيه — سجل مُضاف فقط.

    لا `deleted_at` ولا `updated_at`: تعليق في ملف تحقيق أمني لا يُحرَّر.
    من أراد تصحيح ما قاله يكتب تعليقاً آخر — وهذا فرق جوهري في سجل
    يُستند إليه في المناقشة، لا تفصيل شكلي.
    """

    __tablename__ = "alert_notes"
    __table_args__ = (
        text_not_blank("body"),
        Index("ix_alert_notes_alert_created", "alert_id", "created_at"),
        Index("ix_alert_notes_user_id", "user_id"),
        {"comment": "تعليقات المحللين على التنبيهات — مُضاف فقط، لا يُحرَّر ولا يُحذف"},
    )

    alert_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("alerts_state.alert_id", ondelete="CASCADE"),
        nullable=False,
        comment="CASCADE: التعليق جزء من التنبيه — لا معنى له بدونه",
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        comment="RESTRICT: الكاتب جزء من قيمة التعليق كدليل — لا يُحذف من كتبه",
    )
    body: Mapped[str] = mapped_column(Text, nullable=False)


class FpFeedback(BigIntPrimaryKey, CreatedAtMixin, Base):
    """وسم الـ False Positive كبيانات منظّمة — القسم 4.3.

    ━━━ لماذا `features` JSONB لا أعمدة؟ ━━━

    السمات (rule_id, asset_type, source_ip, hour_of_day, occurrence_count,
    user, process, destination_port) **قائمة إنجليزية تُقرأ من اليمين**:
    تُوسَّع متى ظهرت سمة نافعة، وتُقلَّص متى ثبت عدم نفعها. تمثيلها أعمدةً
    يعني تهجيراً لكل إضافة سمة، وجدولاً نصف أعمدته فارغة.

    الاستعلام الذي نحتاجه فعلاً (`/rules/{id}/fp-rate`) يقوم على `rule_id`
    وهو عمود حقيقي مفهرس. الباقي حمولة تُقرأ كاملة حين تُقرأ — وهذا ما
    يبرّر JSONB بفهرس GIN (`jsonb_path_ops`) يخدم `features @> '{"...":...}'`
    عند الحاجة إلى بحث بالاحتواء.

    ⚠️ `label` و`confidence` عمودان لا حمولة: الأول هو هدف التحليل والثاني
    مستوى ثقة له سلّم معروف. الحمولة ما يتغيّر، والعمود ما يُستعلَم به.
    """

    __tablename__ = "fp_feedback"
    __table_args__ = (
        enum_check("label", FpLabel),
        enum_check("confidence", Confidence),
        text_not_blank("reason"),
        # ★ يخدم `GET /rules/{id}/fp-rate` مباشرةً
        Index("ix_fp_feedback_rule_created", "rule_id", "created_at"),
        Index("ix_fp_feedback_asset_id", "asset_id"),
        Index("ix_fp_feedback_analyst_id", "analyst_id"),
        Index("ix_fp_feedback_label", "label"),
        Index("ix_fp_feedback_features", "features", postgresql_using="gin",
              postgresql_ops={"features": "jsonb_path_ops"}),
        {
            "comment": (
                "وسم الـ False Positive كبيانات منظّمة (القسم 4.3) — "
                "features في JSONB لأن قائمتها تُوسَّع وتُقلَّص، وlabel عمود "
                "لأنه هدف التحليل"
            )
        },
    )

    alert_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("alerts_state.alert_id", ondelete="RESTRICT"),
        nullable=False,
        comment="RESTRICT: بيانات الوسم دليل تحليلي — لا تُفقد بحذف التنبيه",
    )
    rule_id: Mapped[str] = mapped_column(String(32), nullable=False)
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("assets.id", ondelete="RESTRICT"), nullable=True
    )
    analyst_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    label: Mapped[str] = mapped_column(String(32), nullable=False)
    confidence: Mapped[str] = mapped_column(String(16), nullable=False)
    reason: Mapped[str] = mapped_column(
        Text, nullable=False, comment="السبب الحرّ للمحلل — يُقرأ مع السمات لا بدلها"
    )
    features: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        server_default=text("'{}'::jsonb"),
        comment="سمات الحدث وقت الوسم (rule_id, source_ip, hour_of_day ...) — للتوسّع",
    )
