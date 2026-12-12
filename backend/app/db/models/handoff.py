"""اشتراكات التسليم الآلي للمشروعين 2 و3 — المرحلة 11، مخرج المشروع الأهم.

━━━ الفكرة التي يحملها هذا الجدول ━━━

«مخرج المشروع الأهم» — كما تصفه خارطة التنفيذ. والجدول صغير، لكن كل عمود
فيه يحمل قراراً:

**استقلال المستهلكين.** لكل مستهلك اشتراكه و`cursor`ه و`filters`ه. تعطُّل
المشروع 2 لا يمسّ موضع المشروع 3، ولا يُعيد عليه أحداثاً قرأها.

**الفشل لا يُخفي نفسه.** `consecutive_failures` يخدم قاطعاً (Circuit Breaker):
بعد عدد من المحاولات المتتالية يُعطَّل الاشتراك تلقائياً بدل أن يُهاجم
مستهلكاً ميتاً بلا حد. و`failures` الكلي للعرض، و`consecutive_failures`
للقرار — لولاهما لأُعيد تشغيل اشتراك فاشل مئة مرة في دقيقة.

━━━ ولا سرّ نصّي في قاعدة البيانات ━━━

`secret_hash` للتحقق من الطلبات القادمة، و`secret_ref` **مفتاح داخل خريطة
`HANDOFF_WEBHOOK_SECRETS`** للتوقيع الصادر — وهو فرق ضروري: التوقيع الصادر (HMAC) يحتاج السرّ بصورته
الخام، والتحقق القادم يحتاج هاشه فقط. تخزين السرّ خاماً في جدول يجعل نسخة
قاعدة البيانات نسخة أسرار؛ وتخزينه هاشاً فقط يعطّل التوقيع. فالعمودان
معاً هما الحل الصحيح، لا أحدهما.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Index,
    Integer,
    String,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.constants import (
    HandoffChannel,
    HandoffConsumer,
    HandoffDeliveryStatus,
    HandoffFormat,
    HandoffResource,
)
from app.db.base import Base, TimestampMixin
from app.db.mixins import (
    ActorMixin,
    SoftDeleteMixin,
    UUIDPrimaryKey,
    enum_check,
    non_negative_check,
)


class HandoffSubscription(UUIDPrimaryKey, TimestampMixin, SoftDeleteMixin, ActorMixin, Base):
    """اشتراك تسليم — عقد بيننا وبين مستهلك (المشروع 1 أو 2 أو 3).

    ⚠️ **القيد الذي يمنع إعداداً نصف مكتمل:** قناة دفع بلا `target_url`
    اشتراك معطّل لا يشتغل، ولا يظهر ذلك إلا عند أول محاولة تسليم — أي في
    وقت الحاجة إليه. القيد يمنع إنشاءه من أصله، ويسمح في المقابل بقناة
    قراءة (pull) بلا عنوان، لأنها لا تحتاج عنواناً.
    """

    __tablename__ = "handoff_subscriptions"
    __table_args__ = (
        enum_check("consumer", HandoffConsumer),
        enum_check("resource", HandoffResource),
        enum_check("channel", HandoffChannel),
        enum_check("format", HandoffFormat),
        enum_check("last_status", HandoffDeliveryStatus),
        non_negative_check("failures"),
        non_negative_check("consecutive_failures"),
        CheckConstraint(
            f"(channel = '{HandoffChannel.PULL_NDJSON.value}' AND target_url IS NULL) "
            f"OR (channel <> '{HandoffChannel.PULL_NDJSON.value}' AND target_url IS NOT NULL)",
            name="target_url_matches_channel",
        ),
        CheckConstraint(
            "disabled_at IS NULL OR consecutive_failures > 0",
            name="disabled_requires_failures",
        ),
        Index("ix_handoff_subscriptions_consumer", "consumer"),
        Index("ix_handoff_subscriptions_resource", "resource"),
        Index("ix_handoff_subscriptions_is_active", "is_active"),
        {
            "comment": (
                "اشتراكات التسليم للمشروعين 2 و3 — لكل مستهلك موضعه (cursor) "
                "وفلتره، وفشله لا يمسّ غيره. لا سرّ خام: هاش للتحقق "
                "واسم متغيّر بيئة للتوقيع"
            )
        },
    )

    name: Mapped[str] = mapped_column(
        String(128), nullable=False, unique=True, comment="اسم الاشتراك — يظهر في /admin/handoff"
    )
    consumer: Mapped[str] = mapped_column(
        String(16), nullable=False, comment="project_1 أو project_2 أو project_3 — لكل واحد اشتراكه"
    )
    resource: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        server_default=text(f"'{HandoffResource.EVENTS.value}'"),
        comment="events | alerts | raw_events — مجموعة البيانات المسلّمة",
    )
    channel: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text(f"'{HandoffChannel.PULL_NDJSON.value}'")
    )
    target_url: Mapped[str | None] = mapped_column(
        String(512),
        nullable=True,
        comment="عنوان الدفع (webhook/kafka) — NULL لقناة القراءة",
    )

    # ─── الأسرار — بشكلين لا بشكل واحد ──────────────────────────────
    secret_hash: Mapped[str] = mapped_column(
        String(128),
        nullable=False,
        comment="هاش سرّ التحقق من الطلبات القادمة — السرّ الخام لا يُخزَّن",
    )
    secret_ref: Mapped[str | None] = mapped_column(
        String(128),
        nullable=True,
        comment="مفتاح في HANDOFF_WEBHOOK_SECRETS — مرجع لا قيمة السرّ",
    )

    filters: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        server_default=text("'{}'::jsonb"),
        comment="فِلتر التسليم — خطورة، مصدر، وسوم. {} يعني كل شيء",
    )
    format: Mapped[str] = mapped_column(
        String(8),
        nullable=False,
        server_default=text(f"'{HandoffFormat.FULL.value}'"),
        comment="full = كل الحقول، core = الأساسية فقط",
    )

    # ─── الموضع (Cursor) — استقلال المستهلكين ───────────────────────
    cursor: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
        comment="آخر ما سُلِّم لهذا المستهلك — عليه يقوم عدم التكرار وعدم الفقدان",
    )
    cursor_updated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # ─── الصحة ──────────────────────────────────────────────────────
    is_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("true")
    )
    last_delivery_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_attempt_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        server_default=text(f"'{HandoffDeliveryStatus.PENDING.value}'"),
    )
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    failures: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0"), comment="إجمالي الإخفاقات — للعرض"
    )
    consecutive_failures: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        server_default=text("0"),
        comment="المتتالية — أساس قاطع الدائرة (Circuit Breaker)",
    )
    disabled_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    disabled_reason: Mapped[str | None] = mapped_column(String(128), nullable=True)
