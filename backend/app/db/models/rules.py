"""بيانات القواعد — مزامنة من Wazuh مع تعديلات محلية.

━━━ لماذا جدول قواعد في PostgreSQL أصلاً؟ ━━━

القواعد تعيش في Wazuh كملاك XML، ولا تحتاج نسخة. لكن ثلاثة أشياء لا مكان
لها في Wazuh:

١. **`is_enabled` و`severity_override`** — قرار المحلل بتعطيل قاعدة مزعجة أو
   خفض خطورتها. تعديل ملف XML في Wazuh يعني فقدان القرار عند أول تحديث
   للقواعد؛ تخزينه هنا يعني أنه **قرار مُسجَّل** يبقى.

٢. **`/rules/{id}/fp-rate`** (§5) — يقرأ من قاعدتنا: يربط صف القاعدة بسجلات
   `fp_feedback` لحساب معدّل الإيجابيات الكاذبة. Wazuh لا يعرف شيئاً عن
   تنبيهاتنا المغلقة.

٣. **البحث والعرض** — `/rules?level=12&group=authentication` استعلام SQL
   بسيط، مقابل قراءة ملفات XML وتفكيكها عند كل طلب.

⚠️ **والجدول لا يحكم**: لا مفتاح أجنبي من `alerts_state` إليه. القاعدة
التي وصل منها تنبيه قد لا تكون مُزامَنة بعد — والتنبيه يُسجَّل دائماً.

⚠️ **`rule_id` مفتاح نصّي لا UUID** — مُعرّف Wazuh نفسه (`5710`، `100201`).
اختراع مُعرّف خاص بنا كان سيضيف جدول ربط بين مُعرّفنا ومُعرّفه، بلا أن
يضيف أي قيمة: الاثنان يشيران إلى نفس القاعدة، والقاعدة تأتي من Wazuh.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Index,
    SmallInteger,
    String,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Mapped, mapped_column

from app.core.constants import AlertSeverity, RuleSource
from app.db.base import Base, TimestampMixin
from app.db.mixins import enum_check, int_range_check, server_default_empty_text_array


class Rule(TimestampMixin, Base):
    """قاعدة كشف — بيانات وصفية من Wazuh + تعديلات محلية.

    المستويان هنا: `level` ما تقوله القاعدة (تُحدَّث بالمزامنة)، و
    `severity_override` ما قرّره محلل (لا تلمسه المزامنة). الفصل بينهما
    مقصود: لو كانت المزامنة تكتب في `level` وتُعيده إلى قيمته، لضاع
    قرار المحلل بصمت في أول تشغيل دوري.
    """

    __tablename__ = "rules"
    __table_args__ = (
        enum_check("severity_override", AlertSeverity, allow_null=True),
        # مستوى Wazuh من 0 إلى 15، والحد الأعلى 16 للقواعد المخصّصة التي
        # قد تستخدم مدى أوسع قليلاً. القيد يمنع رقماً سالباً أو فلكياً
        # ينتج من خطأ تفكيك لا من قاعدة حقيقية.
        int_range_check("level", 0, 16),
        enum_check("source", RuleSource),
        Index("ix_rules_level", "level"),
        Index("ix_rules_is_enabled", "is_enabled"),
        Index("ix_rules_groups", "groups", postgresql_using="gin"),
        Index("ix_rules_mitre_techniques", "mitre_techniques", postgresql_using="gin"),
        {
            "comment": (
                "بيانات القواعد من Wazuh + تعديلات محلل محلية. "
                "لا مفتاح أجنبي من التنبيهات إلى هنا عن قصد: تأخّر المزامنة "
                "يجب ألا يمنع تسجيل حادثة أمنية"
            )
        },
    )

    rule_id: Mapped[str] = mapped_column(
        String(32), primary_key=True, comment="مُعرّف القاعدة في Wazuh — 5710، 100201"
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    level: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, comment="مستوى Wazuh الخام (0-15) — تُحدِّثه المزامنة"
    )
    groups: Mapped[list[str]] = mapped_column(
        ARRAY(Text), nullable=False, server_default=server_default_empty_text_array()
    )
    mitre_tactics: Mapped[list[str]] = mapped_column(
        ARRAY(Text), nullable=False, server_default=server_default_empty_text_array()
    )
    mitre_techniques: Mapped[list[str]] = mapped_column(
        ARRAY(Text), nullable=False, server_default=server_default_empty_text_array()
    )
    decoder: Mapped[str | None] = mapped_column(String(64), nullable=True)
    filename: Mapped[str | None] = mapped_column(
        String(255), nullable=True, comment="ملف القواعد المصدر — rules/ يُثبَّت في Wazuh"
    )
    source: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        server_default=text(f"'{RuleSource.WAZUH.value}'"),
        comment="wazuh = من مجموعة القواعد الرسمية، custom = من rules/ الخاصة بنا",
    )

    # ─── تعديلات محلية لا تلمسها المزامنة ───────────────────────────
    is_enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        server_default=text("true"),
        comment="تعطيل قاعدة مزعجة — قرار محلل يبقى بعد المزامنة",
    )
    severity_override: Mapped[str | None] = mapped_column(
        String(16),
        nullable=True,
        comment="خطورة بديلة يقرّرها المحلل — NULL يعني استخدام level الخام",
    )
    last_synced_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=text("now()"),
        comment="آخر مزامنة من Wazuh — يكشف انقطاع المزامنة",
    )
