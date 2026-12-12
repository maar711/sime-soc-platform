"""إعدادات النظام وإعدادات التكامل — البيت الذي يطلبه Prompt 04 ولا يوجد في §4.2.

━━━ لماذا جدولان لا واحد؟ ━━━

السؤال مشروع: «إعدادات» و«تكاملات» تبدوان شيئاً واحداً. الفرق في **نوع
السؤال** المطروح على كل منهما:

    system_settings   «ما قيمة نافذة إزالة التكرار؟» — قيمة قابلة للضبط
    integrations      «هل اتصال SMTP سليم الآن؟» — نظام له صحة وحالة

الأول يُقرأ ويُكتب، والثاني يُفحص دورياً ويحمل `status` و`last_error`.
دمجهما كان سيضع `status` على إعداد «نافذة التكرار» بلا معنى، أو يجعل
فحص الصحة يمرّ على صفوف ليست أنظمة.

━━━ ولماذا لا في متغيّرات البيئة فقط؟ ━━━

لأن بعض الإعدادات يغيّرها المحلل أثناء التشغيل: سقف SLA، مدة نافذة إزالة
التكرار، أقصى عدد محاولات إعادة المعالجة. تغييرها بمتغيّر بيئة يعني إعادة
تشغيل المنصة — أي إسقاط المراقبة لتغيير رقم. وهذا مقلوب في منصة مراقبة.

**والقاعدة الفاصلة:** ما يخصّ **تشغيل العملية** (منافذ، مسارات، أسرار
اتصال) يبقى في `.env`؛ وما يخصّ **سلوك المنصة** (سياسات، حدود، عتبات)
يُضبط من هنا. الأسرار لا تدخل هذا الجدول أبداً — راجع `is_secret`.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Index,
    String,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.constants import DependencyStatus, IntegrationKind, SettingValueType
from app.db.base import Base, TimestampMixin
from app.db.mixins import (
    ActorMixin,
    UUIDPrimaryKey,
    enum_check,
    text_not_blank,
)


# ─── مطابقة نوع القيمة بنوعها الفعلي في JSONB ────────────────────────
# تُبنى من تعداد `SettingValueType` لا من نص، فإضافة نوع جديد تظهر هنا
# كخطأ تهجير لا كصف يقبل أي شيء.
def _value_type_matches_json_type() -> str:
    mapping = {
        SettingValueType.STRING.value: ("string",),
        SettingValueType.INT.value: ("number",),
        SettingValueType.FLOAT.value: ("number",),
        SettingValueType.BOOL.value: ("boolean",),
        SettingValueType.JSON.value: ("object", "array"),
    }
    parts = [
        f"(value_type = '{vtype}' AND jsonb_typeof(value) IN "
        f"({', '.join(repr(t) for t in types)}))"
        for vtype, types in mapping.items()
    ]
    return " OR ".join(parts)


class SystemSetting(TimestampMixin, ActorMixin, Base):
    """إعداد نظام قابل للضبط أثناء التشغيل.

    ⚠️ **المفتاح نصّي وهو المفتاح الأساسي** — لا UUID. الإعداد يُطلب باسمه
    دائماً (`get_setting("alerts.dedup_window_sec")`)، ووجود مُعرّف UUID
    إضافة إلى الاسم كان يعني بحثاً ثانياً للوصول إلى ما نعرفه أصلاً.

    ⚠️ **`is_secret` لا يعني «خزّن السرّ هنا».** يعني العكس تماماً: يعني
    أن `value` يحمل **اسم متغيّر البيئة** الذي يحمل السرّ، وأن الواجهة
    تُقنّع القيمة في `/system/info`. تخزين سرّ خام في جدول يجعل نسخة قاعدة
    البيانات نسخة أسرار — وهي القاعدة نفسها التي منعت كلمة سر مكتوبة في
    `docker-compose.yml`.
    """

    __tablename__ = "system_settings"
    __table_args__ = (
        enum_check("value_type", SettingValueType),
        CheckConstraint(_value_type_matches_json_type(), name="value_type_matches_json"),
        text_not_blank("key"),
        CheckConstraint(
            "key ~ '^[a-z][a-z0-9_]*(\\.[a-z0-9_]+)+$'", name="key_is_dotted"
        ),
        # القيمة مقنَّعة إن كانت إعداد سرّ — والقيد يمنع الحالتين المستحيلتين:
        # سرّ بلا اسم متغيّر، واسم متغيّر لإعداد ليس سرّاً (وهو خطأ يُنتج
        # إعداداً معطَّلاً يبدو مضبوطاً في الواجهة).
        CheckConstraint(
            "(is_secret AND secret_ref IS NOT NULL) "
            "OR (NOT is_secret AND secret_ref IS NULL)",
            name="secret_ref_matches_flag",
        ),
        Index("ix_system_settings_category", "category"),
        {
            "comment": (
                "إعدادات سلوك المنصة — تُضبط أثناء التشغيل بلا إعادة نشر. "
                "لا أسرار: is_secret يعني أن القيمة اسم متغيّر بيئة لا قيمة سرّ"
            )
        },
    )

    key: Mapped[str] = mapped_column(
        String(128),
        primary_key=True,
        comment="مفتاح منقوط: alerts.dedup_window_sec — التسمية المنقوطة تجمع الإعدادات عائلات",
    )
    # NOT NULL بقيمة افتراضية: نقدّر أن 95% من الإعدادات نصوص، والقيد
    # يمنع `value_type` فارغاً الذي كان سيُعطّل فحص المطابقة أعلاه.
    value_type: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text(f"'{SettingValueType.STRING.value}'")
    )
    value: Mapped[Any] = mapped_column(
        JSONB, nullable=False, comment="القيمة بنوعها الأصلي — لا نصّ مُسلسَل"
    )
    secret_ref: Mapped[str | None] = mapped_column(
        String(128), nullable=True, comment="اسم متغيّر البيئة — يُملأ فقط حين is_secret"
    )
    is_secret: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        server_default=text("false"),
        comment="القيمة تُقنَّع في /system/info — وهي اسم متغيّر لا سرّ",
    )
    category: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        server_default=text("'general'"),
        comment="حقل تجميع في واجهة الإدارة: alerts, quality, retention, handoff",
    )
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_editable: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        server_default=text("true"),
        comment="إعداد يُدار من الكود فقط (لا يُحرَّر من الواجهة) — يُعرض للقراءة",
    )


class Integration(UUIDPrimaryKey, TimestampMixin, ActorMixin, Base):
    """نظام خارجي متكامل — مسجَّل بحالته وآخر فحص له.

    ⚠️ **`config` لا يحمل أسراراً.** يحمل ما يلزم للاتصال: عنوان، منفذ،
    مستخدم، اسم قناة. والسرّ يُشار إليه بـ `secret_ref` (اسم متغيّر بيئة)
    لا بقيمته. والقيد على شكل `secret_ref` ليس تجميلاً: يرفض أي قيمة لا
    تبدو اسم متغيّر بيئة — فيمنع كتابة سرّ خام في العمود عن طريق الخطأ.

    و`status` وليس `is_enabled` وحدهما: نظام مُفعَّل ومعطوب (لا يستجيب)
    حالة ثالثة حقيقية، ودون عمود يُعبّر عنها يظهر النظام «مُفعَّلاً» في
    الواجهة وهو ميت — وهو بالضبط الخطأ الذي يجعل لوحة الصحة بلا قيمة.
    """

    __tablename__ = "integrations"
    __table_args__ = (
        enum_check("kind", IntegrationKind),
        enum_check("status", DependencyStatus),
        CheckConstraint(
            "secret_ref IS NULL OR secret_ref ~ '^[A-Z][A-Z0-9_]*$'",
            name="secret_ref_is_env_var_name",
        ),
        Index("ix_integrations_kind", "kind"),
        Index("ix_integrations_enabled_status", "is_enabled", "status"),
        {
            "comment": (
                "الأنظمة الخارجية المتكاملة وحالتها — config بلا أسرار، "
                "والسرّ يُشار إليه باسم متغيّر بيئة"
            )
        },
    )

    code: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        unique=True,
        comment="مُعرّف ثابت يقرأه الكود: wazuh_api, elasticsearch, smtp_default",
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    config: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        server_default=text("'{}'::jsonb"),
        comment="إعداد غير سرّي — عنوان، منفذ، مستخدم، قناة",
    )
    secret_ref: Mapped[str | None] = mapped_column(
        String(128), nullable=True, comment="اسم متغيّر بيئة يحمل السرّ — لا السرّ نفسه"
    )
    is_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("true")
    )
    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        server_default=text(f"'{DependencyStatus.NOT_CONFIGURED.value}'"),
    )
    last_check_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
