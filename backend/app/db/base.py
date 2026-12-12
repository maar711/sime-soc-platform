"""الأساس التصريحي (Declarative Base) لجداول PostgreSQL.

كل جدول في المشروع يرث من `Base`. تُستورد النماذج مجمَّعة في
`app/db/models/__init__.py` حتى تكتشفها Alembic تلقائياً في `--autogenerate`
وفي `alembic check`.

━━━ أين تُعرَّف الجداول ━━━

    app/db/models/identity.py   المستخدمون والأدوار والصلاحيات والجلسات والتدقيق
    app/db/models/assets.py     مخزون الأصول ومجموعاتها ومُعرّفاتها
    app/db/models/sources.py    المُجمِّعات ومصادر السجلات
    app/db/models/rules.py      بيانات القواعد (من Wazuh والقواعد المخصّصة)
    app/db/models/alerts.py     حالة التنبيه وتعليقاته ووسم الـ FP
    app/db/models/quality.py    حجر الأحداث الفاسدة (DLQ)
    app/db/models/handoff.py    اشتراكات التسليم للمشروعين 2 و3
    app/db/models/system.py     إعدادات النظام وإعدادات التكامل

**لماذا في `app/db/` لا في `app/modules/<domain>/`؟** لأن عقد الوحدة
المُعتمد في `app/modules/README.md` لا يتضمّن `models.py`، ولأن المفاتيح
الأجنبية تعبر المجالات (`alerts_state` ← `assets` و`users`) — فوضع النماذج
داخل الوحدات كان سيجبر وحدة على استيراد ملف داخلي من وحدة أخرى، وهو ما
تمنعه قاعدة الاعتمادية `api ──▶ modules ──▶ core`.

لإضافة جدول جديد: يُعرَّف في ملف مجاله ثم يُستورد في `app/db/models/__init__.py`
ويُولَّد له تهجير. نسيان الاستيراد يعني جدولاً لا يراه Alembic — ولهذا
`alembic check` في سكربت التحقق يفشل إن حدث ذلك.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, MetaData, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

# اتفاقيات تسمية القيود — إلزامية لتوليد تهجيرات قابلة للتراجع.
# بدونها يولّد PostgreSQL أسماء تلقائية مختلفة بين البيئات، فيفشل
# `alembic downgrade` محلياً بعد نجاحه على جهاز آخر.
NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    """الأساس المشترك لكل الجداول."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


class TimestampMixin:
    """أعمدة الزمن القياسية — تُضاف لكل جدول يحمل دلالة زمنية.

    ملاحظة مهمة: كل الأزمنة UTC. التوقيت المحلي شأن عرض، لا تخزين —
    وهذا ما يجعل ربط الأحداث من مصادر بتوقيتات مختلفة ممكناً بلا التباس.
    """

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
        comment="وقت الإنشاء (UTC) — يُضبط من قاعدة البيانات لا من التطبيق",
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
        comment="وقت آخر تعديل (UTC)",
    )


class CreatedAtMixin:
    """وقت الإنشاء وحده — **للسجلات المُضافة فقط (Append-Only)**.

    سجل التدقيق وتعليقات المحلل ووسم الـ False Positive لا تُعدَّل بعد
    كتابتها. إضافة `updated_at` إليها ليست زيادة بلا ضرر: وجود عمود يعني
    إمكانية تعديل، وإمكانية التعديل في جدول تدقيق تُبطل قيمته كدليل.

    فحذف العمود هنا **قرار تصميمي يُذكر في المناقشة**: الجدول يستحيل تعديله
    بنيوياً، لا بالاتفاق فقط.
    """

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
        comment="وقت الإضافة (UTC) — السجل مُضاف فقط ولا يُعدَّل بعد كتابته",
    )
