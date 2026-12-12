"""المكوّنات المشتركة بين الجداول: المفاتيح، الحذف الناعم، حقول التدقيق، والقيود.

━━━ قاعدتان تحكمان هذا الملف ━━━

**١. كل قيد في قاعدة البيانات يُبنى من `core/constants.py` لا من نصّ حرّ.**
هذا هو تطبيق قاعدة «لا تُكتب القيم نصاً في أي ملف آخر» على مستوى المخطط:
لو كُتبت قائمة القيم في تهجير يدوياً، لأصبح لدينا مصدرا حقيقة — يتغيّر أحدهما
ويبقى الآخر، فتقبل قاعدة البيانات قيمة لا يعرفها الكود. الدالة
`enum_check()` تُغلق هذا الباب، واختبار الانحراف في
`tests/integration/test_db_contract.py` يكشف أي تباعد يظهر لاحقاً.

**٢. الحذف الناعم ليس خياراً عاماً — يُطبَّق بقرار لكل جدول.**
لا يرث جدول `SoftDeleteMixin` إلا إن كان له معنى أن «يختفي من الواجهة» مع
بقاء مرجعيته سليمة. جدول التدقيق لا يُحذف أصلاً، وجدول التنبيهات تُعبّر حالته
عن دورة حياته — فإضافة `deleted_at` إليهما كانت ستخلق مساراً ثانياً للحقيقة.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, Identity, text
from sqlalchemy.dialects.postgresql import UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.ids import uuid7


# ═══════════════════════════════════════════════════════════════════
# المفاتيح الأساسية — استراتيجية مختلطة بقرار
# ═══════════════════════════════════════════════════════════════════
class UUIDPrimaryKey:
    """مفتاح أساسي UUIDv7 — **للكيانات التي تُعرض في الـ API**.

    السبب مزدوج: (١) المُعرّف يظهر في مسار (`/assets/{id}`) فلو كان رقماً
    متسلسلاً لكشف حجم المخزون ولأمكن تعداد الأصول بتخمين بسيط؛ (٢) لا
    يحتاج رحلة إلى قاعدة البيانات لقراءة القيمة، فيصلح للتوليد قبل الإدراج.
    """

    id: Mapped[Any] = mapped_column(
        PgUUID(as_uuid=True),
        primary_key=True,
        default=uuid7,
        comment="مُعرّف UUIDv7 — مُرتَّب زمنياً ومحليّ في الفهرس، وغير قابل للتخمين",
    )


class BigIntPrimaryKey:
    """مفتاح أساسي رقمي — **للسجلات الداخلية عالية الحجم**.

    جدول التدقيق وسجل الدخول وحجر الأحداث تنمو بلا سقف ولا تُشارَك مُعرّفاتها
    خارجياً: لا أحد يطلب `/audit/actions/84921`. فالرقم المتسلسل أخصر (8 بايت
    مقابل 16)، وترتيبه الطبيعي هو نفسه ترتيبه الزمني — فلا حاجة إلى UUIDv7
    ولا إلى فهرس إضافي عليه.
    """

    id: Mapped[int] = mapped_column(
        BigInteger,
        Identity(always=True),
        primary_key=True,
        comment="مُعرّف رقمي داخلي — لا يُعرض في الـ API ولا يُشارَك بين الأنظمة",
    )


# ═══════════════════════════════════════════════════════════════════
# الحذف الناعم
# ═══════════════════════════════════════════════════════════════════
class SoftDeleteMixin:
    """حذف ناعم: الصف يبقى، ويختفي من كل استعلام واجهة.

    لماذا لا حذف فعلي؟ لأن هذه الصفوف مرجعٌ لسجلات أخرى: أصل حُذف نهائياً
    يترك تنبيهات بلا سياق، ومُجمِّع حُذف يمحو سجل من جمع ماذا. والحذف الفعلي
    يُفقد القدرة على الإجابة عن سؤال «من حذف ماذا» في المناقشة.

    ⚠️ **قاعدة ملزمة على أي استعلام:** يجب أن يحمل
    `WHERE deleted_at IS NULL` — وإلا عادت الصفوف المحذوفة إلى الواجهة.

    ⚠️ **وتعارض مع القيود الفريدة:** عمود فريد عادي يمنع إعادة استخدام
    الاسم بعد الحذف الناعم. الحل المُطبَّق هنا: **فهارس فريدة جزئية**
    (`UNIQUE (...) WHERE deleted_at IS NULL`) — فيتحرّر الاسم للمستخدم
    الجديد، ويبقى السجل القديم قابلاً للقراءة.
    """

    deleted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
        comment=(
            "حذف ناعم — NULL يعني سجلاً حياً. الحذف الفعلي ممنوع لأن الصف "
            "مرجعٌ لسجلات تدقيق وتنبيهات"
        ),
    )

    @property
    def is_deleted(self) -> bool:
        return self.deleted_at is not None


# ═══════════════════════════════════════════════════════════════════
# حقول التدقيق — من أنشأ ومن عدّل
# ═══════════════════════════════════════════════════════════════════
class ActorMixin:
    """من أنشأ الصف ومن عدّله آخر مرة.

    مكمّلة لـ `audit_log` لا بديل عنها: التدقيق العام يحفظ **ما تغيّر**،
    وهذان العمودان يحفظان **من يملك الصف الآن** بلا مسح سجل التدقيق.

    المفتاح الأجنبي بـ `RESTRICT` لا `CASCADE` ولا `SET NULL`: الصف يمنع
    حذف المستخدم الذي أنشأه. وبما أن المستخدمين يُحذفون ناعماً، فهذا القيد
    **حارس لا يُفعَّل عملياً** — لكنه يجعل الحذف الفعلي مستحيلاً عن طريق
    الخطأ، وهو ما نريد في جدول يدخل في المناقشة كدليل تدقيق.

    ملاحظة: أول `SuperAdmin` يُنشأ بـ `created_by = NULL` — لا سلف موجود.
    """

    created_by: Mapped[Any] = mapped_column(
        PgUUID(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
        comment="من أنشأ الصف — NULL للأول ومن أنشأه النظام",
    )
    updated_by: Mapped[Any] = mapped_column(
        PgUUID(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
        comment="من عدّل الصف آخر مرة",
    )


# ═══════════════════════════════════════════════════════════════════
# بناء القيود من المفردات
# ═══════════════════════════════════════════════════════════════════
def enum_values(enum_cls: type[Enum]) -> tuple[str, ...]:
    """قيم تعداد كنصوص — بالترتيب المُعلن في `constants.py`.

    الترتيب مقصود: يجعل نصّ القيد المُولَّد **ثابتاً** بين البيئات، فتتطابق
    بصمة التهجير ولا يظهر اختلاف وهمي عند المقارنة.
    """
    return tuple(str(member.value) for member in enum_cls)


def sql_string_list(enum_cls: type[Enum]) -> str:
    """قائمة القيم مُهيّأة لـ SQL: `'a', 'b', 'c'`.

    القيم تأتي من تعدادات بايثون مُعلنة في المستودع — لا من مدخل مستخدم —
    فلا يوجد مسار لحقن SQL هنا. ومع ذلك نبقي الدالة مركّزة في مكان واحد
    حتى لا تُبنى قائمة قيمة يدوياً في أي جدول.
    """
    return ", ".join(f"'{value}'" for value in enum_values(enum_cls))


def enum_check(
    column: str,
    enum_cls: type[Enum],
    name: str | None = None,
    allow_null: bool = False,
) -> CheckConstraint:
    """قيد `CHECK` يقيّد عموداً بقيم تعداد من `constants.py`.

    يُستبدل القيد عند إضافة قيمة، في تهجير جديد — وهذا مقصود ومسجَّل في
    `database/SCHEMA.md`. القيد **ليس** مصدر الحقيقة: هو تجميد للعقد بتاريخ
    التهجير، والمصدر الحقيقي يبقى `constants.py`.

    `allow_null=True` تُضيف `OR ... IS NULL` — للحقول الاختيارية التي يعني
    غيابها «لا قيد» (مثل `close_reason` لتنبيه لم يُغلق).
    """
    condition = f"{column} IN ({sql_string_list(enum_cls)})"
    if allow_null:
        condition = f"{column} IS NULL OR {condition}"
    return CheckConstraint(condition, name=name or column)


def int_range_check(
    column: str,
    low: int,
    high: int,
    name: str | None = None,
    allow_null: bool = False,
) -> CheckConstraint:
    """قيد مدى رقمي — لسلالم مقيَّدة مثل `criticality` (1–5) و`risk_score` (0–100)."""
    condition = f"{column} BETWEEN {low} AND {high}"
    if allow_null:
        condition = f"{column} IS NULL OR {condition}"
    return CheckConstraint(condition, name=name or column)


def non_negative_check(column: str, name: str | None = None) -> CheckConstraint:
    """قيد `>= 0` — للعدّادات (`failed_attempts`, `failures`, `retry_count`).

    عدّاد سالب يعني خطأ منطق لا خطأ بيانات، والقيد يجعله يفشل عند مصدره
    بدل أن يظهر لاحقاً كرقم غريب في تقرير.
    """
    return CheckConstraint(f"{column} >= 0", name=name or column)


def positive_check(column: str, name: str | None = None) -> CheckConstraint:
    """قيد `> 0` — للمدد والحدود التي لا معنى للصفر فيها."""
    return CheckConstraint(f"{column} > 0", name=name or column)


def text_not_blank(column: str, name: str | None = None) -> CheckConstraint:
    """قيد يرفض النص الفارغ أو المسافات البيضاء فقط.

    فرق حقيقي: `NOT NULL` يقبل `'   '`، وحقل سبب إغلاق فيه مسافات يمرّ
    كأنه موجود بينما هو غائب فعلاً.
    """
    return CheckConstraint(f"length(btrim({column})) > 0", name=name or column)


def empty_text_array_check(column: str, name: str | None = None) -> CheckConstraint:
    """قيد يمنع مصفوفة نصية فارغة — لـ `api_keys.scopes` التي لا معنى لمفتاح بلا صلاحية.

    القيمة الافتراضية للمصفوفات `'{}'`، وهذا القيد يفصل «لم تُملأ بعد» عن
    «مُعلَن أنها فارغة»: الأخيرة خطأ إعداد لا حالة مؤقتة.
    """
    return CheckConstraint(f"cardinality({column}) > 0", name=name or column)


# ─── دوال مساعدة للقيم الافتراضية على مستوى الخادم ──────────────────
def server_default_empty_jsonb() -> Any:
    """`'{}'::jsonb` — قيمة افتراضية لحقول الإعدادات المُهيّأة."""
    return text("'{}'::jsonb")


def server_default_empty_text_array() -> Any:
    """`'{}'::text[]` — قيمة افتراضية لحقول التصنيف (`tags`, `groups`)."""
    return text("'{}'::text[]")
