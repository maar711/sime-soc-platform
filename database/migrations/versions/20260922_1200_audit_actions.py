"""التهجير الثالث — أحداث التدقيق الجديدة.

Revision ID: 0003_audit_actions
Revises: 0002_assets_alerts_ops
Create Date: 2026-09-22

━━━ لماذا تهجير كامل لقيمة تعداد واحدة؟ ━━━

لأن `ck_audit_log_action` في التهجير الأول جمّد 11 قيمة، وأحداث المصادقة
التي يطلبها Prompt 06 (تغيير كلمة السر، تفعيل الحساب، تعطيله) ليست منها.
والقيد **ليس** وثيقة: هو ما ترفض به قاعدة البيانات كتابة الفعل الجديد —
فإضافة القيم في `constants.py` وحدها كانت ستُنتج خطأ `CheckViolation`
عند أول تغيير كلمة سر حقيقي، لا عند الإقلاع ولا في أي اختبار وحدات.

وهذا هو الفرق العملي بين «القيود مُجمَّدة» و«القيود مُهمَلة»: التجميد يعني
أن تغيير العقد يقتضي تهجيراً صريحاً يُراجَع، لا أن القيد يتخلّف عن الكود
بصمت. وهذا التهجير هو ذلك المراجَع.

━━━ استثناء التجميد النصّي — كما في التهجيرين السابقين ━━━

القيم أدناه **مكتوبة نصاً لا مستوردة** من `constants.py`، لنفس السبب
الموثَّق في رأس `0002`: التهجير وثيقة تاريخية. استيراد `AuditAction` كان
سيجعل هذا الملف يُنشئ قيداً مختلفاً بعد سنة إن أُضيفت قيمة رابعة — فيتوقف
التهجير عن إعادة إنتاج نفس المخطط.

⚠️ **`alembic check` لا يقارن قيود `CHECK`** — فهو لا يكشف تباعد هذه القائمة
عن `constants.AuditAction`. الرقابة الوحيدة هي
`tests/integration/test_db_contract.py`، وهو **معلَّق** حتى يعمل PostgreSQL.
أي أن التباعد الحالي محروس بنيوياً لا مُثبَتاً تشغيلياً — وهذا مذكور صراحةً
في تقرير المرحلة لا مخفيّاً.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0003_audit_actions"
down_revision: str | None = "0002_assets_alerts_ops"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "audit_log"
_CONSTRAINT = "ck_audit_log_action"

# ─── الحالة قبل هذا التهجير — 11 قيمة (منقولة من 0001 حرفياً) ────────
# لا تُعدَّل ولا تُحسَّن: هي ما يجب أن يعود إليه `downgrade` بالضبط،
# وأي «تحسين» فيها يجعل التراجع يُنتج قيداً لم يوجد في أي بيئة قط.
_ACTIONS_BEFORE = (
    "'create', 'update', 'delete', 'login', 'logout', 'export', "
    "'acknowledge', 'assign', 'close', 'reprocess', 'handoff_deliver'"
)

# ─── الحالة بعد هذا التهجير — 14 قيمة ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
_ACTIONS_AFTER = (
    "'create', 'update', 'delete', 'login', 'logout', "
    "'password_change', 'account_activated', 'account_deactivated', "
    "'export', 'acknowledge', 'assign', 'close', 'reprocess', 'handoff_deliver'"
)


def upgrade() -> None:
    """يستبدل القيد بالنسخة الموسَّعة — إسقاط وإنشاء، بلا مساس بالبيانات.

    لا يوجد تحويل بيانات هنا: كل الصفوف الموجودة تحمل إحدى القيم الإحدى
    عشرة القديمة، وهي محتواة في الجديدة. فالإسقاط وإعادة الإنشاء يتحقّقان
    على الجدول القائم بلا صفّ واحد يُعاد كتابته.

    ⚠️ `drop_constraint` مع `type_="check"` إلزامي: بلا تحديد النوع يبحث
    PostgreSQL عن قيد فريد أو مفتاح أجنبي بهذا الاسم ويفشل — والرسالة
    ("constraint does not exist") تُوهم بأن القيد غير موجود بينما هو موجود.
    """
    op.drop_constraint(_CONSTRAINT, _TABLE, type_="check")
    op.create_check_constraint(_CONSTRAINT, _TABLE, f"action IN ({_ACTIONS_AFTER})")


def downgrade() -> None:
    """يعيد القيد إلى 11 قيمة.

    ⚠️ **يفشل هذا التراجع إن كان الجدول يحمل صفاً بفعل من الأفعال الثلاثة
    الجديدة.** وهذا سلوك مقصود لا نقص: البديل الوحيد لجعل التراجع ينجح هو
    حذف صفوف التدقيق التي تحملها — أي محو دليل على عملية وقعت فعلاً كي يمرّ
    أمر إداري. وسجل تدقيق يُمحى منه ما يعطّل الترقية ليس سجل تدقيق.

    فالتراجع ممكن قبل تشغيل المنصة (وهو الحالة الواقعية)، ومتوقّف بعد
    تشغيلها — ويجب أن يكون كذلك.
    """
    op.drop_constraint(_CONSTRAINT, _TABLE, type_="check")
    op.create_check_constraint(_CONSTRAINT, _TABLE, f"action IN ({_ACTIONS_BEFORE})")
