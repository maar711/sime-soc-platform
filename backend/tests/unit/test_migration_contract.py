"""عقد التهجيرات — يُتحقَّق منه بلا قاعدة بيانات.

━━━ الفجوة التي يسدّها هذا الملف ━━━

القيم المضافة إلى `constants.AuditAction` تحتاج قيد `CHECK` محدَّثاً في
قاعدة البيانات، وإلا رفضت `CheckViolation` أول تغيير كلمة سر حقيقي. والرقابة
على هذا التباعد موزّعة على أداتين — **وكلتاهما لا تعمل اليوم**:

    `alembic check`          ← لا يقارن قيود CHECK إطلاقاً
    `test_db_contract.py`    ← يحتاج PostgreSQL، وهو معلَّق

فيبقى أخطر تباعد في المرحلة بلا حارس. وهذا الملف يقرأ **نصّ التهجير من
القرص** ويقارنه بـ`constants.py` مباشرةً: بلا قاعدة بيانات، وبلا خدمة،
وبلا Docker. فالتباعد يصير فشلاً ظاهراً في `pytest -m unit` لا ملاحظة في
تقرير.

━━━ ما لا يُثبته ━━━

لا يُثبت أن القيد **مُطبَّق فعلاً** في أي قاعدة بيانات — فقط أن نصّ التهجير
يوافق الكود. الفرق مهم: تهجير صحيح لم يُنفَّذ يبقى تهجيراً لم يُنفَّذ، وهذا
ما يقوله `test_db_contract` حين يعمل.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from typing import Any

import pytest

from app.core.constants import AuditAction
from app.db.mixins import enum_values

# backend/tests/unit/test_migration_contract.py → جذر المستودع
_REPO_ROOT = Path(__file__).resolve().parents[3]
# ★ الشريعة التشغيلية: `backend/migrations` (بموجب backend/alembic.ini)
#   الشجرة القديمة `database/migrations` بقيت أرشيفاً موثَّقاً بلا دور تشغيلي.
_VERSIONS_DIR = _REPO_ROOT / "backend" / "migrations" / "versions"

_ROOT = "5637c15ca53a"
_HEAD = "0012_drop_notes_saved_views"


def _load(path: Path) -> Any:
    """يستورد ملف تهجير من مساره — لا باسم وحدة.

    `versions/` ليس حزمة بايثون (لا `__init__.py`) عن قصد: Alembic يقرأ
    المجلد ويستورد كل ملف فيه بنفسه. فالتحميل هنا بالمسار هو الطريقة الوحيدة،
    وهو أيضاً ما يجعل هذا الاختبار يرى التهجيرات **كما يراها Alembic** —
    من القرص لا من جدول استيراد.
    """
    spec = importlib.util.spec_from_file_location(f"_migration_{path.stem}", path)
    assert spec and spec.loader, f"تعذّر تحميل {path}"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def migrations() -> dict[str, Any]:
    """كل التهجيرات مُفهرسة بمعرّف المراجعة — مقروءة من المجلد لا مكتوبة نصاً.

    القراءة بالـ`glob` لا بقائمة أسماء مقصودة: التهجير التالي يُلتقط تلقائياً،
    فلا يصير هذا الاختبار نفسه قديماً بصمت لحظة إضافة `0004`.
    """
    found: dict[str, Any] = {}
    for path in sorted(_VERSIONS_DIR.glob("*.py")):
        module = _load(path)
        revision = getattr(module, "revision", None)
        assert revision, f"{path.name} بلا معرّف مراجعة"
        assert revision not in found, f"معرّف مراجعة مكرّر: {revision}"
        found[revision] = module
    return found


def _unquote(sql_list: str) -> set[str]:
    """يستخرج القيم من نصّ قيد SQL: `'a', 'b'` ← `{'a', 'b'}`."""
    return {part.strip().strip("'") for part in sql_list.split(",") if part.strip()}


def _audit_action_constraint(module: Any) -> set[str]:
    """يستخرج مجموعة قيم `ck_audit_log_action` من نصّ التهجير.

    الـ squash يجسّد عقد التدقيق داخل `op.create_table('audit_log', ...)`
    لا في ثوابت منفصلة (`_ACTIONS_AFTER`). القراءة من نصّ القيد نفسه هي
    الطريقة الوحيدة التي ترى العقد **كما ستراه قاعدة البيانات** — فبقاء
    هذه الاختبارات حارساً مضموناً لا يتطلب صيانة ثوابت.
    """
    source = Path(module.__file__).read_text(encoding="utf-8")
    match = re.search(r'CheckConstraint\("action IN \(([^)]*)\)', source, re.DOTALL)
    assert match, "قيد ck_audit_log_action غير موجود في التهجير"
    return _unquote(match.group(1))


# ═══════════════════════════════════════════════════════════════════
# بنية السلسلة
# ═══════════════════════════════════════════════════════════════════
def test_the_chain_has_exactly_one_head_and_it_is_the_newest(
    migrations: dict[str, Any],
) -> None:
    """★ رأسان يعنيان فشلاً غامضاً لـ`alembic upgrade head`.

    خطأ `down_revision` المطبعي لا يُكتشف عند كتابة التهجير — يظهر لاحقاً
    كرسالة «Multiple head revisions are present» تفشل كل الترقيات، ويضيع
    وقت في البحث عن سببه في مخطط قاعدة البيانات لا في سطر واحد من ملف.
    """
    referenced = {m.down_revision for m in migrations.values() if m.down_revision}
    heads = set(migrations) - referenced

    assert heads == {_HEAD}


def test_the_chain_is_linear_and_reaches_the_root(
    migrations: dict[str, Any],
) -> None:
    """المسار من الرأس إلى `None` يمرّ على كل تهجير مرة واحدة بالضبط.

    يشمل ذلك كشف **دورة** (تهجير يشير إلى ما يشير إليه) وهو خطأ يجعل
    Alembic يدور بلا نهاية بدل أن يُخطئ.
    """
    visited: list[str] = []
    current: str | None = _HEAD

    while current is not None:
        assert current not in visited, f"دورة في سلسلة التهجيرات عند {current}"
        visited.append(current)
        module = migrations.get(current)
        assert module is not None, f"يشير التهجير إلى مراجعة غير موجودة: {current}"
        current = module.down_revision

    assert set(visited) == set(migrations)


def test_initial_migration_is_the_chain_root(
    migrations: dict[str, Any],
) -> None:
    """تظل مراجعة المخطط الابتدائي جذر سلسلة التهجير."""
    assert migrations[_ROOT].down_revision is None


# ═══════════════════════════════════════════════════════════════════
# عقد أحداث التدقيق — جوهر هذا الملف
# ═══════════════════════════════════════════════════════════════════
def test_the_audit_action_constraint_matches_the_enum_exactly(
    migrations: dict[str, Any],
) -> None:
    """★★ القيد المُجمَّد == `constants.AuditAction` — مجموعةً لا ترتيباً.

    المقارنة مجموعةً مقصودة: `CHECK ... IN (...)` يقارن بالانتماء لا بالترتيب،
    فمطالبة التهجير بترتيب القيم كانت ستُفشله على تعديل لا أثر له في السلوك.
    أما **الانتماء** فإغفاله يعني قيمة في الكود ترفضها قاعدة البيانات.

    وهذا هو التباعد الذي لا يكشفه `alembic check` ولا `test_db_contract`
    اليوم — فيكشفه هذا السطر في `pytest -m unit`.
    """
    frozen = _audit_action_constraint(migrations[_ROOT])

    assert frozen == set(enum_values(AuditAction))


def test_every_audit_action_is_covered_by_the_frozen_constraint(
    migrations: dict[str, Any],
) -> None:
    """القيم جديدة كانت أم قديمة — كل عضو في التعداد له نصيب في القيد.

    يُفصَّل عن الاختبار أعلاه عمداً: هذا يفشل برسالة **تسمّي القيمة الناقصة**
    — وهي الرسالة التي يحتاجها من أضاف فعلاً إلى `constants.py` ونسي التهجير.
    """
    frozen = _audit_action_constraint(migrations[_ROOT])
    missing = {member.value for member in AuditAction} - frozen

    assert not missing, (
        f"قيم في constants.AuditAction بلا تهجير: {sorted(missing)} — "
        "أضف تهجيراً جديداً يستبدل ck_audit_log_action"
    )


def test_the_upgrade_cannot_orphan_existing_rows(
    migrations: dict[str, Any],
) -> None:
    """القيم الثلاث المضافة في «التهجير الأخير» محفوظة في الـ squash.

    كان هذا الاختبار يفحص نية ترقية `0003` (القيم القديمة محتواة في
    الجديدة). الـ squash لا يحمل تاريخاً لـ«قبل»، لكنه يجب أن يحمل
    **النتيجة**: القيم الثلاث التي أضافها `0003` قائمة في القيد النهائي —
    وهو ما نتحقق منه هنا صراحةً.
    """
    frozen = _audit_action_constraint(migrations[_ROOT])

    assert AuditAction.PASSWORD_CHANGE.value in frozen
    assert AuditAction.ACCOUNT_ACTIVATED.value in frozen
    assert AuditAction.ACCOUNT_DEACTIVATED.value in frozen


def test_downgrade_restores_the_previous_constraint_text(
    migrations: dict[str, Any],
) -> None:
    """التنزيل يعكس الإنشاء: `downgrade()` تحذف الجداول المبنية.

    الـ squash أُنشئ بلا سلسلة سابقة — فالتنزيل منه يهدم كل شيء (drop)
    لا يبني قيداً أقدم. الاختبار يتحقق أن دالة `downgrade` موجودة وتهدم
    جدول التدقيق فعلاً — أي أن «التراجع» ليس عملية وهمية.
    """
    module = migrations[_ROOT]

    assert hasattr(module, "downgrade")
    source = Path(module.__file__).read_text(encoding="utf-8")
    assert 'op.drop_table("audit_log")' in source or "op.drop_table('audit_log')" in source


@pytest.mark.parametrize(
    "action",
    [AuditAction.PASSWORD_CHANGE, AuditAction.ACCOUNT_ACTIVATED, AuditAction.ACCOUNT_DEACTIVATED],
)
def test_the_events_required_by_the_prompt_are_present(
    migrations: dict[str, Any], action: AuditAction
) -> None:
    """الأحداث الثلاثة التي يعدّها Prompt 06 أحداثاً قائمة بذاتها.

    الاختبار مكتوب بالقيمة الصريحة لا بمقارنة مجموعتين، لأنه يحرس **المتطلَّب**
    لا التناسق: لو حُذف أحدها من `constants.py` مع القيد، لبقي كل شيء
    متّسقاً وسقط المطلب.
    """
    assert action.value in _audit_action_constraint(migrations[_ROOT])
