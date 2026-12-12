"""اختبارات غلاف الترقيم — تُنفَّذ بلا قاعدة بيانات وبلا تطبيق.

━━━ ما الذي يُختبَر هنا فعلاً؟ ━━━

ليس «هل يعيد الغلاف خمسة حقول» — فذلك يُقرأ من الكود. بل **الحالات التي
تُنتج غلافاً كاذباً مع ذلك**، وهي التي لا تظهر في الاستخدام العادي:

    صفحة أخيرة ممتلئة تماماً  ← `has_next` المشتقّ من الطول يقول false خطأً
    `total` من طول الصفحة     ← الواجهة تقول «50 نتيجة» وهي تعرض 50 من 137
    `page_size` بلا سقف       ← استعلام واحد يُسقط الـ API

كل واحدة من هذه لو مرّت لما ظهر خطأ في أي تشغيل عادي: الغلاف يبقى شكله
صحيحاً، والأرقام تبدو معقولة، والخطأ يظهر فقط لمن يقارن بالواقع.
"""

from __future__ import annotations

import pytest
from pydantic import BaseModel, ValidationError

from app.core.pagination import (
    DEFAULT_PAGE_SIZE,
    MAX_PAGE_SIZE,
    Page,
    PageParams,
)


class _Item(BaseModel):
    id: int
    name: str


# ═══════════════════════════════════════════════════════════════════
# المُعاملات
# ═══════════════════════════════════════════════════════════════════
def test_defaults_are_the_first_page_at_the_declared_size() -> None:
    params = PageParams()

    assert params.page == 1
    assert params.page_size == DEFAULT_PAGE_SIZE
    assert params.offset == 0
    assert params.limit == DEFAULT_PAGE_SIZE


def test_construction_works_without_fastapi() -> None:
    """★ `PageParams()` يُنادى مباشرةً بلا FastAPI — والقيم أرقام لا كائنات.

    ━━━ هذا الاختبار يحرس فخّاً حقيقياً في FastAPI ━━━

    الصيغة الشائعة `page: int = Query(1, ge=1)` تجعل القيمة الافتراضية
    **كائن `Query`** لا الرقم `1`. وFastAPI يحلّها في سياق الطلب، لكن
    `PageParams()` في اختبار أو في خدمة تُنادى مباشرةً يستلم الكائن —
    فيصير `offset` حساباً على كائن، وينفجر عند أول استخدام في SQLAlchemy.
    الصيغة `Annotated[int, Query(...)] = 1` تُبقي الافتراضي رقماً.
    """
    params = PageParams()

    assert isinstance(params.page, int)
    assert isinstance(params.page_size, int)
    assert params.offset == (params.page - 1) * params.page_size


@pytest.mark.parametrize(
    ("page", "page_size", "offset", "limit"),
    [(1, 50, 0, 50), (2, 50, 50, 50), (3, 20, 40, 20), (7, 1, 6, 1)],
)
def test_offset_and_limit_match_sql_semantics(
    page: int, page_size: int, offset: int, limit: int
) -> None:
    """`offset = (page-1) * page_size` — الخطأ بإزاحة صفحة واحدة لا يُلاحَظ.

    لأن `offset = page * page_size` تُسقط أول صفحة كاملة من كل استعلام
    وتُعيد نتائج مطابقة، فيبدو الترقيم سليماً وتبدو نتيجة واحدة مفقودة
    «عدم تطابق في الفلتر».
    """
    params = PageParams(page=page, page_size=page_size)

    assert params.offset == offset
    assert params.limit == limit


@pytest.mark.parametrize("page", [0, -1, -100])
def test_page_below_one_is_rejected(page: int) -> None:
    """صفحة سالبة = إزاحة سالبة → `OFFSET -50` يرفضه PostgreSQL.

    ⚠️ النوع `ValueError` لا `ValidationError`: هذا **الحارس الثاني** في
    `PageParams.__init__`، أما `ValidationError` فتُرفع من FastAPI داخل
    سياق الطلب فقط. ولو اعتمدنا على FastAPI وحدها، لمرّ `PageParams(page=0)`
    المنادى من خدمة أو اختبار بلا اعتراض — والاختبار هنا يثبّت أن الكائن
    يحمي نفسه بنفسه.
    """
    with pytest.raises(ValueError, match="page"):
        PageParams(page=page)


@pytest.mark.parametrize("page_size", [0, -1, MAX_PAGE_SIZE + 1, 10_000])
def test_page_size_outside_the_range_is_rejected(page_size: int) -> None:
    """السقف ليس ترفاً: `page_size=10000` على `audit_log` استعلام يستهلك الذاكرة.

    والحدّ في طبقة التحقق لا في الواجهة — لأن الواجهة ليست حارساً، وأي طلب
    مباشر إلى الـ API يتجاوزها.
    """
    with pytest.raises(ValueError, match="page_size"):
        PageParams(page_size=page_size)


def test_page_size_boundaries_are_inclusive() -> None:
    assert PageParams(page_size=1).page_size == 1
    assert PageParams(page_size=MAX_PAGE_SIZE).page_size == MAX_PAGE_SIZE


# ═══════════════════════════════════════════════════════════════════
# الغلاف
# ═══════════════════════════════════════════════════════════════════
def test_shape_carries_exactly_the_five_contracted_fields() -> None:
    """★ عقد المهمة 48 — الحقول الخمسة **حرفياً** لا أكثر.

    الفحص على المجموعة الكاملة لا على وجود كل حقل: إضافة حقل سادس تمرّ
    بلا أن يكسر أي اختبار وجود، وتكسر المستهلك الذي يبني نموذجاً صارماً.
    """
    page = Page[_Item].build(
        [_Item(id=1, name="a")], total=1, params=PageParams()
    )

    assert set(page.model_dump()) == {"items", "total", "page", "page_size", "has_next"}


def test_total_is_the_filtered_count_not_the_page_length() -> None:
    """★ الواجهة تعرض «137 نتيجة» لا «3 نتائج».

    أي أن استعلام القائمة يحتاج `SELECT count(*)` منفصلاً بنفس شروط الفلتر.
    والبديل — `len(items)` — يُنتج غلافاً لا يمكن كشف خطئه من داخله: كل
    الأرقام متّسقة مع بعضها وكلها خاطئة.
    """
    items = [_Item(id=i, name=f"n{i}") for i in range(3)]
    page = Page[_Item].build(items, total=137, params=PageParams(page=1, page_size=50))

    assert page.total == 137
    assert len(page.items) == 3


@pytest.mark.parametrize(
    ("page", "page_size", "total", "has_next"),
    [
        (1, 50, 0, False),
        (1, 50, 1, False),
        (1, 50, 50, False),   # ★ الصفحة الأخيرة ممتلئة تماماً
        (1, 50, 51, True),
        (2, 50, 100, False),
        (2, 50, 101, True),
        (3, 20, 60, False),
        (1, 1, 2, True),
    ],
)
def test_has_next_is_derived_from_total_not_from_page_length(
    page: int, page_size: int, total: int, has_next: bool
) -> None:
    """★★ الصفحة الأخيرة الممتلئة تماماً — الحالة التي يكسرها الاشتقاق من الطول.

    `has_next = len(items) < page_size` يعطي `false` عندما يكون العدد الكلّي
    من مضاعفات حجم الصفحة — وهو الصحيح هنا **بالمصادفة**. لكنه يعطي `true`
    خطأً في الحالة المعاكسة، ويعطي `false` صحيحاً لصفحة فارغة بعد الفلتر.
    الاشتقاق من `total` صحيح في كل الحالات بالبناء لا بالمصادفة، والاختبار
    يثبّت الحدّين: 100 مع حجم 50 = لا تالية، و101 = تالية.
    """
    items = [_Item(id=i, name="x") for i in range(min(total, page_size))]
    page_obj = Page[_Item].build(items, total=total, params=PageParams(page=page, page_size=page_size))

    assert page_obj.has_next is has_next


def test_empty_returns_a_consistent_envelope() -> None:
    """النتيجة الصفرية تُعاد كغلاف كامل لا كقائمة فارغة — عقد واحد دائماً."""
    page = Page[_Item].empty(PageParams(page=4, page_size=25))

    assert page.items == []
    assert page.total == 0
    assert page.has_next is False
    assert (page.page, page.page_size) == (4, 25)


def test_items_are_coerced_to_the_declared_model() -> None:
    """`Page[_Item]` تُحوّل القواميس إلى `_Item` — التحقّق لا يمرّ إلى العميل خاماً.

    وقيمة ناقصة تُرفض عند بناء الغلاف، أي **قبل** إرسال الاستجابة، لا في
    الواجهة حيث تُكتشف متأخّراً.
    """
    page = Page[_Item].build([{"id": 1, "name": "a"}], total=1, params=PageParams())
    assert isinstance(page.items[0], _Item)

    with pytest.raises(ValidationError):
        Page[_Item].build([{"id": 1}], total=1, params=PageParams())


def test_serializes_to_the_contracted_json() -> None:
    """الشكل على السلك — هو ما يقرأه المشروعان 2 و3، لا الشكل في بايثون."""
    page = Page[_Item].build([_Item(id=1, name="edge-01")], total=7, params=PageParams(page_size=1))

    assert page.model_dump() == {
        "items": [{"id": 1, "name": "edge-01"}],
        "total": 7,
        "page": 1,
        "page_size": 1,
        "has_next": True,
    }
