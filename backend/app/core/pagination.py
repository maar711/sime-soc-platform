"""غلاف الترقيم الموحّد لكل قوائم الـ API — المهمة 48 في خارطة التنفيذ.

كل نقطة نهاية تُعيد قائمة تُعيد هذا الشكل بالضبط:

    {"items": [...], "total": 137, "page": 2, "page_size": 50, "has_next": false}

━━━ لماذا غلاف واحد لكل القوائم؟ ━━━

لأن المستهلك الآلي (المشروعان 2 و3) يكتب مُفكِّكاً واحداً لا سبعة. ولو
أعادت كل نقطة نهاية قائمةً خامّة، لاحتاج كل عميل أن يعرف — لكل مسار —
هل هناك ترقيم أصلاً، وأي أسماء حقول يستخدم. والغلاف يجعل «كم بقي؟» سؤالاً
واحداً في كل مكان.

━━━ لماذا `has_next` محسوب لا مُمرَّر؟ ━━━

لأن تمريره وسيطاً يسمح بغلاف يقول `has_next: true` و`total` أصغر من آخر
صفحة — تناقض لا يمنعه شيء. الحساب داخل `Page.build` يجعل التناقض مستحيلاً
بنوياً: لا يوجد مسار لبناء غلاف غير متّسق.

⚠️ حدّ `page_size` (100) ليس ترفاً: استعلام `page_size=100000` على جدول
   `audit_log` يُسقط الـ API بضغط ذاكرة. الحدّ هنا هو ما يمنع ذلك — لا في
   الواجهة، لأن الواجهة ليست حارساً.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Annotated, Generic, TypeVar

from fastapi import Query
from pydantic import BaseModel, Field

T = TypeVar("T")

DEFAULT_PAGE_SIZE = 50
MAX_PAGE_SIZE = 100


class PageParams:
    """مُعاملات الترقيم كاعتمادية FastAPI.

    الاستخدام:

        @router.get("", response_model=Page[AssetOut])
        async def list_assets(
            params: Annotated[PageParams, Depends()],
            session: Annotated[AsyncSession, Depends(get_db_session)],
        ) -> Page[AssetOut]:
            return await service.list_assets(session, params)

    `page` أصغر من 1 و`page_size` خارج المدى يرفضهما FastAPI بـ422 قبل أن
    يصل الطلب إلى قاعدة البيانات — فالرفض في طبقة التحقق لا في الاستعلام.

    ━━━ ⚠️ ولماذا الحارس الثاني في `__init__`؟ ━━━

    لأن **FastAPI ليست مسار الدخول الوحيد**. قيود `Query` تُطبَّق فقط عندما
    تُحلّ الاعتمادية داخل طلب HTTP؛ أما `PageParams(page=5)` المنادى مباشرةً
    من خدمة أو من اختبار فيتجاوزها تماماً ويُنتج إزاحة سالبة تصل إلى
    `OFFSET -50` في PostgreSQL. الحارس الثاني يجعل الكائن صحيحاً بنيوياً
    أياً كان من أنشأه — لا صحيحاً لأن الطلب مرّ بالمكان الصحيح.
    """

    def __init__(
        self,
        page: Annotated[int, Query(ge=1, description="رقم الصفحة، يبدأ من 1")] = 1,
        page_size: Annotated[
            int,
            Query(ge=1, le=MAX_PAGE_SIZE, description=f"حجم الصفحة، بحدّ أقصى {MAX_PAGE_SIZE}"),
        ] = DEFAULT_PAGE_SIZE,
    ) -> None:
        if page < 1:
            raise ValueError(f"page يجب أن يكون 1 فأكثر، جاء {page}")
        if not 1 <= page_size <= MAX_PAGE_SIZE:
            raise ValueError(
                f"page_size يجب أن يكون بين 1 و{MAX_PAGE_SIZE}، جاء {page_size}"
            )
        self.page = page
        self.page_size = page_size

    @property
    def offset(self) -> int:
        """يُمرَّر إلى `.offset()` في SQLAlchemy."""
        return (self.page - 1) * self.page_size

    @property
    def limit(self) -> int:
        """يُمرَّر إلى `.limit()` في SQLAlchemy."""
        return self.page_size

    def __repr__(self) -> str:
        return f"PageParams(page={self.page}, page_size={self.page_size})"


class Page(BaseModel, Generic[T]):
    """غلاف استجابة قائمة — الحقول الخمسة المنصوصة في المهمة 48 حرفياً."""

    items: list[T] = Field(description="عناصر الصفحة الحالية")
    total: int = Field(ge=0, description="العدد الكلّي المطابق للفلتر، لا لهذه الصفحة")
    page: int = Field(ge=1, description="رقم الصفحة الحالية")
    page_size: int = Field(ge=1, description="حجم الصفحة المطلوب")
    has_next: bool = Field(description="هل توجد صفحة تالية — محسوب لا مُمرَّر")

    @classmethod
    def build(cls, items: Sequence[T], *, total: int, params: PageParams) -> Page[T]:
        """يبني الغلاف من نتيجة الاستعلام وعددها الكلّي.

        ملاحظة على `total`: هو العدد المطابق للفلتر **كلّه** لا لطول `items`.
        أي أن استعلام القائمة يحتاج عدّاً منفصلاً (`SELECT count(*)`) بنفس
        شروط الفلتر. البديل — `len(items)` — يُنتج `total` يساوي حجم الصفحة
        دائماً، فتفقد الواجهة القدرة على قول «137 نتيجة» وتقول «50 نتيجة»
        وهي تعرض 50 من 137.

        و`has_next` مشتقّ من `total` لا من `len(items) < page_size`: الصفحة
        الأخيرة قد تكون ممتلئة تماماً، وعندها يعطي الاشتقاق من الطول
        «لا صفحة تالية» بينما الباقي صفر فقط — وهذا صحيح بالمصادفة لا بالبناء.
        """
        return cls(
            items=list(items),
            total=total,
            page=params.page,
            page_size=params.page_size,
            has_next=params.page * params.page_size < total,
        )

    @classmethod
    def empty(cls, params: PageParams) -> Page[T]:
        """غلاف فارغ صريح — للنتيجة الصفرية بلا مسار خاص في كل خدمة."""
        return cls(
            items=[], total=0, page=params.page, page_size=params.page_size, has_next=False
        )
