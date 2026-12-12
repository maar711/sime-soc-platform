"""نقاط نهاية إدارة المستخدمين — كلها خلف `users:admin`.

━━━ ⚠️ الدالة الواحدة التي تحمي هذا الملف كله ━━━

    _admin = require_permission(Permission.USERS_ADMIN)

تُستعمل كاعتمادية على المسار، فتسري على **كل** نقطة نهاية بلا استثناء. ولو
كُتبت الصلاحية نصاً في كل مسار، لكان نسيان واحد منها ثغرةً صامتة: نقطة نهاية
تُنشئ حسابات بلا أي حارس، ولا شيء يكشفها — لا اختبار سلوكي (الطلب الشرعي
ينجح فعلاً) ولا سجل (المسار يعمل كما صُمّم).

━━━ ⚠️ وهذا العطل بعينه **وقع فعلاً هنا**، ويُروى ولا يُحذف ━━━

كُتبت هذه الفقرة أعلاه ثم نُفِّذ الملف على خلافها: سبعة مسارات من تسعة —
`POST /users` و`PATCH`/`DELETE` على مستخدم و`activate`/`deactivate`/`unlock`
و`PUT /users/{id}/roles` — أخذت `principal: CurrentPrincipal` **بلا**
`dependencies=[Depends(_admin)]`. أي أن كل حساب مسجَّل الدخول، ولو كان
`ReadOnly` بصلاحية قراءة واحدة، كان يستطيع أن ينادي:

    PUT /users/<معرّف نفسه>/roles   {"roles": ["SuperAdmin"]}

فيمنح نفسه صلاحيات المنصة كاملة. و`_assert_super_admin_remains` لا يمنعه:
شرطه أن يبقى مسؤول **واحد**، وهذا الطلب **يضيف** مسؤولاً.

━━━ ولماذا لم يكشفه شيء؟ ━━━

لأن `principal: CurrentPrincipal` و`dependencies=[Depends(_admin)]`
**متجاوران في الشكل متباعدان في الأثر**: الأول يُلزم بأن الطالب مصادَق،
والثاني يُلزم بأنه **مخوَّل**. والمسارات المحميّة به تنجح عند اختبارها
بيد مستخدم مسؤول — كما تُصمَّم، فالاختبار اليدوي يمرّ. ولا يظهر الفرق إلا
بمحاولة من دور **لا يملك** الصلاحية، وهي المحاولة التي لا يفكّر أحد في
إجرائها يدوياً.

فالحارس الذي أُضيف الآن ليس إصلاحاً شكلياً: هو الفرق بين مصادقة وتخويل.

⚠️ ولا يُعتمد على `test_rbac_matrix.py` وحده في المنع: هذا الملف يبقى
الموضع الذي **يجب** أن يحمل الحارس، والاختبار يكشف الإغفال لا يمنعه.

━━━ لماذا `users:admin` لكل شيء هنا، ولا قراءة أوسع؟ ━━━

قائمة المستخدمين تحمل `last_login_at` و`failed_attempts` و`locked_until` —
أي **خريطة نشاط الحسابات** في المنصة. من يراها يعرف أي حساب نشط وأي حساب
تحت تخمين. وهذا ليس بيانات مرجعية مثل قائمة الأصول، بل بيانات هجومية بحتة.
فالقراءة هنا بصلاحية الكتابة عمداً، لا سهواً.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, status

from app.core.constants import Permission
from app.core.context import RequestContextDep
from app.core.dependencies import AsyncSessionDep, CurrentPrincipal, require_permission
from app.core.pagination import PageParams
from app.modules.users import service
from app.modules.users.schemas import (
    UserCreate,
    UserCreatedResponse,
    UserListResponse,
    UserOut,
    UserRolesUpdate,
    UserUpdate,
)

router = APIRouter(prefix="/users", tags=["Users"])

_admin = require_permission(Permission.USERS_ADMIN)


@router.get(
    "",
    response_model=UserListResponse,
    summary="قائمة المستخدمين",
    description="مرشّحات: بحث نصّي (اسم/بريد/اسم كامل)، الحالة، القفل، الدور.",
    dependencies=[Depends(_admin)],
)
async def list_users(
    session: AsyncSessionDep,
    params: Annotated[PageParams, Depends()],
    search: Annotated[str | None, Query(max_length=64, description="بحث بالاسم أو البريد")] = None,
    is_active: Annotated[bool | None, Query(description="مُفعَّل / معطَّل")] = None,
    is_locked: Annotated[bool | None, Query(description="مقفل بعد محاولات فاشلة")] = None,
    role_id: Annotated[uuid.UUID | None, Query(description="أعضاء هذا الدور فقط")] = None,
) -> UserListResponse:
    return await service.list_users(
        session,
        search=search,
        is_active=is_active,
        is_locked=is_locked,
        role_id=role_id,
        page=params.page,
        page_size=params.page_size,
    )


@router.post(
    "",
    response_model=UserCreatedResponse,
    status_code=status.HTTP_201_CREATED,
    summary="إنشاء مستخدم",
    description=(
        "ترك `password` فارغة يولّد كلمة سر قوية تُعاد **مرة واحدة** في "
        "`initial_password`. ولا تُخزَّن نصاً ولا تُطبع في أي سجل."
    ),
    responses={
        404: {"description": "اسم دور غير معروف"},
        409: {"description": "اسم المستخدم أو البريد مستخدم بالفعل"},
        422: {"description": "كلمة السر لا تحقّق السياسة"},
    },
    dependencies=[Depends(_admin)],
)
async def create_user(
    payload: UserCreate,
    principal: CurrentPrincipal,
    session: AsyncSessionDep,
    context: RequestContextDep,
) -> UserCreatedResponse:
    return await service.create_user(
        session, principal=principal, payload=payload, context=context
    )


@router.get(
    "/{user_id}",
    response_model=UserOut,
    summary="مستخدم بعينه",
    responses={404: {"description": "المستخدم غير موجود"}},
    dependencies=[Depends(_admin)],
)
async def get_user(user_id: uuid.UUID, session: AsyncSessionDep) -> UserOut:
    return await service.get_user(session, user_id)


@router.patch(
    "/{user_id}",
    response_model=UserOut,
    summary="تعديل البريد والاسم",
    description="⚠️ الحالة والأدوار ليست هنا — لها نقاط نهاية مخصّصة بأثر جانبي مُعلَن.",
    responses={
        404: {"description": "المستخدم غير موجود"},
        409: {"description": "البريد مستخدم بالفعل"},
    },
    dependencies=[Depends(_admin)],
)
async def update_user(
    user_id: uuid.UUID,
    payload: UserUpdate,
    principal: CurrentPrincipal,
    session: AsyncSessionDep,
    context: RequestContextDep,
) -> UserOut:
    return await service.update_user(
        session, principal=principal, user_id=user_id, payload=payload, context=context
    )


@router.delete(
    "/{user_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="حذف مستخدم (ناعم)",
    description=(
        "⚠️ الحذف **ناعم دائماً**: الصفّ يبقى لأن `login_audit` و`audit_log` "
        "يشيران إليه بقيد `RESTRICT`. ويُبطل كل جلسات الحساب."
    ),
    responses={
        404: {"description": "المستخدم غير موجود"},
        409: {"description": "الحساب الحالي، أو آخر مسؤول مُفعَّل"},
    },
    dependencies=[Depends(_admin)],
)
async def delete_user(
    user_id: uuid.UUID,
    principal: CurrentPrincipal,
    session: AsyncSessionDep,
    context: RequestContextDep,
) -> None:
    await service.delete_user(
        session, principal=principal, user_id=user_id, context=context
    )


@router.post(
    "/{user_id}/activate",
    response_model=UserOut,
    summary="تفعيل حساب",
    responses={404: {"description": "المستخدم غير موجود"}},
    dependencies=[Depends(_admin)],
)
async def activate_user(
    user_id: uuid.UUID,
    principal: CurrentPrincipal,
    session: AsyncSessionDep,
    context: RequestContextDep,
) -> UserOut:
    return await service.activate_user(
        session, principal=principal, user_id=user_id, context=context
    )


@router.post(
    "/{user_id}/deactivate",
    response_model=UserOut,
    summary="تعطيل حساب",
    description=(
        "⚠️ يُبطل **كل** جلسات الحساب فوراً — التعطيل قرار إداري غايته سحب "
        "الوصول، بخلاف القفل الذي لا يقطع الجلسات القائمة."
    ),
    responses={
        404: {"description": "المستخدم غير موجود"},
        409: {"description": "الحساب الحالي، أو آخر مسؤول مُفعَّل"},
    },
    dependencies=[Depends(_admin)],
)
async def deactivate_user(
    user_id: uuid.UUID,
    principal: CurrentPrincipal,
    session: AsyncSessionDep,
    context: RequestContextDep,
) -> UserOut:
    return await service.deactivate_user(
        session, principal=principal, user_id=user_id, context=context
    )


@router.post(
    "/{user_id}/unlock",
    response_model=UserOut,
    summary="رفع القفل يدوياً",
    description="يُصفّر العدّاد أيضاً — بدونه تُقفل الحساب أول محاولة فاشلة تالية.",
    responses={404: {"description": "المستخدم غير موجود"}},
    dependencies=[Depends(_admin)],
)
async def unlock_user(
    user_id: uuid.UUID,
    principal: CurrentPrincipal,
    session: AsyncSessionDep,
    context: RequestContextDep,
) -> UserOut:
    return await service.unlock_user(
        session, principal=principal, user_id=user_id, context=context
    )


@router.put(
    "/{user_id}/roles",
    response_model=UserOut,
    summary="استبدال أدوار المستخدم",
    description=(
        "⚠️ القائمة **استبدال كامل** لا إضافة، والقائمة الفارغة مشروعة "
        "(تجريد الحساب من كل صلاحياته)."
    ),
    responses={
        404: {"description": "المستخدم غير موجود أو اسم دور غير معروف"},
        409: {"description": "سحب الدور يُخرج آخر مسؤول مُفعَّل من المنصة"},
    },
    dependencies=[Depends(_admin)],
)
async def set_roles(
    user_id: uuid.UUID,
    payload: UserRolesUpdate,
    principal: CurrentPrincipal,
    session: AsyncSessionDep,
    context: RequestContextDep,
) -> UserOut:
    return await service.set_roles(
        session, principal=principal, user_id=user_id, payload=payload, context=context
    )
