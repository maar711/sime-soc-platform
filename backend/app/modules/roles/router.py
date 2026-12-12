"""نقاط نهاية الأدوار والصلاحيات.

━━━ ⚠️ فصل الواجبات: صلاحيتان مختلفتان لا واحدة ━━━

    قراءة الأدوار والكتالوج   ← users:admin أو system:admin
    تعديل النموذج نفسه        ← system:admin وحده

والسبب أن «إدارة الحسابات» و«إدارة الصلاحيات» ليسا الشيء نفسه: من يملك
`users:admin` يمنح الأدوار الموجودة، ولا يغيّر ما تستطيعه تلك الأدوار. لو
كانت صلاحية واحدة لكليهما، لأمكن لمسؤول مستخدمين أن يوسّع دور `ReadOnly`
ليشمل `users:admin` ثم يمنحه لنفسه — تصعيد صلاحية كامل عبر خطوتين مشروعتين
شكلاً. الفصل يقطع هذه السلسلة عند خطوتها الأولى.

والقراءة أوسع من الكتابة لأنها لا تُفسد: مخطط الصلاحيات يجب أن يكون مرئياً
لمن يدير الحسابات، وإلا منح أدواراً بلا معرفة ما تمنحه فعلاً.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, status

from app.core.constants import Permission
from app.core.context import RequestContextDep
from app.core.dependencies import AsyncSessionDep, CurrentPrincipal, require_permission
from app.modules.roles import service
from app.modules.roles.schemas import (
    PermissionOut,
    RoleCreate,
    RoleListResponse,
    RoleOut,
    RolePermissionsUpdate,
)

router = APIRouter(tags=["Roles & Permissions"])

# القراءة: إدارة الحسابات تحتاج معرفة الأدوار الموجودة وما تمنحه.
_read = require_permission(
    Permission.USERS_ADMIN, Permission.SYSTEM_ADMIN, any_of=True
)
# الكتابة: تغيير النموذج نفسه — `system:admin` وحده. راجع رأس الملف.
_write = require_permission(Permission.SYSTEM_ADMIN)


@router.get(
    "/roles",
    response_model=RoleListResponse,
    summary="كل الأدوار",
    description="مع صلاحيات كل دور ونطاقه وعدد حامليه — بلا ترقيم (العدد صغير).",
    dependencies=[Depends(_read)],
)
async def list_roles(session: AsyncSessionDep) -> RoleListResponse:
    return await service.list_roles(session)


@router.get(
    "/roles/{role_id}",
    response_model=RoleOut,
    summary="دور بعينه",
    responses={404: {"description": "الدور غير موجود"}},
    dependencies=[Depends(_read)],
)
async def get_role(role_id: uuid.UUID, session: AsyncSessionDep) -> RoleOut:
    return await service.get_role(session, role_id)


@router.get(
    "/permissions",
    response_model=list[PermissionOut],
    summary="كتالوج الصلاحيات",
    description=(
        "يُقرأ ولا يُكتب: الكتالوج يُزرع من `constants.py`، وقيد قاعدة البيانات "
        "يرفض أي كود خارجه. فلا توجد — ولا يجوز أن توجد — نقطة إنشاء صلاحية."
    ),
    dependencies=[Depends(_read)],
)
async def list_permissions(session: AsyncSessionDep) -> list[PermissionOut]:
    return await service.list_permissions(session)


@router.post(
    "/roles",
    response_model=RoleOut,
    status_code=status.HTTP_201_CREATED,
    summary="إنشاء دور مخصّص",
    description=(
        "ينشئ دوراً بـ`is_system = false` دائماً. ⚠️ الأدوار النظامية مصدرها "
        "`constants.py` ولا تُنشأ من الـ API."
    ),
    responses={
        404: {"description": "كود صلاحية غير معروف"},
        409: {"description": "اسم الدور مستخدم بالفعل"},
        422: {"description": "سقف خطورة خارج السلّم"},
    },
    dependencies=[Depends(_write)],
)
async def create_role(
    payload: RoleCreate,
    principal: CurrentPrincipal,
    session: AsyncSessionDep,
    context: RequestContextDep,
) -> RoleOut:
    return await service.create_role(
        session, principal=principal, payload=payload, context=context
    )


@router.put(
    "/roles/{role_id}/permissions",
    response_model=RoleOut,
    summary="استبدال صلاحيات دور",
    description="⚠️ استبدال كامل لا إضافة. ولا يعمل على الأدوار النظامية.",
    responses={
        404: {"description": "الدور غير موجود أو كود صلاحية غير معروف"},
        409: {"description": "الدور نظامي — عدّل `constants.py` ثم أعد الزرع"},
    },
    dependencies=[Depends(_write)],
)
async def set_role_permissions(
    role_id: uuid.UUID,
    payload: RolePermissionsUpdate,
    principal: CurrentPrincipal,
    session: AsyncSessionDep,
    context: RequestContextDep,
) -> RoleOut:
    return await service.set_permissions(
        session, principal=principal, role_id=role_id, payload=payload, context=context
    )
