"""وصول وحدة الأدوار والصلاحيات إلى PostgreSQL.

━━━ لا منطق هنا ━━━

كل دالة استعلام أو تعديل صفّ. والقرارات — أن الأدوار النظامية لا تُحرَّر،
وأن كود صلاحية مجهول يُرفض الطلب لأجله — في `service.py`.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.identity import (
    Permission as PermissionRow,
)
from app.db.models.identity import (
    Role,
    RoleDataScope,
    RolePermission,
    UserRole,
)

# ═══════════════════════════════════════════════════════════════════
# الأدوار
# ═══════════════════════════════════════════════════════════════════
async def list_roles(session: AsyncSession) -> list[Role]:
    """كل الأدوار مرتّبة — العدد صغير بطبيعته (7 نظامية + أدوار مخصّصة).

    بلا ترقيم عمداً: `Page` لغلاف واجهة تُعرض صفحةً صفحة، وهذه قائمة تُعرض
    كاملةً في قائمة منسدلة واحدة. وترقيمها كان يجعل واجهة اختيار الدور
    تحتاج نداءين لتُرسم.
    """
    result = await session.execute(select(Role).order_by(Role.is_system.desc(), Role.name))
    return list(result.scalars().all())


async def get_role(session: AsyncSession, role_id: uuid.UUID) -> Role | None:
    return await session.get(Role, role_id)


async def get_roles_by_names(session: AsyncSession, names: Sequence[str]) -> list[Role]:
    if not names:
        return []
    result = await session.execute(select(Role).where(Role.name.in_(names)))
    return list(result.scalars().all())


async def get_roles_by_ids(session: AsyncSession, role_ids: Sequence[uuid.UUID]) -> list[Role]:
    if not role_ids:
        return []
    result = await session.execute(select(Role).where(Role.id.in_(role_ids)))
    return list(result.scalars().all())


async def permissions_by_role_ids(
    session: AsyncSession, role_ids: Sequence[uuid.UUID]
) -> dict[uuid.UUID, list[str]]:
    """أكواد صلاحيات كل دور — **استعلام واحد** لا استعلام لكل دور (N+1)."""
    if not role_ids:
        return {}

    result = await session.execute(
        select(RolePermission.role_id, PermissionRow.code)
        .join(PermissionRow, PermissionRow.id == RolePermission.permission_id)
        .where(RolePermission.role_id.in_(role_ids))
        .order_by(PermissionRow.code)
    )

    mapping: dict[uuid.UUID, list[str]] = {role_id: [] for role_id in role_ids}
    for role_id, code in result.all():
        mapping[role_id].append(code)
    return mapping


async def scopes_by_role_ids(
    session: AsyncSession, role_ids: Sequence[uuid.UUID]
) -> dict[uuid.UUID, list[uuid.UUID]]:
    """مجموعات الأصول لكل دور — استعلام واحد كذلك."""
    if not role_ids:
        return {}

    result = await session.execute(
        select(RoleDataScope.role_id, RoleDataScope.asset_group_id).where(
            RoleDataScope.role_id.in_(role_ids)
        )
    )

    mapping: dict[uuid.UUID, list[uuid.UUID]] = {role_id: [] for role_id in role_ids}
    for role_id, group_id in result.all():
        mapping[role_id].append(group_id)
    return mapping


async def count_members(session: AsyncSession, role_id: uuid.UUID) -> int:
    """عدد من يحمل هذا الدور — يُعرض في الواجهة قبل الحذف أو التعديل."""
    result = await session.execute(
        select(func.count()).select_from(UserRole).where(UserRole.role_id == role_id)
    )
    return int(result.scalar_one())


async def members_by_role_ids(
    session: AsyncSession, role_ids: Sequence[uuid.UUID]
) -> dict[uuid.UUID, int]:
    if not role_ids:
        return {}

    result = await session.execute(
        select(UserRole.role_id, func.count())
        .where(UserRole.role_id.in_(role_ids))
        .group_by(UserRole.role_id)
    )

    mapping: dict[uuid.UUID, int] = {role_id: 0 for role_id in role_ids}
    for role_id, count in result.all():
        mapping[role_id] = int(count)
    return mapping


async def create_role(
    session: AsyncSession,
    *,
    name: str,
    description: str | None,
    severity_max: str | None,
) -> Role:
    """يُنشئ دوراً مخصّصاً — `is_system=False` **مثبَّت هنا لا في المدخل**.

    ⚠️ لا وسيط `is_system` في هذه الدالة عن قصد: الأدوار النظامية مصدرها
    `constants.py` والزرع، ولو كان الوسيط موجوداً لأمكن إنشاء «دور نظامي»
    من الواجهة — وهو دور لا يزامنه الزرع ولا يحرسه قيد المخطط، فيبقى شاذّاً
    في المنصة بلا أن يعرف أحد من أنشأه.
    """
    role = Role(name=name, description=description, severity_max=severity_max, is_system=False)
    session.add(role)
    await session.flush()
    return role


async def set_role_permissions(
    session: AsyncSession, *, role_id: uuid.UUID, permission_ids: Sequence[uuid.UUID]
) -> None:
    """استبدال كامل لا إضافة — كما في أدوار المستخدم: القرار قرار المسؤول."""
    await session.execute(
        delete(RolePermission).where(RolePermission.role_id == role_id)
    )
    if not permission_ids:
        return
    session.add_all(
        RolePermission(role_id=role_id, permission_id=permission_id)
        for permission_id in permission_ids
    )


# ═══════════════════════════════════════════════════════════════════
# كتالوج الصلاحيات
# ═══════════════════════════════════════════════════════════════════
async def list_permissions(session: AsyncSession) -> list[PermissionRow]:
    result = await session.execute(
        select(PermissionRow).order_by(PermissionRow.resource, PermissionRow.action)
    )
    return list(result.scalars().all())


async def get_permissions_by_codes(
    session: AsyncSession, codes: Sequence[str]
) -> list[PermissionRow]:
    if not codes:
        return []
    result = await session.execute(
        select(PermissionRow).where(PermissionRow.code.in_(codes))
    )
    return list(result.scalars().all())
