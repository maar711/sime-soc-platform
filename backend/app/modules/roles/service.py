"""منطق الأدوار والصلاحيات — وإنفاذ قاعدة «النموذج كود لا بيانات».

━━━ القاعدة المركزية في هذا الملف ━━━

**صلاحيات الأدوار النظامية لا تُحرَّر من الـ API.**

الأدوار السبعة معرَّفة في `constants.SystemRole`، ومصفوفة صلاحياتها في
`constants.py`، والملفات في `authentication/policies/*.yml` **مُولَّدة** منها
ويؤكّد اختبار وحدة تطابقها. فلو سمح الـ API بتحرير صلاحيات دور نظامي، لكان
التعديل يعمل بلا خطأ ثم **يمحو نفسه** عند أول زرع (`db/seed.py`) — وهو أسوأ
أنواع الأعطال: عملية تبدو ناجحة تماماً ونتيجتها تختفي بعد إعادة نشر.

والرفض هنا صريح (409 مع سبب) لا صامت، ويقود إلى المسار الصحيح: عدّل
`constants.py` ثم أعد الزرع. والأدوار المخصّصة (`is_system = false`) حرة
تماماً — فالحاجة إلى «دور وسيط» حقيقية، والقيد على مصدر الحقيقة لا على
إمكان التخصيص.

━━━ ⚠️ ولماذا `PUT` على دور نظامي مرفوض، و`GET` لا؟ ━━━

لأن القراءة لا تُفسد شيئاً، ومصفوفة الصلاحيات يجب أن تكون مرئية من الـ API:
المراجعة الأمنية تبدأ من هنا، ودفنها في ملف YAML فقط يجعلها غير قابلة
للتدقيق عبر الأداة نفسها التي تحكمها.
"""

from __future__ import annotations

import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit
from app.core.constants import AlertSeverity, AuditAction
from app.core.context import RequestContext
from app.core.dependencies import Principal
from app.core.exceptions import ConflictError, NotFoundError, ValidationFailedError
from app.db.models.identity import Role
from app.modules.roles import repository as repo
from app.modules.roles.schemas import (
    PermissionOut,
    RoleCreate,
    RoleListResponse,
    RoleOut,
    RolePermissionsUpdate,
)


def _severity_values() -> set[str]:
    """القيم المقبولة لسقف الخطورة — من التعداد لا مكتوبة نصاً.

    ⚠️ التحقّق هنا **مرآة** لقيد `ck_roles_severity_max` في قاعدة البيانات،
    لا بديل عنه. والمرآة تُنتج 422 برسالة مفهومة بدل خطأ قيد خام من
    PostgreSQL. ولو كان التحقّق هنا وحده لأمكن تجاوز القيد بأي مسار آخر
    يكتب في الجدول (زرع، أمر CLI) — ولهذا يبقى القيد في قاعدة البيانات.
    """
    return {member.value for member in AlertSeverity}


def _assert_custom_role(role: Role, *, action: str) -> None:
    """يمنع تحرير دور نظامي — راجع رأس الملف."""
    if role.is_system:
        raise ConflictError(
            f"لا يمكن {action} — «{role.name}» دور نظامي مُعرَّف في constants.py. "
            "عدّل المصدر ثم أعد الزرع، أو أنشئ دوراً مخصّصاً.",
            reason="system_role_readonly",
        )


async def _require_role(session: AsyncSession, role_id: uuid.UUID) -> Role:
    role = await repo.get_role(session, role_id)
    if role is None:
        raise NotFoundError("الدور غير موجود")
    return role


async def _resolve_permissions(
    session: AsyncSession, codes: list[str]
) -> list[uuid.UUID]:
    """يترجم أكواد الصلاحيات إلى مُعرّفاتها — **ويرفض الطلب إن جهل كوداً**.

    ⚠️ إسقاط الأكواد المجهولة بدل رفضها كان يُنتج دوراً ناقص الصلاحيات بلا
    خطأ: المسؤول يظنّ أنه منح `events:export` وقد كتبها `event:export`،
    فيبقى الدور بلا صلاحية تصدير ولا يعرف أحد. الرفض يجعل الخطأ ظاهراً في
    النداء نفسه — وهو أهم من التسامح هنا لأن الأثر أمني (صلاحية ناقصة قد
    تُكتشف في تحقيق لا في اختبار).
    """
    if not codes:
        return []

    unique = sorted(set(codes))
    rows = await repo.get_permissions_by_codes(session, unique)
    known = {row.code for row in rows}

    unknown = sorted(set(unique) - known)
    if unknown:
        raise NotFoundError(f"صلاحيات غير معروفة: {', '.join(unknown)}")

    return [row.id for row in rows]


# ═══════════════════════════════════════════════════════════════════
# القراءة
# ═══════════════════════════════════════════════════════════════════
async def list_roles(session: AsyncSession) -> RoleListResponse:
    """كل الأدوار مع صلاحياتها ونطاقها وعدد حامليها — بثلاثة استعلامات ثابتة.

    ⚠️ **ثلاثة استعلامات لأي عدد من الأدوار**، لا استعلامين لكل دور: الأدوار
    والصلاحيات والنطاق والعدّ تُجلب جماعياً ثم تُجمَّع في الذاكرة. حلقة على
    الأدوار كانت تُنتج 1+3N استعلاماً — وهو فرق لا يظهر بسبعة أدوار ويظهر
    فوراً بعد أول عشرين دوراً مخصّصاً.
    """
    roles = await repo.list_roles(session)
    role_ids = [role.id for role in roles]

    permissions = await repo.permissions_by_role_ids(session, role_ids)
    scopes = await repo.scopes_by_role_ids(session, role_ids)
    members = await repo.members_by_role_ids(session, role_ids)

    items = [
        RoleOut(
            id=role.id,
            name=role.name,
            description=role.description,
            is_system=role.is_system,
            severity_max=role.severity_max,
            permissions=permissions.get(role.id, []),
            data_scope_group_ids=scopes.get(role.id, []),
            member_count=members.get(role.id, 0),
            created_at=role.created_at,
        )
        for role in roles
    ]
    return RoleListResponse(items=items, total=len(items))


async def get_role(session: AsyncSession, role_id: uuid.UUID) -> RoleOut:
    role = await _require_role(session, role_id)
    permissions = await repo.permissions_by_role_ids(session, [role.id])
    scopes = await repo.scopes_by_role_ids(session, [role.id])
    members = await repo.members_by_role_ids(session, [role.id])

    return RoleOut(
        id=role.id,
        name=role.name,
        description=role.description,
        is_system=role.is_system,
        severity_max=role.severity_max,
        permissions=permissions.get(role.id, []),
        data_scope_group_ids=scopes.get(role.id, []),
        member_count=members.get(role.id, 0),
        created_at=role.created_at,
    )


async def list_permissions(session: AsyncSession) -> list[PermissionOut]:
    rows = await repo.list_permissions(session)
    return [
        PermissionOut(
            code=row.code, resource=row.resource, action=row.action, description=row.description
        )
        for row in rows
    ]


# ═══════════════════════════════════════════════════════════════════
# الكتابة
# ═══════════════════════════════════════════════════════════════════
async def create_role(
    session: AsyncSession,
    *,
    principal: Principal,
    payload: RoleCreate,
    context: RequestContext | None = None,
) -> RoleOut:
    """يُنشئ دوراً مخصّصاً بصلاحياته — كل التحقّق قبل أي كتابة."""
    if payload.severity_max is not None and payload.severity_max not in _severity_values():
        raise ValidationFailedError(
            f"سقف الخطورة غير صالح: {payload.severity_max}",
            errors=[{"field": "severity_max", "message": "قيمة خارج سلّم الخطورة", "type": "value"}],
        )

    # ⚠️ التعارض يُفحص هنا لرسالة مفهومة، والمنع من `roles.name UNIQUE`.
    # والفحص يشمل الأدوار النظامية تلقائياً لأنها صفوف في الجدول نفسه —
    # فلا يمكن إنشاء دور مخصّص باسم `SuperAdmin`.
    existing = await repo.get_roles_by_names(session, [payload.name])
    if existing:
        raise ConflictError(f"اسم الدور مستخدم بالفعل: {payload.name}")

    permission_ids = await _resolve_permissions(session, payload.permissions)

    role = await repo.create_role(
        session,
        name=payload.name,
        description=payload.description,
        severity_max=payload.severity_max,
    )
    await repo.set_role_permissions(
        session, role_id=role.id, permission_ids=permission_ids
    )

    await record_audit(
        session,
        action=AuditAction.CREATE,
        resource_type="role",
        resource_id=role.id,
        actor=principal,
        after={
            "name": role.name,
            "severity_max": role.severity_max,
            "is_system": False,
            "permissions": sorted(set(payload.permissions)),
        },
        context=context,
    )
    await session.commit()
    return await get_role(session, role.id)


async def set_permissions(
    session: AsyncSession,
    *,
    principal: Principal,
    role_id: uuid.UUID,
    payload: RolePermissionsUpdate,
    context: RequestContext | None = None,
) -> RoleOut:
    """يستبدل صلاحيات دور مخصّص — مع لقطة كاملة قبل وبعد."""
    role = await _require_role(session, role_id)
    _assert_custom_role(role, action="تحرير صلاحيات هذا الدور")

    permission_ids = await _resolve_permissions(session, payload.permissions)
    before = (await repo.permissions_by_role_ids(session, [role.id])).get(role.id, [])

    await repo.set_role_permissions(
        session, role_id=role.id, permission_ids=permission_ids
    )

    await record_audit(
        session,
        # `update` على `role_permission` لا `assign`: هنا نُعدّل **تعريف** دور
        # (ما يستطيعه أي حامله)، و`assign` محفوظة لمنح دور لمستخدم بعينه —
        # وهما سؤالان مختلفان في التحقيق: «ما تغيّر في النموذج؟» مقابل
        # «من مُنح ماذا؟». وخلطهما يجعل فرز وقائع التصعيد يستلزم تحليل
        # `before`/`after` بدل تصفية بفعل واحد.
        action=AuditAction.UPDATE,
        resource_type="role_permission",
        resource_id=role.id,
        actor=principal,
        before={"permissions": sorted(before)},
        after={"permissions": sorted(set(payload.permissions))},
        context=context,
    )
    await session.commit()
    return await get_role(session, role.id)
