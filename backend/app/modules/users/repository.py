"""وصول وحدة إدارة المستخدمين إلى PostgreSQL.

━━━ لا منطق هنا ━━━

كل دالة تُنفّذ استعلاماً أو تُعدّل صفّاً وتُعيده. القرارات — من يُمنع، ومتى
يُبطل، وماذا يُدقَّق — في `service.py`. ووحدة تُختبَر بلا قاعدة بيانات تحتاج
منطقها معزولاً عن الاستعلامات.

━━━ ملاحظة على `deleted_at` في كل استعلام ━━━

كل دالة هنا تُضيف `deleted_at IS NULL` ما لم يكن الغرض صراحةً رؤية المحذوف
(`get_user_including_deleted`). والسبب أن الحذف الناعم بلا شرط في الاستعلام
**ليس حذفاً**: الصفّ يبقى ظاهراً في كل قائمة، فيظنّ المسؤول أن الحذف لم
يعمل — أو أسوأ، يمنح حساباً محذوفاً دوراً جديداً.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from datetime import datetime
from typing import cast

from sqlalchemy import Select, bindparam, func, or_, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.constants import SystemRole
from app.db.models.identity import (
    Role,
    User,
    UserRole,
)
from app.db.models.identity import (
    Session as LoginSession,
)

_ESCAPE = "\\"


def _like_pattern(term: str) -> str:
    """يُهرّب محارف البدائل في `LIKE` قبل بناء النمط.

    ━━━ ⚠️ ليست حماية من حقن SQL — بل من شيء آخر ━━━

    الاستعلام مُعامَل (`bound parameter`) فالحقن ممتنع أصلاً. لكن `%` و`_`
    **محارف بدائل داخل النمط نفسه**: بحث عن `a_b` بلا تهريب يطابق `axb`
    أيضاً، وبحث عن `%` يطابق **كل** الصفوف. فالمستخدم يظنّ أنه بحث عن نصّ
    فحصل على المخزون كله — وهو عطل صامت لا خطأ.
    """
    return term.replace(_ESCAPE, _ESCAPE * 2).replace("%", f"{_ESCAPE}%").replace("_", f"{_ESCAPE}_")


# ═══════════════════════════════════════════════════════════════════
# القراءة
# ═══════════════════════════════════════════════════════════════════
def _apply_filters(
    statement: Select[tuple[User]],
    *,
    search: str | None,
    is_active: bool | None,
    is_locked: bool | None,
    role_id: uuid.UUID | None,
) -> Select[tuple[User]]:
    """المرشّحات في موضع واحد — لأن العدّ والجلب يجب أن يتطابقا.

    ⚠️ تكرار المرشّحات في استعلامين (واحد للصفوف وآخر للعدّ) هو الخطأ الذي
    يُنتج `total = 37` مع 12 صفّاً معروضاً. توحيدها هنا يجعل التطابق بحكم
    البناء لا بحكم المراجعة.
    """
    statement = statement.where(User.deleted_at.is_(None))

    if search:
        pattern = f"%{_like_pattern(search.strip())}%"
        statement = statement.where(
            or_(
                User.username.ilike(pattern, escape=_ESCAPE),
                User.email.ilike(pattern, escape=_ESCAPE),
                User.full_name.ilike(pattern, escape=_ESCAPE),
            )
        )

    if is_active is not None:
        statement = statement.where(User.is_active.is_(is_active))
    if is_locked is not None:
        statement = statement.where(User.is_locked.is_(is_locked))
    if role_id is not None:
        statement = statement.where(
            User.id.in_(select(UserRole.user_id).where(UserRole.role_id == role_id))
        )

    return statement


async def list_users(
    session: AsyncSession,
    *,
    search: str | None = None,
    is_active: bool | None = None,
    is_locked: bool | None = None,
    role_id: uuid.UUID | None = None,
    offset: int = 0,
    limit: int = 50,
) -> tuple[list[User], int]:
    """صفحة مستخدمين + العدد الكلّي المطابق للمرشّحات."""
    filters = {
        "search": search,
        "is_active": is_active,
        "is_locked": is_locked,
        "role_id": role_id,
    }

    rows = await session.execute(
        _apply_filters(select(User), **filters)
        .order_by(User.username)
        .offset(offset)
        .limit(limit)
    )

    # `count()` على استعلام مُرشَّح — لا `len(rows)`: الأول يقيس المطابق كله
    # في قاعدة البيانات، والثاني يقيس الصفحة الحالية فيُنتج `has_next` كاذباً.
    total = await session.execute(
        _apply_filters(select(func.count()).select_from(User), **filters)
    )
    return list(rows.scalars().all()), int(total.scalar_one())


async def get_user(session: AsyncSession, user_id: uuid.UUID) -> User | None:
    """حساب حيّ بمُعرّفه — المحذوف ناعماً **لا** يُطابق."""
    result = await session.execute(
        select(User).where(User.id == user_id, User.deleted_at.is_(None))
    )
    return result.scalar_one_or_none()


async def get_user_by_username(session: AsyncSession, username: str) -> User | None:
    """حساب حيّ باسم الدخول — مطابقة تامة حسّاسة لحالة الأحرف.

    ⚠️ لا `lower(username) = lower(:input)`: الفهرس الفريد الجزئي
    `uq_users_username_active` حسّاس لحالة الأحرف، فقد يوجد `Ahmed` و`ahmed`
    كحسابين. والمطابقة غير الحسّاسة تجعل اسماً واحداً مُدخَلاً يطابق حسابين،
    فيستطيع من يعرف اسم زميله أن يحاول الدخول إلى حسابه هو.
    """
    result = await session.execute(
        select(User).where(User.username == username, User.deleted_at.is_(None))
    )
    return result.scalar_one_or_none()


async def get_user_by_username_including_deleted(
    session: AsyncSession, username: str
) -> User | None:
    """يشمل المحذوف — لتشخيص «الاسم محجوز» عند فشل الإدراج.

    ⚠️ ليست دالة قرار: المنع يأتي من الفهرس الفريد الجزئي في قاعدة البيانات،
    وهذه تُنتج **رسالة مفهومة** بدل خطأ قيد خام. فلا يُبنى عليها منع.

    (والاسم المحذوف ناعماً **لا** يحجز الاسم فعلاً — شرط الفهرس `deleted_at
    IS NULL` يحرّره. فوجود صفّ محذوف هنا لا يعني أن الإنشاء سيفشل، بل يعني
    أن رسالة الخطأ — إن جاءت — يمكن أن تشرح السبب.)
    """
    result = await session.execute(select(User).where(User.username == username))
    return result.scalar_one_or_none()


async def get_user_by_email(session: AsyncSession, email: str) -> User | None:
    result = await session.execute(
        select(User).where(User.email == email, User.deleted_at.is_(None))
    )
    return result.scalar_one_or_none()


async def roles_by_user_ids(
    session: AsyncSession, user_ids: list[uuid.UUID]
) -> dict[uuid.UUID, list[str]]:
    """أدوار كل مستخدم في الصفحة — **استعلام واحد** لا استعلام لكل صفّ.

    حلقة على صفوف الصفحة تُنتج N+1 استعلاماً (50 مستخدماً = 51 استعلاماً
    لكل نداء قائمة) — وهو الفرق بين قائمة تُفتح ولحظة انتظار محسوسة.
    """
    if not user_ids:
        return {}

    result = await session.execute(
        select(UserRole.user_id, Role.name)
        .join(Role, Role.id == UserRole.role_id)
        .where(UserRole.user_id.in_(user_ids))
        .order_by(Role.name)
    )

    mapping: dict[uuid.UUID, list[str]] = {user_id: [] for user_id in user_ids}
    for user_id, role_name in result.all():
        mapping[user_id].append(role_name)
    return mapping


async def get_roles_by_names(session: AsyncSession, names: list[str]) -> list[Role]:
    """يترجم أسماء أدوار إلى صفوفها — **ويُفشل الطلب إن جهل اسماً**.

    ⚠️ إسقاط الأسماء المجهولة بدل رفضها كان يُنشئ حساباً بلا دور: المسؤول
    يظنّ أنه منح `SOC_Analyst_L1` وقد كتبها `soc-analyst-l1`، فيخرج المستخدم
    بلا أي صلاحية وبلا رسالة خطأ. الرفض يجعل الخطأ ظاهراً في نداء واحد.
    """
    if not names:
        return []
    result = await session.execute(select(Role).where(Role.name.in_(names)))
    return list(result.scalars().all())


async def permission_codes_by_role_ids(
    session: AsyncSession, role_ids: list[uuid.UUID]
) -> dict[uuid.UUID, set[str]]:
    """صلاحيات الأدوار المطلوبة للتحقق من أن الفاعل مخوّل بمنحها."""
    if not role_ids:
        return {}
    statement = text(
        "SELECT rp.role_id, permissions.code "
        "FROM role_permissions AS rp "
        "JOIN permissions ON permissions.id = rp.permission_id "
        "WHERE rp.role_id IN :role_ids"
    ).bindparams(bindparam("role_ids", expanding=True))
    result = await session.execute(
        statement,
        {"role_ids": role_ids},
    )
    permissions: dict[uuid.UUID, set[str]] = {role_id: set() for role_id in role_ids}
    rows = cast(Sequence[tuple[uuid.UUID, str]], result.tuples().all())
    for role_id, code in rows:
        permissions[role_id].add(code)
    return permissions


# ═══════════════════════════════════════════════════════════════════
# الكتابة — إضافة الصفّ فقط، والإيداع مسؤولية الخدمة
# ═══════════════════════════════════════════════════════════════════
async def create_user(
    session: AsyncSession,
    *,
    username: str,
    email: str,
    password_hash: str,
    full_name: str | None,
    now: datetime,
) -> User:
    user = User(
        username=username,
        email=email,
        password_hash=password_hash,
        full_name=full_name,
        password_changed_at=now,
        is_active=True,
    )
    session.add(user)
    # `flush` لا `commit`: نحتاج `user.id` لبناء صفوف الأدوار وسجل التدقيق
    # في المعاملة نفسها. والخدمة تُودع في النهاية — فلا يظهر حساب بلا تدقيق.
    await session.flush()
    return user


async def set_user_roles(
    session: AsyncSession,
    *,
    user_id: uuid.UUID,
    role_ids: list[uuid.UUID],
    granted_by: uuid.UUID | None,
) -> None:
    """يستبدل أدوار المستخدم — حذف ثم إدراج، في معاملة واحدة.

    ⚠️ **الحذف قبل الإدراج لا دمجاً**: عملية «حدّد الأدوار» دلالتها الاستبدال
    الكامل، لا الإضافة. والدمج الصامت يجعل منح صلاحية قراراً لا رجعة فيه من
    الواجهة — وهو عكس ما يحتاجه مسؤول يُجرّد حساباً من الصلاحيات عند إنهاء
    خدمة موظّف.

    و`granted_by` يُحدَّث مع كل منح جديد: بعد استبدال الأدوار يصبح المنح
    الأخير هو الوصف الصادق لمن يملكها الآن.
    """
    await session.execute(UserRole.__table__.delete().where(UserRole.user_id == user_id))
    if not role_ids:
        return

    session.add_all(
        UserRole(user_id=user_id, role_id=role_id, granted_by=granted_by)
        for role_id in role_ids
    )


async def unlock(user: User) -> None:
    """يرفع القفل ويُصفّر العدّاد — تصفير العدّاد جزء من «إلغاء القفل».

    بدونه يبقى `failed_attempts` عند الحدّ، فأول محاولة فاشلة بعد الفتح
    تُقفل الحساب من جديد — أي أن «إلغاء القفل» لم يُلغِ شيئاً عملياً.
    """
    user.is_locked = False
    user.locked_until = None
    user.failed_attempts = 0


async def soft_delete(session: AsyncSession, user: User, *, now: datetime) -> None:
    """حذف ناعم + تعطيل + إبطال كل الجلسات.

    ━━━ ⚠️ ولا يُعدَّل نصّ الاسم ولا البريد ━━━

    لأن الفهرسَين الفريدَين الجزئيَّين (`uq_users_username_active` و
    `uq_users_email_active`) شرطهما `deleted_at IS NULL`، فالاسمان يتحرّران
    تلقائياً بمجرّد وضع الطابع. وإضافة لاحقة مثل `ahmed__deleted` كانت
    **تُفسد سجل التدقيق**: الصفوف القديمة تشير إلى المستخدم بمُعرّفه، لكن
    أي تحقيق يقرأ الاسم يجد اسماً لم يُستخدم قطّ.

    ━━━ ولماذا يبقى الصفّ أصلاً؟ ━━━

    لأن `login_audit.user_id` و`audit_log.user_id` بقيد `RESTRICT` — فالحذف
    الفعلي **مرفوض من قاعدة البيانات**، وهو رفض مقصود: سجل تدقيق يشير إلى
    فاعل غير موجود سجل ناقص لا يستطيع أحد تفسيره.
    """
    user.deleted_at = now
    user.is_active = False
    # الجلسات تُبطل هنا لا في الخدمة: الحساب المحذوف يجب ألا يبقى له وصول
    # صالح حتى لو نُسي الإبطال في مسار آخر — والحذف هو اللحظة التي لا يصحّ
    # فيها الاعتماد على انتباه المستدعي.
    await revoke_all_sessions(session, user.id, now=now)


async def revoke_all_sessions(
    session: AsyncSession, user_id: uuid.UUID, *, now: datetime
) -> int:
    """يُبطل كل جلسات المستخدم بـ`UPDATE` واحد — لا حلقة على الصفوف."""
    result = await session.execute(
        update(LoginSession)
        .where(LoginSession.user_id == user_id, LoginSession.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    return int(result.rowcount or 0)


async def count_active_super_admins(
    session: AsyncSession, *, excluding: uuid.UUID | None = None
) -> int:
    """عدد الحسابات الحيّة المُفعَّلة التي تحمل دور `SuperAdmin`.

    ⚠️ `excluding` ليست تحسيناً: هي ما يجعل السؤال «هل سيبقى مسؤول بعد هذا
    التغيير؟» بدل «كم مسؤولاً يوجد الآن؟». من دونها يُمنع المسؤول من تعطيل
    نفسه حتى لو وُجد غيره، أو يُسمح له بتعطيل الأخير لأنه عدّ نفسه.
    """
    statement = (
        select(func.count())
        .select_from(User)
        .join(UserRole, UserRole.user_id == User.id)
        .join(Role, Role.id == UserRole.role_id)
        .where(
            User.deleted_at.is_(None),
            User.is_active.is_(True),
            Role.name == str(SystemRole.SUPER_ADMIN),
        )
    )
    if excluding is not None:
        statement = statement.where(User.id != excluding)

    result = await session.execute(statement)
    return int(result.scalar_one())


async def user_holds_role(
    session: AsyncSession, *, user_id: uuid.UUID, role_name: str
) -> bool:
    result = await session.execute(
        select(func.count())
        .select_from(UserRole)
        .join(Role, Role.id == UserRole.role_id)
        .where(UserRole.user_id == user_id, Role.name == role_name)
    )
    return int(result.scalar_one()) > 0
