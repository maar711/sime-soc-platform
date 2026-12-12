"""منطق إدارة المستخدمين — الإنشاء والتعديل والحالة والأدوار.

━━━ ⚠️ الحارسان اللذان يحرسان المنصة من نفسها ━━━

**١. لا يعطّل أحدٌ نفسه ولا يحذفها.** مسؤول يضغط «تعطيل» على حسابه يفقد
الوصول فوراً (التعطيل يقطع الجلسات)، ويبقى **بلا مخرج**: لا يستطيع الدخول
لإعادة تفعيل نفسه، ولا يوجد حساب آخر بالضرورة. وهو خطأ يقع بضغطة واحدة في
واجهة تسرد المستخدمين بلا تمييز الحساب الحالي.

**٢. لا يُسحب آخر `SuperAdmin` من المنصة.** تعطيل آخر مسؤول مفعَّل، أو
تسجيل خروجه من دوره، أو حذفه — كلها تُنتج منصة **بلا مسؤول**، ولا سبيل
للخروج من تلك الحالة عبر الـ API أصلاً: من يستطيع منح دور مسؤول هو مسؤول.
المخرج الوحيد أمر CLI على الخادم — أي أن خطأً في الواجهة يتطلّب تدخّلاً
تشغيلياً. الحارسان معاً يمنعان ذلك بحكم البناء لا بحكم الانتباه.

━━━ ملاحظة على موضع القرار ━━━

الحارسان يعتمدان على **من ينفّذ** (الفاعل) لا على **ما يُطلب** — وهذا ما
يجعل موضعهما الخدمة لا الراوتر: الراوتر يعرف الطلب، والخدمة تعرف الفاعل
والحالة معاً.
"""

from __future__ import annotations

import secrets
import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit
from app.core.constants import ActorType, AuditAction, SystemRole
from app.core.context import RequestContext
from app.core.dependencies import Principal, now_utc
from app.core.exceptions import (
    ConflictError,
    NotFoundError,
    PasswordPolicyError,
    PermissionDeniedError,
)
from app.core.security import hash_password, password_policy_violations
from app.db.models.identity import Role, User
from app.modules.users import repository as repo
from app.modules.users.schemas import (
    UserCreate,
    UserCreatedResponse,
    UserListResponse,
    UserOut,
    UserRolesUpdate,
    UserUpdate,
)

# طول كلمة السر المُولَّدة تلقائياً. 24 حرفاً من `token_urlsafe` ≈ 144 بت
# عشوائية — أي أن تخمينها مستحيل عملياً، فلا حاجة لفرض «تغيير أول دخول».
_GENERATED_PASSWORD_BYTES = 18


def _generated_password() -> str:
    """كلمة سر عشوائية قوية — تُعاد مرة واحدة ولا تُخزَّن نصاً.

    ⚠️ لا تُطبع في أي سجل ولا تُكتب في `audit_log`: كلمة السر التي تظهر في
    سجل تسجيل التطبيق تصير جزءاً من السجل الدائم. تُعاد في جسم الاستجابة
    **فقط**، وعلى المسؤول أن ينقلها بنفسه.
    """
    return secrets.token_urlsafe(_GENERATED_PASSWORD_BYTES)


def _snapshot(user: User) -> dict[str, object]:
    """لقطة قابلة للتدقيق من صفّ المستخدم — **بلا أي حقل سرّي**.

    ⚠️ دالة واحدة لكل مواضع التدقيق عن قصد: لو بُنيت اللقطة في كل موضع
    يدوياً، لأضاف موضع واحد `password_hash` أو`mfa_secret` في `after`،
    ولسجّل سجلُ التدقيق مادة كسر لكل حساب — وهي تسريب لا يُكتشف إلا بقراءة
    السجل نفسه، أي بعد فوات الوقت.

    وموضع واحد يجعل إضافة عمود جديد سؤالاً واحداً: «أيُدقَّق أم لا؟» — بدل
    أن يُضاف تلقائياً في موضع وينسى في آخر.
    """
    return {
        "id": str(user.id),
        "username": user.username,
        "email": user.email,
        "full_name": user.full_name,
        "is_active": user.is_active,
        "is_locked": user.is_locked,
        "failed_attempts": user.failed_attempts,
        "locked_until": str(user.locked_until) if user.locked_until else None,
    }


async def _assert_assignable_roles(
    session: AsyncSession, principal: Principal, roles: list[Role]
) -> None:
    """A user may grant only permissions they currently hold themselves."""
    role_ids = [role.id for role in roles]
    permissions_by_role = await repo.permission_codes_by_role_ids(session, role_ids)
    missing = sorted(
        {
            permission
            for permissions in permissions_by_role.values()
            for permission in permissions
            if permission not in principal.permissions
        }
    )
    if missing:
        raise PermissionDeniedError.for_permission(missing[0])


# ═══════════════════════════════════════════════════════════════════
# الحارسان
# ═══════════════════════════════════════════════════════════════════
def _assert_not_self(principal: Principal, target_id: uuid.UUID, *, action: str) -> None:
    """يمنع الفاعل من تعطيل/حذف حسابه هو.

    ⚠️ الرفض 409 لا 403: الفاعل **يملك** الصلاحية فعلاً، والرفض سببه حالة
    النظام لا نقص الصلاحية. وخلطهما يجعل المراجع يبحث عن دور ناقص غير موجود.
    """
    if principal.user_id == target_id:
        raise ConflictError(
            f"لا يمكنك {action} حسابك الحالي — استخدم حساب مسؤول آخر",
            reason="self_target",
        )


async def _assert_super_admin_remains(
    session: AsyncSession, target: User, *, action: str
) -> None:
    """يمنع العملية إن كانت تُخرج آخر `SuperAdmin` فعّال من المنصة.

    الشرط مركّب لا بسيط، وكل جزء منه ضروري:

        `target.is_active`  ← إن كان معطَّلاً أصلاً فهو غير محسوب
        `user_holds_role`   ← إن لم يكن مسؤولاً فلا علاقة له بالأمر
        `excluding=target`  ← «كم مسؤولاً يبقى بعد هذا التغيير؟»

    والاستعلام يشترط `is_active`، فالحساب المعطَّل لا يُحتسب — وهو الصواب:
    مسؤول معطَّل لا يستطيع الدخول، فلا يُخرج المنصة من حالة «بلا مسؤول».
    """
    if not target.is_active:
        return
    if not await repo.user_holds_role(
        session, user_id=target.id, role_name=str(SystemRole.SUPER_ADMIN)
    ):
        return
    if await repo.count_active_super_admins(session, excluding=target.id) > 0:
        return

    raise ConflictError(
        f"لا يمكن {action} — هذا آخر حساب مسؤول مُفعَّل في المنصة. "
        "امنح دور SuperAdmin لحساب آخر أولاً.",
        reason="last_super_admin",
    )


# ═══════════════════════════════════════════════════════════════════
# الإنشاء
# ═══════════════════════════════════════════════════════════════════
async def create_user(
    session: AsyncSession,
    *,
    principal: Principal,
    payload: UserCreate,
    context: RequestContext | None = None,
) -> UserCreatedResponse:
    """ينشئ حساباً عبر الـ API — الفاعل مسؤول مُصادَق."""
    user, initial_password = await _create_user_row(
        session,
        username=payload.username,
        email=str(payload.email),
        full_name=payload.full_name,
        password=payload.password,
        role_names=list(payload.roles),
        actor=principal,
        context=context,
    )
    await session.commit()

    result = await _to_out(session, user)
    return UserCreatedResponse(**result.model_dump(), initial_password=initial_password)


async def bootstrap_user(
    session: AsyncSession,
    *,
    username: str,
    email: str,
    full_name: str | None,
    password: str | None,
    role_names: list[str],
) -> UserCreatedResponse:
    """ينشئ **أول** حساب في منصة فارغة — بلا فاعل بشري.

    ━━━ لماذا هذه نقطة الدخول الوحيدة خارج الـ API؟ ━━━

    لأن منصةً بلا حساب لا يستطيع أحد الدخول إليها، ولا يوجد مسؤول يملك
    `users:admin` ليُنشئ أول مسؤول. فالحلقة مغلقة بالبناء، ولا تفتحها إلا
    عملية تعمل على الخادم نفسه — وهي `app/cli.py`، لا مسار مكشوف في الـ API.

    ━━━ ولماذا لا يُنشئ حساباً `SuperAdmin` افتراضياً؟ ━━━

    لأن الدور يُمرَّر من الأمر لا يُفرض هنا. `SuperAdmin` هو ما تمرّره
    الوثائق، لكن الدالة لا تعرف ذلك — فحصرُه هنا كان يمنع «أول حساب محلّل»
    في تثبيت أُعدّ لدور واحد، ويجعل القرار مخفياً في الكود بدل أن يكون
    مكتوباً في الأمر الذي نُفِّذ.

    ━━━ و`actor=None` يعني ماذا في سجل التدقيق؟ ━━━

    `ActorType.SYSTEM` مع `user_id = NULL`. ونسبةُ الفعل إلى مستخدم ما كانت
    ستكذب مرّتين: تُشير إلى حساب لم يفعل، وتُخفي أن الإنشاء جاء من طرفية
    الخادم — وهو فرق جوهري في أي تحقيق («هل أُنشئ هذا الحساب من اللوحة أم
    من الخادم؟»). ولذلك يُدقَّق الفعل ولا يُسقَط: واقعة إنشاء حساب أول
    مسؤول من أخطر ما يُسجَّل.

    ⚠️ `granted_by` يبقى `NULL` معه، لأن العمود يشير إلى مُعرّف مستخدم —
    ولا مستخدم هنا. و`NULL` أصدق من الإشارة إلى المسؤول الذي يُنشَأ الآن
    (وهو لا يملك بعدُ الصلاحية التي منحها لنفسه).
    """
    user, initial_password = await _create_user_row(
        session,
        username=username,
        email=email,
        full_name=full_name,
        password=password,
        role_names=role_names,
        actor=None,
        context=None,
    )
    await session.commit()

    result = await _to_out(session, user)
    return UserCreatedResponse(**result.model_dump(), initial_password=initial_password)


async def _create_user_row(
    session: AsyncSession,
    *,
    username: str,
    email: str,
    full_name: str | None,
    password: str | None,
    role_names: list[str],
    actor: Principal | None,
    context: RequestContext | None,
) -> tuple[User, str | None]:
    """قلب الإنشاء: التحقّق، ثم الصفّ، ثم الأدوار، ثم التدقيق — بلا إيداع.

    ⚠️ **موضع واحد للقواعد** لا موضعان. مسار الـ API (`create_user`) ومسار
    طرفية الخادم (`bootstrap_user`) يفترقان في **الفاعل** فقط: من يُنسب
    إليه الفعل، وهل يُملأ `granted_by`. وأي قاعدة أخرى — سياسة كلمة السر،
    رفض الدور المجهول، فحص التعارض — مشتركة بالبناء لا بالمراجعة.

    وخطورة الفصل أن تُنسى قاعدة في أحد المسارين: طرفية الخادم هي المسار
    الذي **لا يخضع لحرّاس الـ API**، فلو كُتبت قواعده مستقلة لتجاوزت سياق
    كلمة السر مثلاً — وأول حساب في المنصة هو آخر حساب يُقبل بسياسة ضعيفة.

    الترتيب مقصود: **كل** التحقّق قبل أي كتابة، فطلب مرفوض لا يترك صفّاً
    ولا سطر تدقيق. عكس الترتيب كان يُنتج حساباً بلا دور عند اسم دور مكتوب
    خطأً — وهو حساب يبدو سليماً ولا يستطيع فعل شيء.
    """
    now = now_utc()

    roles = await repo.get_roles_by_names(session, role_names)
    if len(roles) != len(set(role_names)):
        known = {role.name for role in roles}
        unknown = sorted(set(role_names) - known)
        raise NotFoundError(f"أدوار غير معروفة: {', '.join(unknown)}")
    if actor is not None:
        await _assert_assignable_roles(session, actor, roles)

    initial_password: str | None = None
    if password:
        violations = password_policy_violations(password, username=username, email=email)
        if violations:
            raise PasswordPolicyError(violations)
        raw_password = password
    else:
        initial_password = _generated_password()
        raw_password = initial_password

    # ⚠️ التعارض يُفحص هنا لرسالة مفهومة، والمنع الفعلي من الفهرس الفريد
    # الجزئي في قاعدة البيانات — فسباق طلبين متزامنين لا يمرّ بسبب هذا
    # الفحص، بل لأن قاعدة البيانات ترفض الثاني. الفحص هنا شرحٌ لا حارس.
    if await repo.get_user_by_username(session, username) is not None:
        raise ConflictError(f"اسم المستخدم مستخدم بالفعل: {username}")
    if await repo.get_user_by_email(session, email) is not None:
        raise ConflictError(f"البريد مستخدم بالفعل: {email}")

    user = await repo.create_user(
        session,
        username=username,
        email=email,
        password_hash=hash_password(raw_password),
        full_name=full_name,
        now=now,
    )
    await repo.set_user_roles(
        session,
        user_id=user.id,
        role_ids=[role.id for role in roles],
        granted_by=actor.user_id if actor else None,
    )

    await record_audit(
        session,
        action=AuditAction.CREATE,
        resource_type="user",
        resource_id=user.id,
        actor=actor,
        # ⚠️ `actor_type` صريح عند غياب الفاعل بدل الاعتماد على الافتراضي في
        # `record_audit`: القارئ هنا يجب أن يعرف أن الفعل يُنسب إلى النظام
        # بلا أن يفتح ملفاً آخر ليتأكّد أي افتراضي يُطبَّق.
        actor_type=ActorType.SYSTEM if actor is None else None,
        after={**_snapshot(user), "roles": sorted(role_names)},
        context=context,
    )
    return user, initial_password


# ═══════════════════════════════════════════════════════════════════
# القراءة
# ═══════════════════════════════════════════════════════════════════
def _build_out(user: User, roles: list[str]) -> UserOut:
    """يبني `UserOut` من صفّ وأدواره — نقطة البناء الوحيدة للعرض.

    ⚠️ حقلاً حقلاً لا `from_attributes` على `User`: ذاك يسحب كل عمود موجود،
    فيصير **إضافة عمود سرّي إلى الجدول إضافةً تلقائية إلى الاستجابة**. البناء
    الصريح يجعل أي تسريب يحتاج تعديلاً في هذا السطر بالذات — أي قراراً
    مكتوباً لا سهواً.

    وتشترك فيها ثلاثة مسارات (المفردة، والصفحة، وما يعقب كل كتابة): لو بُنيت
    الاستجابات في كل موضع لظهر الحقل الجديد في بعضها واختفى في غيرها، فتختلف
    استجابة الإنشاء عن استجابة القراءة لنفس الحساب.
    """
    return UserOut(
        id=user.id,
        username=user.username,
        email=user.email,
        full_name=user.full_name,
        is_active=user.is_active,
        is_locked=user.is_locked,
        failed_attempts=user.failed_attempts,
        locked_until=user.locked_until,
        last_login_at=user.last_login_at,
        password_changed_at=user.password_changed_at,
        mfa_enabled=user.mfa_enabled,
        roles=roles,
        created_at=user.created_at,
        updated_at=user.updated_at,
    )


async def _to_out(session: AsyncSession, user: User) -> UserOut:
    """`_build_out` لمستخدم واحد — مع استعلام أدواره."""
    roles = await repo.roles_by_user_ids(session, [user.id])
    return _build_out(user, roles.get(user.id, []))


async def list_users(
    session: AsyncSession,
    *,
    search: str | None = None,
    is_active: bool | None = None,
    is_locked: bool | None = None,
    role_id: uuid.UUID | None = None,
    page: int = 1,
    page_size: int = 50,
) -> UserListResponse:
    rows, total = await repo.list_users(
        session,
        search=search,
        is_active=is_active,
        is_locked=is_locked,
        role_id=role_id,
        offset=(page - 1) * page_size,
        limit=page_size,
    )

    # استعلام واحد لأدوار الصفحة كلها — لا استعلام لكل صفّ (N+1).
    role_map = await repo.roles_by_user_ids(session, [row.id for row in rows])

    return UserListResponse(
        items=[_build_out(row, role_map.get(row.id, [])) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
        # ⚠️ العدد مشتقّ من `total` لا من `len(items)`: الصفحة الأخيرة ممتلئة
        # تماماً تُنتج `len == page_size` فتبدو «هناك المزيد» وهي الأخيرة.
        has_next=page * page_size < total,
    )


async def get_user(session: AsyncSession, user_id: uuid.UUID) -> UserOut:
    user = await repo.get_user(session, user_id)
    if user is None:
        raise NotFoundError("المستخدم غير موجود")
    return await _to_out(session, user)


async def _require_user(session: AsyncSession, user_id: uuid.UUID) -> User:
    user = await repo.get_user(session, user_id)
    if user is None:
        raise NotFoundError("المستخدم غير موجود")
    return user


# ═══════════════════════════════════════════════════════════════════
# التعديل
# ═══════════════════════════════════════════════════════════════════
async def update_user(
    session: AsyncSession,
    *,
    principal: Principal,
    user_id: uuid.UUID,
    payload: UserUpdate,
    context: RequestContext | None = None,
) -> UserOut:
    """يُعدّل البريد والاسم الكامل فقط — الحالة لها نقاط نهاية مخصّصة."""
    user = await _require_user(session, user_id)
    before = _snapshot(user)

    if payload.email is not None and str(payload.email) != user.email:
        existing = await repo.get_user_by_email(session, str(payload.email))
        if existing is not None and existing.id != user.id:
            raise ConflictError(f"البريد مستخدم بالفعل: {payload.email}")
        user.email = str(payload.email)

    if payload.full_name is not None:
        user.full_name = payload.full_name

    await record_audit(
        session,
        action=AuditAction.UPDATE,
        resource_type="user",
        resource_id=user.id,
        actor=principal,
        before=before,
        after=_snapshot(user),
        context=context,
    )
    await session.commit()
    return await _to_out(session, user)


async def set_roles(
    session: AsyncSession,
    *,
    principal: Principal,
    user_id: uuid.UUID,
    payload: UserRolesUpdate,
    context: RequestContext | None = None,
) -> UserOut:
    """يستبدل أدوار المستخدم — مع حارس «آخر مسؤول».

    ⚠️ الحارس يُنادى **قبل** الحذف لا بعده: لو نُودي بعده لكان قد حُذف دور
    المسؤول فعلاً ثم رُفض الطلب — والرفض لا يتراجع تلقائياً عن الحذف داخل
    المعاملة إلا إن تُرك الاستثناء يخرج بلا إيداع (وهو ما يحدث هنا). لكن
    الحارس المسبق أوضح في القراءة، ويجعل سبب الرفض مرئياً بلا تحليل مسار
    التراجع.
    """
    user = await _require_user(session, user_id)

    roles = await repo.get_roles_by_names(session, payload.roles)
    if len(roles) != len(set(payload.roles)):
        unknown = sorted(set(payload.roles) - {role.name for role in roles})
        raise NotFoundError(f"أدوار غير معروفة: {', '.join(unknown)}")
    await _assert_assignable_roles(session, principal, roles)

    losing_admin = str(SystemRole.SUPER_ADMIN) not in payload.roles
    if losing_admin:
        await _assert_super_admin_remains(session, user, action="سحب دور المسؤول")

    previous = (await repo.roles_by_user_ids(session, [user.id])).get(user.id, [])

    await repo.set_user_roles(
        session,
        user_id=user.id,
        role_ids=[role.id for role in roles],
        granted_by=principal.user_id,
    )
    await record_audit(
        session,
        # `assign` لا `update`: تغيير الأدوار هو **منح صلاحيات**، وهو السؤال
        # الأول في أي تحقيق تصعيد صلاحية — وتمييزه بفعل خاص يجعل البحث عنه
        # مباشراً بدل تصفية كل تعديلات المستخدمين.
        action=AuditAction.ASSIGN,
        resource_type="user_role",
        resource_id=user.id,
        actor=principal,
        before={"roles": sorted(previous)},
        after={"roles": sorted(payload.roles)},
        context=context,
    )
    await session.commit()
    return await _to_out(session, user)


# ═══════════════════════════════════════════════════════════════════
# الحالة
# ═══════════════════════════════════════════════════════════════════
async def _set_active(
    session: AsyncSession,
    *,
    principal: Principal,
    user_id: uuid.UUID,
    is_active: bool,
    context: RequestContext | None,
) -> UserOut:
    """المنطق المشترك للتفعيل والتعطيل — موضع واحد لأثرهما الجانبي.

    ⚠️ التعطيل **يُبطل كل الجلسات**، والتفعيل لا يفعل شيئاً للجلسات: لا
    جلسات قائمة لحساب معطَّل أصلاً (أُبطلت عند التعطيل، والتجديد يرفض
    الحساب المعطَّل). راجع القرار (٦) في `authentication/README.md`.
    """
    user = await _require_user(session, user_id)
    now = now_utc()

    if is_active:
        if user.is_active:
            # لا تغيير ⇒ لا سطر تدقيق. تسجيل «فُعِّل» لحساب مفعَّل أصلاً يجعل
            # سجل التدقيق يحمل وقائع لم تحدث — وهو أسوأ من نقصه.
            return await _to_out(session, user)
        user.is_active = True
        revoked = 0
    else:
        if not user.is_active:
            return await _to_out(session, user)
        _assert_not_self(principal, user.id, action="تعطيل")
        await _assert_super_admin_remains(session, user, action="تعطيل هذا الحساب")
        user.is_active = False
        revoked = await repo.revoke_all_sessions(session, user.id, now=now)

    await record_audit(
        session,
        action=(
            AuditAction.ACCOUNT_ACTIVATED if is_active else AuditAction.ACCOUNT_DEACTIVATED
        ),
        resource_type="user",
        resource_id=user.id,
        actor=principal,
        before={"is_active": not is_active},
        after={"is_active": is_active, "sessions_revoked": revoked},
        context=context,
    )
    await session.commit()
    return await _to_out(session, user)


async def activate_user(
    session: AsyncSession,
    *,
    principal: Principal,
    user_id: uuid.UUID,
    context: RequestContext | None = None,
) -> UserOut:
    return await _set_active(
        session, principal=principal, user_id=user_id, is_active=True, context=context
    )


async def deactivate_user(
    session: AsyncSession,
    *,
    principal: Principal,
    user_id: uuid.UUID,
    context: RequestContext | None = None,
) -> UserOut:
    return await _set_active(
        session, principal=principal, user_id=user_id, is_active=False, context=context
    )


async def unlock_user(
    session: AsyncSession,
    *,
    principal: Principal,
    user_id: uuid.UUID,
    context: RequestContext | None = None,
) -> UserOut:
    """يرفع القفل يدوياً — بلا حارس «آخر مسؤول».

    ⚠️ ولا سبب لحارس هنا: فتح القفل **يزيد** الوصول ولا ينقصه، فلا يمكن أن
    يُخرج آخر مسؤول من المنصة. إضافة الحارس كانت ستمنع المسؤول الوحيد من
    فتح حسابه المقفل — أي أن حارساً زائداً يمنع الإصلاح بلا أن يمنع ضرراً.
    """
    user = await _require_user(session, user_id)

    if not user.is_locked:
        return await _to_out(session, user)

    before = _snapshot(user)
    await repo.unlock(user)
    await record_audit(
        session,
        action=AuditAction.UPDATE,
        resource_type="user",
        resource_id=user.id,
        actor=principal,
        before=before,
        after=_snapshot(user),
        context=context,
    )
    await session.commit()
    return await _to_out(session, user)


# ═══════════════════════════════════════════════════════════════════
# الحذف
# ═══════════════════════════════════════════════════════════════════
async def delete_user(
    session: AsyncSession,
    *,
    principal: Principal,
    user_id: uuid.UUID,
    context: RequestContext | None = None,
) -> None:
    """حذف ناعم — والصفّ يبقى لأن سجل التدقيق يشير إليه بقيد `RESTRICT`."""
    user = await _require_user(session, user_id)
    now = now_utc()

    _assert_not_self(principal, user.id, action="حذف")
    await _assert_super_admin_remains(session, user, action="حذف هذا الحساب")

    before = _snapshot(user)
    await repo.soft_delete(session, user, now=now)

    await record_audit(
        session,
        action=AuditAction.DELETE,
        resource_type="user",
        resource_id=user.id,
        actor=principal,
        before=before,
        after={"deleted_at": str(now), "is_active": False},
        context=context,
    )
    await session.commit()
