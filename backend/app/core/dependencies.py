"""طبقة المصادقة والصلاحيات — من طلب HTTP إلى `Principal`.

━━━ القرار المركزي في هذا الملف ━━━

**التوكن لا يحمل الصلاحيات، والتزامن معها فوري.** رمز الوصول يحمل `sub`
و`jti` فقط، وتُقرأ الأدوار والصلاحيات من PostgreSQL في كل طلب. الثمن استعلام
إضافي لكل طلب، والمكسب أن سحب صلاحية من مستخدم **يسري فوراً** لا بعد انتهاء
توكنه.

البديل الشائع — تضمين الصلاحيات في التوكن — يجعل الصلاحية المسحوبة سارية
حتى 15 دقيقة كاملة. وهو فرق يُسأل عنه في أي مراجعة أمنية، وثمن إغلاقه
استعلام على جدول بحجم 10³–10⁵ صفّ.

━━━ ⚠️ ثلاثة قرارات تُسأل عنها في المناقشة ━━━

**١. القفل (`is_locked`) لا يقطع الجلسات القائمة — التعطيل (`is_active`) يقطعها.**

السبب أن القفل يُفعَّل بمحاولات فاشلة، وأي مهاجم يعرف اسم مستخدم يستطيع أن
يُقفل حسابه عن قصد بإرسال 5 كلمات سر خاطئة. ولو قطع القفل الجلسات القائمة،
لتحوّل حارس ضد التخمين إلى **أداة حرمان من الخدمة ضد المستخدم نفسه**. أما
التعطيل فقرار إداري صريح غايته سحب الوصول، فيسري على الجلسات القائمة فوراً.

**٢. لا يوجد تجاوز ضمني لـ`SuperAdmin`.**

`SuperAdmin` يملك كل الصلاحيات **لأنها مزروعة له في `role_permissions`**، لا
لأن الكود يستثنيه. ولو أضفنا `if is_super_admin: return True`، لصار اختبار
مصفوفة RBAC يمرّ لأسباب لا علاقة لها بالصلاحيات المزروعة — أي يصير الاختبار
يُثبت نفسه لا يُثبت النظام.

**٣. عنوان العميل يُقرأ من الاتصال لا من `X-Forwarded-For`.**

الترويسة يكتبها العميل، فتزويرها يجعل سجل التدقيق يشير إلى جهاز بريء.
وسجل تدقيق قابل للتزوير أسوأ من سجل بلا عنوان — لأن الأول يُبنى عليه قرار.

━━━ ملاحظة على حدود الطبقات ━━━

يستورد هذا الملف من `app.db` (الجداول والجلسة) كما يفعل `core/health.py`
و`core/audit.py` — والقاعدة في المشروع أن **`core` لا يستورد من `modules`
ولا من `api`**، لا أنها لا ترى قاعدة البيانات.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated

from fastapi import Depends, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.constants import ActorType, AlertSeverity, Permission
from app.core.exceptions import (
    AccountDisabledError,
    AuthenticationError,
    PermissionDeniedError,
    TokenInvalidError,
)
from app.core.security import decode_access_token
from app.db.models.identity import (
    Permission as PermissionRow,
    Role,
    RoleDataScope,
    RolePermission,
    User,
    UserRole,
)
from app.db.seed import SYSTEM_GROUP_ALL_ID
from app.db.session import get_db_session

# ترتيب الخطورة مُشتقّ من ترتيب الإعلان في `AlertSeverity` لا مكتوب نصاً:
# إضافة درجة أعلى مستقبلاً تمدّد السلّم تلقائياً بدل أن تبقى خارج المقارنة.
_SEVERITY_RANK: dict[str, int] = {
    member.value: index for index, member in enumerate(AlertSeverity)
}


class AuthMethod(StrEnum):
    """كيف تمّت المصادقة.

    ⚠️ ليست في `constants.py` عن قصد: تلك مفردات **عقد** تُخزَّن في أعمدة
    وتُقيَّد بقيود `CHECK` وتُسلَّم للمشروعين 2 و3. وهذه قيمة داخلية لا تُخزَّن
    ولا تُسلَّم — بل تُدقَّق عبر `audit_log.actor_type` الذي له تعداده الخاص.
    """

    BEARER = "bearer"
    API_KEY = "api_key"


# ═══════════════════════════════════════════════════════════════════
# الفاعل
# ═══════════════════════════════════════════════════════════════════
@dataclass(frozen=True, slots=True)
class Principal:
    """هوية الطلب: من هو، وبماذا يملك، وعلى أي بيانات.

    كائن **غير قابل للتعديل** (`frozen`) عمداً: يُنشأ مرة في الاعتمادية
    ويُمرَّر إلى الخدمات، ولو كان قابلاً للتعديل لأمكن لوحدة أن تُوسّع
    صلاحياتها في منتصف الطلب — بلا أثر في سجل التدقيق، لأن التدقيق يقرأ
    الحالة النهائية لا لحظة القرار.

    وهو مطابق لـ`ActorLike` في `core/audit.py` **بنيوياً**: يملك
    `user_id` و`api_key_id` و`actor_type`، فيُمرَّر إلى `record_audit(actor=...)`
    بلا استيراد متبادل بين الملفين.
    """

    user_id: uuid.UUID
    username: str
    email: str | None
    full_name: str | None
    roles: tuple[str, ...]
    permissions: frozenset[str]
    severity_max: str | None
    data_scope_group_ids: frozenset[uuid.UUID] | None
    access_jti: str | None = None
    actor_type: ActorType = ActorType.USER
    api_key_id: uuid.UUID | None = None
    auth_method: AuthMethod = AuthMethod.BEARER

    # ─── الصلاحيات ────────────────────────────────────────────────
    def has(self, permission: Permission | str) -> bool:
        return str(permission) in self.permissions

    def has_all(self, *permissions: Permission | str) -> bool:
        return all(self.has(permission) for permission in permissions)

    def has_any(self, *permissions: Permission | str) -> bool:
        return any(self.has(permission) for permission in permissions)

    def missing(self, *permissions: Permission | str) -> list[str]:
        """الصلاحيات الناقصة — تُسمّى في رسالة 403 وفي سجل التدقيق."""
        return [str(p) for p in permissions if not self.has(p)]

    # ─── نطاق البيانات ───────────────────────────────────────────
    @property
    def is_unrestricted(self) -> bool:
        """`None` يعني بلا قيد — لا يعني «لا يرى شيئاً».

        ⚠️ التمييز بين `None` و`frozenset()` هو **كل** قاعدة الفشل المُغلق:
        `None` = مفتوح صراحةً بمجموعة `grp-all`، و`∅` = دور بلا نطاق مزروع
        فلا يرى شيئاً. عكس أحدهما يقلب النظام: الأول يحجب `SuperAdmin` عن
        كل شيء، والثاني يمنح كل محلّل رؤية كل الأصول.
        """
        return self.data_scope_group_ids is None

    def can_see_group(self, asset_group_id: uuid.UUID) -> bool:
        if self.data_scope_group_ids is None:
            return True
        return asset_group_id in self.data_scope_group_ids

    # ─── سقف الخطورة ─────────────────────────────────────────────
    def allows_severity(self, severity: AlertSeverity | str) -> bool:
        """هل يسمح سقف الدور بهذه الخطورة؟ `None` = بلا سقف."""
        if self.severity_max is None:
            return True
        ceiling = _SEVERITY_RANK.get(self.severity_max)
        requested = _SEVERITY_RANK.get(str(severity))
        if ceiling is None or requested is None:
            return True
        return requested <= ceiling


# ═══════════════════════════════════════════════════════════════════
# قراءة الصلاحيات من قاعدة البيانات
# ═══════════════════════════════════════════════════════════════════
async def _load_permission_codes(session: AsyncSession, user_id: uuid.UUID) -> frozenset[str]:
    """صلاحيات المستخدم الفعلية — اتحاد صلاحيات كل أدواره.

    `DISTINCT` ضروري لا تحسين: مستخدم بدورين يشتركان في `events:read` يُنتج
    صفّين، والمجموعة تُخفي التكرار — لكن الاستعلام بلا `DISTINCT` يُنقل
    صفوفاً زائدة عبر الشبكة في كل طلب.
    """
    result = await session.execute(
        select(PermissionRow.code)
        .join(RolePermission, RolePermission.permission_id == PermissionRow.id)
        .join(UserRole, UserRole.role_id == RolePermission.role_id)
        .where(UserRole.user_id == user_id)
        .distinct()
    )
    return frozenset(result.scalars().all())


async def _load_roles(
    session: AsyncSession, user_id: uuid.UUID
) -> list[tuple[uuid.UUID, str, str | None]]:
    """أدوار المستخدم مع سقف خطورة كل دور — `(id, name, severity_max)`."""
    result = await session.execute(
        select(Role.id, Role.name, Role.severity_max)
        .join(UserRole, UserRole.role_id == Role.id)
        .where(UserRole.user_id == user_id)
    )
    return [(row[0], row[1], row[2]) for row in result.all()]


async def _load_data_scope(
    session: AsyncSession, role_ids: list[uuid.UUID]
) -> frozenset[uuid.UUID] | None:
    """مجموعات الأصول التي يراها المستخدم — أو `None` إن كان غير مقيَّد.

    ━━━ قاعدة الفشل المُغلق ━━━

    دور بلا صفّ واحد في `role_data_scopes` **لا يرى شيئاً**. والمجموعة
    `grp-all` وحدها تعني «المخزون كله» فتُترجم إلى `None`.

    ولاحظ أن الشرط مطبَّق على **مجموع أدوار المستخدم** لا على كل دور منفرداً:
    مستخدم بدور مقيَّد ودور مفتوح يرى كل شيء، لأن الاتحاد هو دلالة الصلاحيات
    في RBAC — والدور المفتوح مَنَحَه ذلك صراحةً.

    ⚠️ الاعتماد على `SYSTEM_GROUP_ALL_ID` صريحاً لا على «كل الأصول أعضاء في
    `grp-all`»: العضوية الثانية نتيجة يُنتجها إنشاء الأصول في المرحلة 7، ولا
    يصحّ أن يعتمد قرار أمني على ثبات سلوك لم يُنفَّذ بعد. المعنى هنا **معلَن**
    لا **مُستنتَج**.
    """
    if not role_ids:
        return frozenset()

    result = await session.execute(
        select(RoleDataScope.asset_group_id).where(RoleDataScope.role_id.in_(role_ids))
    )
    group_ids = set(result.scalars().all())

    if SYSTEM_GROUP_ALL_ID in group_ids:
        return None
    return frozenset(group_ids)


def _combine_severity_ceiling(roles: list[tuple[uuid.UUID, str, str | None]]) -> str | None:
    """أوسع سقف بين الأدوار — ولا سقف إن كان أيّ منها بلا سقف.

    `None` يعني «بلا سقف» فالفوز له: من مُنح دوراً غير مقيَّد فقد مُنح ذلك
    صراحةً، وإبقاء السقف الأضيق كان سيجعل منح دور أوسع بلا أثر.
    """
    ceilings = [severity for _, _, severity in roles]
    if not ceilings or any(ceiling is None for ceiling in ceilings):
        return None
    return max(
        (ceiling for ceiling in ceilings if ceiling is not None),
        key=lambda severity: _SEVERITY_RANK.get(severity, 0),
    )


# ═══════════════════════════════════════════════════════════════════
# الاعتماديات
# ═══════════════════════════════════════════════════════════════════
def _bearer_token(request: Request) -> str:
    """يستخرج رمز الوصول من ترويسة `Authorization` — RFC 6750 §2.1.

    كل رفض هنا `AuthenticationError` (401) لا `TokenInvalidError` (401 أيضاً
    لكن بـ`error_slug` مختلف): غياب الترويسة أو سوء صيغتها خطأ **عميل**،
    و`token-invalid` تعني «توكن قُدِّم ورُفض» — والفرق يظهر في سجل الدخول
    عند تحليل محاولات الوصول المرفوضة.
    """
    header = request.headers.get("Authorization")
    if not header:
        raise AuthenticationError("ترويسة Authorization مطلوبة")

    scheme, _, credentials = header.partition(" ")
    if scheme.lower() != "bearer" or not credentials.strip():
        raise AuthenticationError("صيغة الترويسة يجب أن تكون: Bearer <token>")

    return credentials.strip()


async def get_current_principal(
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> Principal:
    """يبني `Principal` من رمز الوصول — الاعتمادية التي تحمي كل نقطة محميّة.

    الطلب المرفوض يخرج بـ401 مع ترويسة `WWW-Authenticate` من معالج
    الاستثناءات، ولا يصل إلى الخدمة إطلاقاً.
    """
    claims = decode_access_token(_bearer_token(request))

    try:
        user_id = uuid.UUID(str(claims["sub"]))
    except (KeyError, ValueError) as exc:
        # `sub` مفقود أو ليس UUID. لا يحدث مع توكن أصدرناه نحن — ولو حدث
        # فالمفتاح المستخدم للتوقيع ليس مفتاحنا، أو أن صيغة الرمز تغيّرت
        # بلا ترحيل. كلاهما «توكن غير صالح» لا «خادم معطوب».
        raise TokenInvalidError("مُعرّف المستخدم في التوكن غير صالح") from exc

    user = await session.get(User, user_id)
    if user is None or user.deleted_at is not None:
        # حساب محذوف أو غير موجود: توكن صالح لحساب لم يعد قائماً. الردّ 401
        # عام لا 404 — لا نؤكّد وجود الحساب ولا غيابه لمن يحمل توكناً مسروقاً.
        raise AuthenticationError("الحساب غير موجود")

    if not user.is_active:
        raise AccountDisabledError("هذا الحساب معطَّل — راجع مسؤول النظام")

    # ⚠️ القفل **لا** يُفحص هنا عن قصد: راجع القرار (١) في رأس الملف.
    # فحصه كان يحوّل حارس التخمين إلى أداة حرمان من الخدمة ضد المستخدم.

    return await build_principal(session, user, access_jti=claims.get("jti"))


async def build_principal(
    session: AsyncSession, user: User, *, access_jti: str | None = None
) -> Principal:
    """يبني `Principal` من صفّ مستخدم — نقطة البناء **الوحيدة**.

    ━━━ ⚠️ لماذا دالة عامة لا كوداً داخل `get_current_principal`؟ ━━━

    لأن لتسجيل الدخول المسار نفسه تماماً: بعد التحقّق من كلمة السر يجب أن
    تُبنى الهوية بنفس الاستعلامات ونفس القواعد. ولو كان البناء مكتوباً في
    مكانين لصار تعديل أحدهما — إضافة نطاق، أو تغيير دلالة سقف الخطورة —
    سارياً على المسار المحمي وحده، فتُبنى جلسة الدخول بقواعد قديمة **بلا أي
    خطأ ظاهر**. توحيد البناء يجعل الاستجابة الأولى للدخول والاستجابة اللاحقة
    لـ`/auth/me` متطابقتين بحكم البنية لا بحكم المراجعة.

    ولا يُرفع هنا `is_active` ولا القفل: من ينادي هذه الدالة **بعد** أن
    قرّر أن الحساب صالح (`get_current_principal` فحص التعطيل، و`login` فحص
    القفل والتعطيل). تكرار الفحص كان يجعل موضع القرار غامضاً.
    """
    roles = await _load_roles(session, user.id)
    role_ids = [role_id for role_id, _, _ in roles]

    return Principal(
        user_id=user.id,
        username=user.username,
        email=user.email,
        full_name=user.full_name,
        roles=tuple(name for _, name, _ in roles),
        permissions=await _load_permission_codes(session, user.id),
        severity_max=_combine_severity_ceiling(roles),
        data_scope_group_ids=await _load_data_scope(session, role_ids),
        access_jti=str(access_jti) if access_jti else None,
    )


CurrentPrincipal = Annotated[Principal, Depends(get_current_principal)]
AsyncSessionDep = Annotated[AsyncSession, Depends(get_db_session)]


# ═══════════════════════════════════════════════════════════════════
# حارس الصلاحية
# ═══════════════════════════════════════════════════════════════════
def require_permission(
    *required: Permission | str, any_of: bool = False
) -> Callable[[Principal], Awaitable[Principal]]:
    """اعتمادية تفرض صلاحية — أو أكثر — على نقطة النهاية.

    الاستخدام:

        @router.get("/assets", dependencies=[Depends(require_permission("assets:read"))])
        async def list_assets(...): ...

    أو للوصول إلى الفاعل داخل المعالج:

        principal: Annotated[Principal, Depends(require_permission("assets:read"))]

    ━━━ ⚠️ العَلَم المخفيّ `required_permissions` ━━━

    الدالة تُوسم بالصلاحيات المطلوبة، ويقرأ اختبار مصفوفة RBAC هذا الوسم من
    كائن المسار. الغرض: أن يُثبت الاختبار أن **كل** نقطة نهاية محروسة
    بالصلاحية المقصودة — لا أن بعضها محروس وبعضها منسيّ. ونقطة نهاية بلا
    وسم يفشل الاختبار عليها، فيصير النسيان خطأً ظاهراً لا ثغرة صامتة.

    ━━━ أي دلالة؟ ━━━

    الافتراضي «كل الصلاحيات» (AND) وهو الغالب. و`any_of=True` تعني «واحدة
    تكفي» — للحالات المزدوجة مثل «`audit:read` أو `system:admin`». والفصل
    صريح لا دالة ثانية، لأن الفرق كلمة واحدة لا مفهومان، ودالتان متشابهتان
    تُقرأ إحداهما مكان الأخرى بسهولة.
    """

    async def _guard(principal: CurrentPrincipal) -> Principal:
        if any_of:
            if principal.has_any(*required):
                return principal
            raise PermissionDeniedError(
                f"إحدى هذه الصلاحيات مطلوبة: {' أو '.join(str(p) for p in required)}",
                required_permissions=[str(p) for p in required],
                missing_permissions=principal.missing(*required),
            )

        missing = principal.missing(*required)
        if missing:
            # الرفض يسمّي الأولى الناقصة في `detail` ويسجّل الكل في `extra`:
            # المستخدم يقرأ سبباً واحداً، والمحقق يرى الصورة كاملة.
            raise PermissionDeniedError(
                f"الصلاحية المطلوبة غير متوفّرة: {missing[0]}",
                required_permissions=[str(p) for p in required],
                missing_permissions=missing,
            )
        return principal

    # `setattr` لا `_guard.required_permissions = ...`: mypy يرفض إسناد وسم
    # إلى دالة مُعرَّفة داخل دالة، والوسم يحتاجه اختبار المصفوفة.
    setattr(_guard, "required_permissions", tuple(str(p) for p in required))  # noqa: B010
    setattr(_guard, "any_of", any_of)  # noqa: B010
    return _guard


def require_any_permission(
    *required: Permission | str,
) -> Callable[[Principal], Awaitable[Principal]]:
    """اختصار `require_permission(..., any_of=True)` — أوضح في موضع الاستخدام."""
    return require_permission(*required, any_of=True)


# ═══════════════════════════════════════════════════════════════════
# أدوات مشتركة للوحدات
# ═══════════════════════════════════════════════════════════════════
def now_utc() -> datetime:
    """الزمن الحالي بتوقيت UTC واعياً — كل أزمنة المشروع UTC.

    ⚠️ `datetime.now()` بلا `tzinfo` يُخزَّن في عمود `DateTime(timezone=True)`
    كأنه UTC، فيفسد الفرق الحسابي بمقدار إزاحة المنطقة **بلا خطأ ولا تحذير**.
    """
    return datetime.now(UTC)
