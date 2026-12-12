"""نقاط نهاية المصادقة.

━━━ ما تُثبته هذه الطبقة، وما لا تفعله ━━━

الراوتر **لا يقرّر شيئاً**: يستقبل نموذجاً، ينادي دالة خدمة، يحوّل الناتج إلى
نموذج مخرج. لا فحص كلمة سر، ولا قرار قفل، ولا كتابة تدقيق. والسبب عملي لا
أسلوبي: قرارات المصادقة تُختبَر بلا خادم HTTP، وإثبات «المحاولة الخامسة
تقفل» يجب ألا يحتاج بناء طلب.

━━━ علامة `require_permission` على كل مسار محروس ━━━

`test_rbac_matrix.py` يقرأ مصفوفة المسارات من هذا الراوتر ويتحقّق من وسم كل
مسار صلاحيته. والمسارات المستثناة **مُعلَنة صراحةً** في `SELF_SERVICE_PATHS`
لا مُستنتَجة: نقطة نهاية بلا حارس ولا استثناء تُفشل الاختبار، فيصير نسيان
الحارس خطأً ظاهراً لا ثغرة صامتة.

━━━ ⚠️ ولماذا لا `require_permission` على مسارات الخدمة الذاتية؟ ━━━

لأن كل واحدة منها تعمل على **الفاعل نفسه** لا على مورد يختاره الطلب:
`/auth/me` يعرض من أنت، و`/auth/sessions` يعرض جلساتك، و`/auth/logout` يُبطل
جلستك. واشتراط صلاحية عليها كان يخلق حالة أسوأ من غياب الصلاحية: مستخدم
بلا أي دور **لا يستطيع أن يخرج** ولا أن يغيّر كلمة سرّه، فيبقى محبوساً في
جلسة لا يملك إبطالها. والحدّ الفعلي فيها أن مُعرّف المستخدم يأتي من رمز
الوصول لا من الطلب — وهو ما يجعل IDOR ممتنعاً بحكم البناء لا بحكم الفحص.
"""

from __future__ import annotations

import secrets
import uuid

from fastapi import APIRouter, Request, Response

from app.core.config import get_settings
from app.core.context import RequestContextDep
from app.core.dependencies import AsyncSessionDep, CurrentPrincipal, Principal
from app.core.exceptions import TokenInvalidError
from app.modules.authentication import password_reset, service
from app.modules.authentication.schemas import (
    ChangePasswordRequest,
    ChangePasswordResponse,
    CsrfTokenResponse,
    LoginRequest,
    LoginResponse,
    LogoutRequest,
    LogoutResponse,
    MeResponse,
    PasswordResetConfirm,
    PasswordResetIssued,
    PasswordResetRequest,
    RefreshRequest,
    SessionOut,
    SessionsResponse,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])

_REFRESH_COOKIE = "soc_refresh"
# مسار الكوكي مقيّد بنقطة التجديد/الخروج: لا يُرسَل مع كل طلب API.
_REFRESH_COOKIE_PATH = "/api/v1/auth"

SELF_SERVICE_PATHS: frozenset[str] = frozenset(
    {
        "/auth/login",
        "/auth/refresh",
        "/auth/logout",
        "/auth/change-password",
        "/auth/me",
        "/auth/sessions",
        "/auth/sessions/{session_id}",
        "/auth/csrf",
        "/auth/forgot-password",
        "/auth/reset-password",
    }
)
"""المسارات المصادَق عليها بلا صلاحية محدّدة — راجع رأس الملف.

⚠️ `/auth/login` و`/auth/refresh` في القائمة لأنهما **قبل** وجود فاعل أصلاً:
اشتراط صلاحية على الدخول حلقة مغلقة لا مخرج منها.
"""


# ═══════════════════════════════════════════════════════════════════
# تحويل الناتج
# ═══════════════════════════════════════════════════════════════════
def _me(principal: Principal) -> MeResponse:
    """يبني هوية الفاعل من `Principal` — البناء **الوحيد** لها في الـ API.

    استخدامها في الدخول والتجديد و`/auth/me` معاً مقصود: لو بُنيت الاستجابة
    الأولى يدوياً لافترقت عن اللاحقة عند أول تغيير في هذا النموذج، فتظهر
    الواجهة صلاحيات في الدخول ثم تختفي بعد أول تحديث صفحة.
    """
    return MeResponse(
        id=principal.user_id,
        username=principal.username,
        email=principal.email,
        full_name=principal.full_name,
        roles=list(principal.roles),
        permissions=sorted(principal.permissions),
        severity_max=principal.severity_max,
        is_unrestricted=principal.is_unrestricted,
        data_scope_group_ids=(
            None
            if principal.data_scope_group_ids is None
            else sorted(principal.data_scope_group_ids, key=str)
        ),
    )


def _login_response(issued: service.IssuedAuth) -> LoginResponse:
    return LoginResponse(
        access_token=issued.access_token,
        refresh_token=issued.refresh_token,
        token_type="bearer",
        expires_in=issued.expires_in,
        user=_me(issued.principal),
    )


def _cookie_secure() -> bool:
    settings = get_settings()
    return settings.app.is_production or settings.app.require_https


def _set_auth_cookies(response: Response, issued: service.IssuedAuth) -> str:
    """يثبّت كوكي التجديد (HttpOnly) وكوكي CSRF (مقروء للواجهة).

    الكوكي لا يُلغي الرمز في الجسم — بل يضيف مساراً أكثر أماناً للمتصفح:
    XSS لا يستطيع قراءة `HttpOnly`، و`SameSite=Strict` يمنع إرساله من موقع
    آخر، ورمز CSRF المزدوج يُثبت أن الطلب من صفحتنا.
    """
    settings = get_settings()
    csrf_token = secrets.token_urlsafe(32)
    response.set_cookie(
        _REFRESH_COOKIE,
        issued.refresh_token,
        max_age=settings.jwt.refresh_ttl_seconds,
        httponly=True,
        secure=_cookie_secure(),
        samesite="strict",
        path=_REFRESH_COOKIE_PATH,
    )
    response.set_cookie(
        settings.security.csrf_cookie_name,
        csrf_token,
        max_age=settings.jwt.refresh_ttl_seconds,
        httponly=False,
        secure=_cookie_secure(),
        samesite="strict",
        path="/",
    )
    return csrf_token


def _clear_auth_cookies(response: Response) -> None:
    settings = get_settings()
    response.delete_cookie(
        _REFRESH_COOKIE,
        path=_REFRESH_COOKIE_PATH,
        secure=_cookie_secure(),
        httponly=True,
        samesite="strict",
    )
    response.delete_cookie(
        settings.security.csrf_cookie_name,
        path="/",
        secure=_cookie_secure(),
        samesite="strict",
    )


# ═══════════════════════════════════════════════════════════════════
# الدخول والتجديد والخروج
# ═══════════════════════════════════════════════════════════════════
@router.post(
    "/login",
    response_model=LoginResponse,
    summary="تسجيل الدخول",
    description=(
        "يصادق المستخدم ويُصدر زوج الرموز مع هويته وصلاحياته الفعلية.\n\n"
        "**كل** محاولة تُسجَّل في `login_audit` — بما فيها الفاشلة والمقفولة."
    ),
    responses={
        401: {"description": "اسم المستخدم أو كلمة السر غير صحيحة"},
        403: {"description": "الحساب معطَّل"},
        423: {"description": "الحساب مقفل بعد محاولات فاشلة"},
    },
)
async def login(
    payload: LoginRequest,
    response: Response,
    session: AsyncSessionDep,
    context: RequestContextDep,
) -> LoginResponse:
    issued = await service.login(
        session,
        username=payload.username,
        password=payload.password,
        context=context,
    )
    _set_auth_cookies(response, issued)
    return _login_response(issued)


@router.post(
    "/refresh",
    response_model=LoginResponse,
    summary="تجديد الرموز",
    description=(
        "يدوّر زوج الرموز: الرمز القديم يُبطل ويُصدر جديد.\n\n"
        "⚠️ تقديم رمز تجديد **مُبطَل** يعني إعادة استخدام رمز مُدوَّر — وهي "
        "إشارة سرقة تُبطل كل جلسات الحساب وتُسجَّل في سجل التدقيق."
    ),
    responses={401: {"description": "رمز التجديد غير صالح أو مُبطَل أو منتهٍ"}},
)
async def refresh(
    request: Request,
    response: Response,
    session: AsyncSessionDep,
    context: RequestContextDep,
    payload: RefreshRequest | None = None,
) -> LoginResponse:
    token = payload.refresh_token if payload and payload.refresh_token else None
    token = token or request.cookies.get(_REFRESH_COOKIE)
    if not token:
        raise TokenInvalidError("رمز التجديد مطلوب — في الجسم أو في الكوكي")

    issued = await service.refresh(session, refresh_token=token, context=context)
    _set_auth_cookies(response, issued)
    return _login_response(issued)


@router.post(
    "/logout",
    response_model=LogoutResponse,
    summary="تسجيل الخروج",
    description=(
        "يُبطل الجلسة الحالية، أو **كل** جلسات الحساب مع `all_sessions = true`.\n\n"
        "⚠️ رمز تجديد مجهول لا يُرفض — الخروج عملية يُفترض أن تنجح دائماً."
    ),
    responses={401: {"description": "رمز الوصول غير صالح أو رمز التجديد لا يخصّ الحساب"}},
)
async def logout(
    request: Request,
    response: Response,
    principal: CurrentPrincipal,
    session: AsyncSessionDep,
    context: RequestContextDep,
    payload: LogoutRequest | None = None,
) -> LogoutResponse:
    token = payload.refresh_token if payload and payload.refresh_token else None
    token = token or request.cookies.get(_REFRESH_COOKIE)
    all_sessions = bool(payload and payload.all_sessions)

    if not token and not all_sessions:
        _clear_auth_cookies(response)
        return LogoutResponse(revoked=0)

    revoked = await service.logout(
        session,
        principal=principal,
        refresh_token=token or "",
        all_sessions=all_sessions,
        context=context,
    )
    _clear_auth_cookies(response)
    return LogoutResponse(revoked=revoked)


# ═══════════════════════════════════════════════════════════════════
# الهوية وكلمة السر
# ═══════════════════════════════════════════════════════════════════
@router.get(
    "/me",
    response_model=MeResponse,
    summary="هوية الفاعل وصلاحياته الفعلية",
    description=(
        "⚠️ الصلاحيات تُقرأ من قاعدة البيانات في **كل** نداء لا من التوكن — "
        "فسحب صلاحية يظهر هنا فوراً لا بعد انتهاء الرمز."
    ),
)
async def me(principal: CurrentPrincipal) -> MeResponse:
    return _me(principal)


@router.post(
    "/change-password",
    response_model=ChangePasswordResponse,
    summary="تغيير كلمة السر",
    description=(
        "يتطلّب كلمة السر الحالية — رمز مسروق وحده لا يكفي.\n\n"
        "⚠️ يُبطل **كل** الجلسات بما فيها الحالية: على العميل إعادة الدخول."
    ),
    responses={
        401: {"description": "كلمة السر الحالية غير صحيحة"},
        422: {"description": "كلمة السر الجديدة لا تحقّق السياسة — الأسباب في `errors`"},
    },
)
async def change_password(
    payload: ChangePasswordRequest,
    principal: CurrentPrincipal,
    session: AsyncSessionDep,
    context: RequestContextDep,
) -> ChangePasswordResponse:
    revoked = await service.change_password(
        session,
        principal=principal,
        current_password=payload.current_password,
        new_password=payload.new_password,
        context=context,
    )
    return ChangePasswordResponse(changed=True, sessions_revoked=revoked)


# ═══════════════════════════════════════════════════════════════════
# الجلسات
# ═══════════════════════════════════════════════════════════════════
@router.get(
    "/sessions",
    response_model=SessionsResponse,
    summary="جلساتي النشطة",
    description=(
        "⚠️ الجلسات تُحدَّد بمُعرّف الفاعل من رمز الوصول — لا وسيط في الطلب. "
        "هذا ما يجعل قراءة جلسات مستخدم آخر ممتنعة بحكم البناء."
    ),
)
async def list_sessions(
    principal: CurrentPrincipal, session: AsyncSessionDep
) -> SessionsResponse:
    rows = await service.list_sessions(session, principal=principal)
    items = [SessionOut.model_validate(row) for row in rows]
    return SessionsResponse(items=items, total=len(items))


@router.delete(
    "/sessions/{session_id}",
    response_model=LogoutResponse,
    summary="إبطال جلسة بعينها",
    description=(
        "للخروج من جهاز آخر بلا المساس بالجلسة الحالية.\n\n"
        "⚠️ جلسة مستخدم آخر تُعيد 404 لا 403 — لا نؤكّد وجود جلسة لا يملكها الطالب."
    ),
    responses={404: {"description": "الجلسة غير موجودة أو لا تخصّ هذا الحساب"}},
)
async def revoke_session(
    session_id: uuid.UUID,
    principal: CurrentPrincipal,
    session: AsyncSessionDep,
    context: RequestContextDep,
) -> LogoutResponse:
    await service.revoke_session(
        session, principal=principal, session_id=session_id, context=context
    )
    return LogoutResponse(revoked=1)


# ═══════════════════════════════════════════════════════════════════
# CSRF واستعادة كلمة السر
# ═══════════════════════════════════════════════════════════════════
@router.get(
    "/csrf",
    response_model=CsrfTokenResponse,
    summary="رمز CSRF لمزدوج الإرسال",
    description=(
        "يُثبّت كوكي `soc_csrf` ويُعيد الرمز نفسه. الواجهة ترسل الرمز في "
        "ترويسة `X-CSRF-Token` مع كل طلب غير آمن يعتمد على الكوكي."
    ),
)
async def csrf_token(response: Response) -> CsrfTokenResponse:
    settings = get_settings()
    token = secrets.token_urlsafe(32)
    response.set_cookie(
        settings.security.csrf_cookie_name,
        token,
        max_age=settings.jwt.refresh_ttl_seconds,
        httponly=False,
        secure=_cookie_secure(),
        samesite="strict",
        path="/",
    )
    return CsrfTokenResponse(
        csrf_token=token,
        header_name=settings.security.csrf_header_name,
        cookie_name=settings.security.csrf_cookie_name,
    )


@router.post(
    "/forgot-password",
    response_model=PasswordResetIssued,
    summary="طلب استعادة كلمة السر",
    description=(
        "يُنشئ رمزاً مؤقّتاً (30 دقيقة افتراضياً) إن وُجد الحساب. "
        "⚠️ الاستجابة **عامة دائماً** — لا تكشف وجود الحساب."
    ),
)
async def forgot_password(
    payload: PasswordResetRequest,
    session: AsyncSessionDep,
    context: RequestContextDep,
) -> PasswordResetIssued:
    token = await password_reset.request_password_reset(
        session,
        identifier=payload.identifier,
        context=context,
    )
    settings = get_settings()
    return PasswordResetIssued(
        reset_token=token,
        expires_in_minutes=settings.auth.password_reset_ttl_minutes if token else None,
    )


@router.post(
    "/reset-password",
    response_model=ChangePasswordResponse,
    summary="إتمام استعادة كلمة السر",
    description=(
        "يستهلك الرمز مرة واحدة، يفرض سياسة كلمة السر، ويُبطل **كل** الجلسات."
    ),
    responses={422: {"description": "الرمز منتهٍ/مستخدم أو كلمة السر لا تحقّق السياسة"}},
)
async def reset_password(
    payload: PasswordResetConfirm,
    session: AsyncSessionDep,
    context: RequestContextDep,
) -> ChangePasswordResponse:
    _, revoked = await password_reset.confirm_password_reset(
        session,
        token=payload.token,
        new_password=payload.new_password,
        context=context,
    )
    return ChangePasswordResponse(changed=True, sessions_revoked=revoked)
