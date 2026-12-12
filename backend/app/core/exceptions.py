"""استثناءات التطبيق ومعالجاتها — بصيغة RFC 9457 Problem Details.

كل خطأ يعيده الـ API له الشكل نفسه:

    {
      "type": "https://soc-platform.local/errors/not-found",
      "title": "Not Found",
      "status": 404,
      "detail": "الأصل asset-0042 غير موجود",
      "instance": "/api/v1/assets/asset-0042",
      "trace_id": "8f2c1a..."
    }

السبب في توحيد الشكل: المستهلك الآلي (المشروعان 2 و3 والواجهة) يتعامل مع
شكل واحد، و`trace_id` يجعل أي خطأ قابلاً للتتبّع في السجلات فوراً.

قاعدة أمنية: تفاصيل الأخطاء الداخلية **لا تُسرَّب** في الإنتاج. الاستثناء
الوحيد هو وضع التطوير (`SOC_DEBUG=true`) حيث تُعرض للتشخيص.
"""

from __future__ import annotations

from typing import Any

import structlog
from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.config import get_settings
from app.core.logging import get_logger

logger = get_logger(__name__)

PROBLEM_JSON = "application/problem+json"
ERROR_TYPE_BASE = "https://soc-platform.local/errors"


class ProblemDetail(BaseModel):
    """جسم استجابة الخطأ الموحّد (RFC 9457)."""

    type: str = Field(default="about:blank", description="معرّف نوع الخطأ")
    title: str = Field(description="وصف مختصر لا يتغيّر")
    status: int = Field(description="رمز حالة HTTP")
    detail: str | None = Field(default=None, description="شرح خاص بهذه الواقعة")
    instance: str | None = Field(default=None, description="مسار الطلب الذي سبّب الخطأ")
    trace_id: str | None = Field(default=None, description="معرّف الطلب للتتبّع في السجلات")
    errors: list[dict[str, Any]] | None = Field(
        default=None, description="تفاصيل أخطاء التحقق حقلاً بحقل"
    )


# ═══════════════════════════════════════════════════════════════════
# استثناءات التطبيق
# ═══════════════════════════════════════════════════════════════════
class AppError(Exception):
    """الأساس لكل استثناءات المجال. لا يُرمى مباشرة — تُرمى وراثاته."""

    status_code: int = status.HTTP_500_INTERNAL_SERVER_ERROR
    title: str = "Internal Server Error"
    error_slug: str = "internal"

    def __init__(self, detail: str | None = None, **extra: Any) -> None:
        self.detail = detail
        self.extra = extra
        super().__init__(detail or self.title)

    @property
    def type_uri(self) -> str:
        return f"{ERROR_TYPE_BASE}/{self.error_slug}"


class NotFoundError(AppError):
    status_code = status.HTTP_404_NOT_FOUND
    title = "Not Found"
    error_slug = "not-found"


class AuthenticationError(AppError):
    status_code = status.HTTP_401_UNAUTHORIZED
    title = "Unauthorized"
    error_slug = "unauthorized"


class TokenExpiredError(AuthenticationError):
    """رمز منتهي الصلاحية — **حالة تشغيل عادية** لا هجوم.

    له `error_slug` خاص به رغم أن رمز حالته 401 كأبيه، لأن الفصل يخدم
    العميل والسجل معاً: العميل يعرف أن عليه التجديد لا إعادة الدخول،
    والمحقق يستطيع فرز انتهاء الصلاحيات الطبيعي عن محاولات التلاعب بدل
    أن يبحث في ضجيج واحد.
    """

    error_slug = "token-expired"


class TokenInvalidError(AuthenticationError):
    """رمز غير صالح: توقيع خاطئ، أو `alg` غير مسموح، أو مُصدِر/جمهور مغاير، أو شكل مشوّه."""

    error_slug = "token-invalid"


class AccountLockedError(AppError):
    """الحساب مقفل مؤقتاً بعد تجاوز عدد المحاولات.

    ━━━ لماذا 423 لا 401؟ ━━━

    لأن 401 تعني «أعد المحاولة باعتماد صحيح»، و423 تعني «الاعتماد قد يكون
    صحيحاً لكن الحساب موقوف الآن». والفرق عملي: إرجاع 401 هنا كان يجعل
    العميل يعيد المحاولة بلا توقّف — فيُطيل القفل ويُغرّق سجل الدخول بمحاولات
    لا معنى لها. ومع 423 يستطيع العميل أن يقول للمستخدم «انتظر 15 دقيقة».
    """

    status_code = status.HTTP_423_LOCKED
    title = "Locked"
    error_slug = "account-locked"


class AccountDisabledError(AppError):
    """حساب معطَّل إدارياً — `is_active = false`.

    ⚠️ **الرسالة لا تفرّق بين «معطَّل» و«كلمة السر خطأ» في الردّ على مُهاجم،
    بل هنا صريحة عن قصد.** السبب: صاحب الحساب المشروع يحتاج أن يعرف أن
    حسابه موقوف لا أن كلمته خطأ — وإلا ظلّ يعيد المحاولة حتى يُقفل حسابه.
    ومن لا يملك الحساب أصلاً تُرفض محاولته بـ401 قبل الوصول إلى هذا الفرع.
    """

    status_code = status.HTTP_403_FORBIDDEN
    title = "Forbidden"
    error_slug = "account-disabled"


class PasswordPolicyError(AppError):
    """كلمة السر لا تحقّق السياسة — الأسباب مفصّلة في `errors`.

    ━━━ لماذا قائمة أسباب لا رسالة واحدة؟ ━━━

    لأن رفضاً يقول «كلمة السر ضعيفة» يترك المستخدم يخمّن أي شرط أخفق:
    الطول؟ الأصناف؟ اسم المستخدم داخلها؟ فيكرّر المحاولة نفسها. والقائمة
    تُغلق الحلقة في محاولة واحدة، وهي أيضاً ما يجعل الرسالة نفسها قابلة
    للترجمة والعرض حقلاً بحقل في الواجهة.
    """

    status_code = status.HTTP_422_UNPROCESSABLE_ENTITY
    title = "Unprocessable Entity"
    error_slug = "password-policy"

    def __init__(self, violations: list[str]) -> None:
        super().__init__(
            "كلمة السر لا تحقّق سياسة التعقيد" if violations else "كلمة السر مرفوضة",
            # الشكل نفسه المستخدم في أخطاء تحقق Pydantic — فيرى العميل شكلاً
            # واحداً لكل «قائمة أسباب» في الـ API، لا شكلين.
            errors=[{"field": "password", "message": v, "type": "policy"} for v in violations],
        )


class PermissionDeniedError(AppError):
    """صلاحية ناقصة — الرسالة **تسمّي الصلاحية المطلوبة**.

    ━━━ ولماذا تسميتها ليست تسريباً؟ ━━━

    لأن المُخاطَب مسجل دخول ويعرف أنه لا يملك العملية؛ وإخفاء اسم الصلاحية
    لا يحميه بشيء — بل يحوّل مشكلة صلاحية إلى تذكرة دعم. أما غير المسجّل
    فيُرفض بـ401 قبل الوصول إلى هنا. والقيمة المسرّبة الوحيدة هي **اسم**
    صلاحية من كتالوج منشور في `authentication/policies/`.
    """

    status_code = status.HTTP_403_FORBIDDEN
    title = "Forbidden"
    error_slug = "forbidden"

    @classmethod
    def for_permission(cls, code: str) -> PermissionDeniedError:
        return cls(f"الصلاحية المطلوبة غير متوفّرة: {code}", required_permission=code)


class ConflictError(AppError):
    status_code = status.HTTP_409_CONFLICT
    title = "Conflict"
    error_slug = "conflict"


class ValidationFailedError(AppError):
    status_code = status.HTTP_422_UNPROCESSABLE_ENTITY
    title = "Unprocessable Entity"
    error_slug = "validation-failed"


class DependencyUnavailableError(AppError):
    status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    title = "Service Unavailable"
    error_slug = "dependency-unavailable"


class RateLimitExceededError(AppError):
    status_code = status.HTTP_429_TOO_MANY_REQUESTS
    title = "Too Many Requests"
    error_slug = "rate-limit-exceeded"


# ═══════════════════════════════════════════════════════════════════
# بناء الاستجابة
# ═══════════════════════════════════════════════════════════════════
def _trace_id() -> str | None:
    """يستخرج معرّف الطلب من سياق structlog — مربوط في الوسيط."""
    values = structlog.contextvars.get_contextvars()
    request_id = values.get("request_id")
    return str(request_id) if request_id else None


def _auth_challenge(exc: AppError) -> dict[str, str] | None:
    """ترويسة `WWW-Authenticate` على استجابات 401 — RFC 6750 §3.

    ━━━ لماذا لا يكفي رمز الحالة 401؟ ━━━

    لأن العميل يعرف من 401 أن الطلب فشل، ولا يعرف **ما يفعل الآن**. وبلا
    `error="invalid_token"` لا يستطيع التمييز بين «انتهت صلاحية توكني
    فليجدّد» و«توكني غير صالح أصلاً فليُخرج المستخدم» — فيختار أحدهما
    تعسّفاً. الاختيار الخاطئ هنا إمّا يُخرج المستخدم كل 15 دقيقة، أو يُبقيه
    في حلقة تجديد بلا نهاية.

    والترويسة جزء من معيار قائم لا اجتهاد: أي عميل HTTP قياسي يستطيع قراءتها.
    """
    if exc.status_code != status.HTTP_401_UNAUTHORIZED:
        return None
    if isinstance(exc, TokenExpiredError):
        return {
            "WWW-Authenticate": (
                'Bearer realm="soc-platform", error="invalid_token", '
                'error_description="access token expired"'
            )
        }
    if isinstance(exc, TokenInvalidError):
        return {"WWW-Authenticate": 'Bearer realm="soc-platform", error="invalid_token"'}
    return {"WWW-Authenticate": 'Bearer realm="soc-platform"'}


def _problem_response(
    *,
    status_code: int,
    title: str,
    type_uri: str,
    detail: str | None,
    instance: str | None,
    errors: list[dict[str, Any]] | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    body = ProblemDetail(
        type=type_uri,
        title=title,
        status=status_code,
        detail=detail,
        instance=instance,
        trace_id=_trace_id(),
        errors=errors,
    )
    return JSONResponse(
        status_code=status_code,
        content=body.model_dump(exclude_none=True),
        media_type=PROBLEM_JSON,
        headers=headers,
    )


# ═══════════════════════════════════════════════════════════════════
# التسجيل
# ═══════════════════════════════════════════════════════════════════
def register_exception_handlers(app: FastAPI) -> None:
    """يسجّل كل معالجات الاستثناءات. يُنادى مرة واحدة في مصنع التطبيق."""

    @app.exception_handler(AppError)
    async def _handle_app_error(request: Request, exc: AppError) -> JSONResponse:
        # أخطاء المجال متوقّعة — تُسجَّل كتحذير لا كخطأ
        logger.warning(
            "app_error",
            error_type=exc.error_slug,
            status_code=exc.status_code,
            detail=exc.detail,
            path=request.url.path,
        )
        return _problem_response(
            status_code=exc.status_code,
            title=exc.title,
            type_uri=exc.type_uri,
            detail=exc.detail,
            instance=request.url.path,
            # `PasswordPolicyError` تضع أسبابها في `extra["errors"]` —
            # وقراءتها هنا هي ما يجعل القائمة تصل العميل فعلاً لا تُبنى وتُهمَل.
            errors=exc.extra.get("errors"),
            headers=_auth_challenge(exc),
        )

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        """أخطاء تحقق Pydantic — تُعرض حقلاً بحقل مع مسار الحقل."""
        logger.info("request_validation_failed", path=request.url.path, error_count=len(exc.errors()))
        errors = [
            {
                "field": ".".join(str(part) for part in err.get("loc", ())),
                "message": err.get("msg", ""),
                "type": err.get("type", ""),
            }
            for err in exc.errors()
        ]
        return _problem_response(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            title="Unprocessable Entity",
            type_uri=f"{ERROR_TYPE_BASE}/validation-failed",
            detail="فشل التحقق من صحة البيانات المُرسَلة",
            instance=request.url.path,
            errors=errors,
        )

    @app.exception_handler(StarletteHTTPException)
    async def _handle_http_exception(
        request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        """أخطاء Starlette/FastAPI المدمجة (404 مسار، 405 طريقة...) — تُوحَّد."""
        slug = {
            401: "unauthorized",
            403: "forbidden",
            404: "not-found",
            405: "method-not-allowed",
            429: "rate-limit-exceeded",
        }.get(exc.status_code, "http-error")

        return _problem_response(
            status_code=exc.status_code,
            title=str(exc.detail) if isinstance(exc.detail, str) else "HTTP Error",
            type_uri=f"{ERROR_TYPE_BASE}/{slug}",
            detail=None,
            instance=request.url.path,
            # 401 المرفوعة من Starlette/FastAPI (مثل HTTPBearer بلا ترويسة)
            # تحتاج الترويسة نفسها — وإلا اختلف ردّ 401 حسب من رفعه.
            headers={"WWW-Authenticate": 'Bearer realm="soc-platform"'}
            if exc.status_code == status.HTTP_401_UNAUTHORIZED
            else None,
        )

    @app.exception_handler(Exception)
    async def _handle_unexpected(request: Request, exc: Exception) -> JSONResponse:
        """أي استثناء غير متوقّع — يُسجَّل كاملاً، ويُعاد للمستخدم مُقتضباً."""
        settings = get_settings()
        logger.exception(
            "unhandled_exception",
            path=request.url.path,
            method=request.method,
            error_type=type(exc).__name__,
        )
        return _problem_response(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            title="Internal Server Error",
            type_uri=f"{ERROR_TYPE_BASE}/internal",
            # التفاصيل الداخلية لا تُسرَّب إلا في التطوير
            detail=f"{type(exc).__name__}: {exc}" if settings.app.debug else None,
            instance=request.url.path,
        )
