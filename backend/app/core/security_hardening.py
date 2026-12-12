"""التحصين الأمني على مستوى ASGI — رؤوس، HTTPS، CSRF، وحدود الجسم.

كل ما هنا يعمل **قبل** وصول الطلب إلى FastAPI: لا يعرف مسارات المجال ولا
قاعدة البيانات، ويرفض الطلب إن خالف سياسة النقل أو الحجم. الفصل مقصود:
سياسة أمنية في وسيط واحد أوضح من فحوص متناثرة في كل مسار.
"""

from __future__ import annotations

import ipaddress
import json
from urllib.parse import urlsplit

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.config import AppSettings, SecuritySettings, get_settings
from app.core.logging import get_logger

logger = get_logger(__name__)

_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})
_HTTPS_EXEMPT_PREFIXES = (
    "/api/v1/system/health",
    "/healthz",
    "/readyz",
)
_DOCS_PREFIXES = ("/docs", "/redoc", "/openapi.json")
_AUTH_PREFIXES = ("/api/v1/auth",)


def _json_error(
    *,
    status: int,
    title: str,
    detail: str,
    error_slug: str,
    headers: dict[str, str] | None = None,
) -> tuple[bytes, list[tuple[bytes, bytes]]]:
    body = {
        "type": f"https://soc-platform.local/errors/{error_slug}",
        "title": title,
        "status": status,
        "detail": detail,
    }
    raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
    response_headers: list[tuple[bytes, bytes]] = [
        (b"content-type", b"application/problem+json; charset=utf-8"),
        (b"content-length", str(len(raw)).encode("ascii")),
    ]
    for key, value in (headers or {}).items():
        response_headers.append((key.lower().encode("latin-1"), value.encode("latin-1")))
    return raw, response_headers


def _header(scope: Scope, name: str) -> str | None:
    key = name.lower().encode("latin-1")
    for header_name, value in scope.get("headers") or []:
        if header_name.lower() == key:
            return value.decode("latin-1")
    return None


def _first_forwarded(value: str | None) -> str | None:
    if not value:
        return None
    return value.split(",", 1)[0].strip() or None


def is_trusted_proxy(address: str | None, app: AppSettings) -> bool:
    """هل يحقّ لهذا العنوان كتابة `X-Forwarded-*`؟

    العناوين الخاصة (loopback / RFC1918 / link-local) هي شبكات Docker وLAN
    حيث يقف الوكيل العكسي عادةً. العميل القادم من الإنترنت عناوينه عامة،
    فترويساته لا تُصدَّق. ويمكن حصر الثقة بـ`SOC_TRUSTED_PROXY_IPS`.
    """
    if not app.trust_proxy_headers or not address:
        return False
    configured = app.trusted_proxy_ip_set
    if "*" in configured:
        return True
    if address in configured:
        return True
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return bool(
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_unspecified
    )


def _request_scheme(scope: Scope, app: AppSettings) -> str:
    scope_scheme = str(scope.get("scheme") or "http")
    if scope_scheme == "https":
        return "https"
    direct = (scope.get("client") or (None, None))[0]
    if is_trusted_proxy(str(direct) if direct else None, app):
        forwarded = _first_forwarded(_header(scope, "x-forwarded-proto"))
        if forwarded in {"http", "https"}:
            return forwarded
    return scope_scheme


def _request_host(scope: Scope) -> str | None:
    return _first_forwarded(_header(scope, "x-forwarded-host")) or _header(scope, "host")


def _origin_of(value: str | None) -> str | None:
    if not value:
        return None
    try:
        parsed = urlsplit(value)
    except ValueError:
        return None
    if not parsed.scheme or not parsed.netloc:
        return None
    return f"{parsed.scheme}://{parsed.netloc}".lower()


class HTTPSRedirectMiddleware:
    """يفرض HTTPS في الإنتاج — تحويل 308 يحافظ على الطريقة والجسم."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        settings = get_settings()
        app_settings = settings.app
        enforce = app_settings.require_https or app_settings.is_production
        if not enforce:
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path") or "")
        if path.startswith(_HTTPS_EXEMPT_PREFIXES):
            await self.app(scope, receive, send)
            return

        if _request_scheme(scope, app_settings) == "https":
            await self.app(scope, receive, send)
            return

        host = _request_host(scope)
        if not host:
            await self.app(scope, receive, send)
            return

        query = (scope.get("query_string") or b"").decode("latin-1")
        target = f"https://{host}{path}" + (f"?{query}" if query else "")
        logger.warning("security_https_redirect", path=path, host=host)
        raw, headers = _json_error(
            status=308,
            title="Permanent Redirect",
            detail=f"استخدم HTTPS: {target}",
            error_slug="https-required",
            headers={"location": target},
        )
        await send({"type": "http.response.start", "status": 308, "headers": headers})
        await send({"type": "http.response.body", "body": raw})


class SecurityHeadersMiddleware:
    """يضيف رؤوس الحماية على كل استجابة — بما فيها استجابات الأخطاء."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        settings = get_settings()
        if not settings.security.headers_enabled:
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path") or "")
        app_settings = settings.app
        sec: SecuritySettings = settings.security
        secure = _request_scheme(scope, app_settings) == "https"

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers.setdefault("X-Content-Type-Options", "nosniff")
                headers.setdefault("X-Frame-Options", "DENY")
                headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
                headers.setdefault(
                    "Permissions-Policy",
                    "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
                )
                headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
                headers.setdefault("Cross-Origin-Resource-Policy", "same-site")
                headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
                headers.setdefault("X-XSS-Protection", "1; mode=block")

                if not path.startswith(_DOCS_PREFIXES):
                    headers.setdefault("Content-Security-Policy", sec.csp_policy)

                if secure and app_settings.is_production and sec.hsts_seconds > 0:
                    headers.setdefault(
                        "Strict-Transport-Security",
                        f"max-age={sec.hsts_seconds}; includeSubDomains; preload",
                    )

                if path.startswith(_AUTH_PREFIXES) or path.endswith("/system/info"):
                    headers.setdefault("Cache-Control", "no-store")
                    headers.setdefault("Pragma", "no-cache")

            await send(message)

        await self.app(scope, receive, send_with_headers)


class OriginValidationMiddleware:
    """حماية CSRF على مستوى الطلب: Origin/Referer + رمز مزدوج الإرسال.

    ━━━ لماذا Origin قبل الرمز؟ ━━━

    المتصفح يضيف `Origin` تلقائياً على الطلبات غير الآمنة، ولا يستطيع موقع
    آخر تزويرها. فرفض Origin غير الموثوق يوقف طلبات المواقع المتقاطعة قبل
    أن تصل إلى منطق المجال. ورمز مزدوج الإرسال يضيف طبقة ثانية للمصادقة
    القائمة على الكوكي تحديداً — أما طلبات `Bearer` فلا تحمل كوكي جلسة،
    فلا يتعرض صاحبها لهجوم CSRF أصلاً.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        settings = get_settings()
        sec = settings.security
        if not sec.csrf_enabled:
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method") or "GET").upper()
        if method in _SAFE_METHODS:
            await self.app(scope, receive, send)
            return

        origin = _origin_of(_header(scope, "origin"))
        referer = _origin_of(_header(scope, "referer"))
        sec_fetch_site = (_header(scope, "sec-fetch-site") or "").lower()

        if sec_fetch_site == "cross-site":
            await self._reject(scope, send, reason="cross_site_fetch")
            return

        allowed = {value.lower() for value in settings.app.cors_origin_list}
        host = _request_host(scope)
        if host:
            allowed.add(f"{_request_scheme(scope, settings.app)}://{host}".lower())

        if origin and origin not in allowed:
            await self._reject(scope, send, reason="origin_not_allowed")
            return
        if not origin and referer and referer not in allowed:
            await self._reject(scope, send, reason="referer_not_allowed")
            return
        if not origin and not referer and sec.csrf_require_origin:
            await self._reject(scope, send, reason="origin_required")
            return

        # تسجيل الدخول لا يعتمد على جلسة كوكي قائمة: كلمة المرور هي الاعتماد،
        # والكوكيز القديمة (soc_refresh/soc_csrf) قد تكون بقايا جلسة سابقة.
        # اشتراط الرمز المزدوج هنا كان يرفض دخولاً صحيحاً برسالة CSRF مضللة
        # عندما تختلف نافذة الواجهة عن مضيف الـ API (localhost مقابل 127.0.0.1).
        # فحص Origin/Referer أعلاه يبقى قائماً ضد الطلبات عبر المواقع.
        path = str(scope.get("path") or "").rstrip("/")
        if path.endswith("/auth/login"):
            await self.app(scope, receive, send)
            return

        # ─── الرمز المزدوج: للمصادقة بالكوكي فقط ─────────────────────
        # وجود Authorization يعني أن العميل يستخدم Bearer، وهو محصَّن
        # ضد CSRF لأن المتصفح لا يرسل الترويسة تلقائياً لموقع آخر.
        authorization = _header(scope, "authorization")
        cookie_header = _header(scope, "cookie") or ""
        cookies: dict[str, str] = {}
        for part in cookie_header.split(";"):
            name, _, value = part.strip().partition("=")
            if name:
                cookies[name] = value

        # الرمز المزدوج يخصّ **جلسة الكوكي** فقط: وجود كوكي التجديد يعني
        # أن المتصفح قد يرسل الاعتماد تلقائياً. أما نقطة عامة كاستعادة كلمة
        # السر فلا كوكي جلسة معها، واشتراط الرمز عليها يعطّل مساراً مشروعاً.
        cookie_value = cookies.get(sec.csrf_cookie_name)
        session_cookie = bool(cookies.get("soc_refresh"))
        if cookie_value and session_cookie and not authorization:
            supplied = _header(scope, sec.csrf_header_name.lower())
            if not supplied or supplied != cookie_value:
                await self._reject(scope, send, reason="csrf_token_mismatch")
                return

        await self.app(scope, receive, send)

    async def _reject(self, scope: Scope, send: Send, *, reason: str) -> None:
        logger.warning(
            "security_csrf_rejected",
            reason=reason,
            path=str(scope.get("path") or ""),
            method=str(scope.get("method") or ""),
        )
        raw, headers = _json_error(
            status=403,
            title="Forbidden",
            detail="تم رفض الطلب لحماية الجلسة من تزوير الطلبات عبر المواقع (CSRF).",
            error_slug="csrf-rejected",
        )
        await send({"type": "http.response.start", "status": 403, "headers": headers})
        await send({"type": "http.response.body", "body": raw})


class RequestSizeLimitMiddleware:
    """يرفض الأجسام الأكبر من الحد — حماية من إغراق الذاكرة والرفع العشوائي."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        settings = get_settings()
        limit = settings.app.max_request_bytes
        content_length = _header(scope, "content-length")
        if content_length:
            try:
                declared = int(content_length)
            except ValueError:
                declared = -1
            if declared > limit:
                await self._reject(send, limit)
                return

        received = 0
        response_started = False

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    raise _BodyTooLargeError
            return message

        async def tracking_send(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except _BodyTooLargeError:
            if response_started:
                return
            await self._reject(send, limit)

    async def _reject(self, send: Send, limit: int) -> None:
        logger.warning("security_request_too_large", limit_bytes=limit)
        raw, headers = _json_error(
            status=413,
            title="Payload Too Large",
            detail=f"حجم الطلب يتجاوز الحد المسموح ({limit} بايت).",
            error_slug="payload-too-large",
        )
        await send({"type": "http.response.start", "status": 413, "headers": headers})
        await send({"type": "http.response.body", "body": raw})


class _BodyTooLargeError(Exception):
    pass
