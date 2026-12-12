"""تحديد معدّل الطلبات — حماية من التخمين والإغراق.

يعمل الوسيط قبل المصادقة: لا يعرف من المستخدم، بل من عنوان الاتصال ونوع
المسار. الحدود سياسة من `SOC_SECURITY_*`، والتخزين في Redis ليشترك بين
نسخ الـ API؛ وعند تعذّر Redis يسقط إلى عدّاد داخل العملية **ولا يفتح
الباب**: الفشل المُغلق في الأمان لا يعني تعطيل الحماية، بل حماية أقل دقة.

الحدود ليست عقوبة: رفض الطلب الزائد يحمي الحسابات من التخمين ويُبقي
الخدمة متاحة للجميع بدل أن يستهلكها طالب واحد.
"""

from __future__ import annotations

import time
from threading import Lock

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.security_hardening import (  # نفس شكل أخطاء الوسائط
    _json_error,
    is_trusted_proxy,
)

logger = get_logger(__name__)

_EXEMPT_PREFIXES = ("/api/v1/system/health", "/healthz", "/readyz")

_memory: dict[str, tuple[int, float]] = {}
_memory_lock = Lock()
_memory_last_cleanup = 0.0
_redis_warning_emitted = False


def _header(scope: Scope, name: str) -> str | None:
    key = name.lower().encode("latin-1")
    for header_name, value in scope.get("headers") or []:
        if header_name.lower() == key:
            return value.decode("latin-1")
    return None


def _first(value: str | None) -> str | None:
    if not value:
        return None
    return value.split(",", 1)[0].strip() or None


def client_ip(scope: Scope) -> str:
    """عنوان العميل — لا يُقرأ من ترويسة يزوّرها العميل إلا خلف وكيل موثوق."""
    settings = get_settings()
    direct = (scope.get("client") or (None, None))[0]
    direct_ip = str(direct) if direct else "unknown"

    if is_trusted_proxy(direct_ip, settings.app):
        forwarded = _first(_header(scope, "x-real-ip")) or _first(
            _header(scope, "x-forwarded-for")
        )
        if forwarded:
            return forwarded
    return direct_ip


def _bucket(path: str) -> tuple[str, int]:
    """اسم الدلو وحدّه — أدقّ ما يمكن دون قراءة جسم الطلب."""
    settings = get_settings().security
    if path.endswith("/auth/login"):
        return "login", settings.rate_limit_login
    if path.startswith("/api/v1/auth"):
        return "auth", settings.rate_limit_auth
    if path.startswith("/api/v1/ingest/agent"):
        # Endpoint agents authenticate with a shared token and send small,
        # periodic batches. Give them their own bucket so a fleet behind one
        # NAT address does not compete with human/manual ingestion.
        return "agent_ingest", get_settings().agent_ingest.rate_limit_per_minute
    if path.startswith("/api/v1/ingest"):
        return "ingest", settings.rate_limit_ingest
    return "general", settings.rate_limit_general


async def _increment(key: str, window: int) -> int | None:
    """يزيد العدّاد في Redis ويُعيد القيمة، أو None إن تعذّر Redis."""
    global _redis_warning_emitted
    try:
        from app.core.clients import get_redis

        redis = get_redis()
        count = int(await redis.incr(key))
        if count == 1:
            await redis.expire(key, window)
        return count
    except Exception as exc:
        if not _redis_warning_emitted:
            logger.warning(
                "rate_limit_redis_unavailable",
                error_type=type(exc).__name__,
                fallback="in_process",
            )
            _redis_warning_emitted = True
        return None


def _increment_memory(key: str, window: int, now: float) -> int:
    global _memory_last_cleanup
    with _memory_lock:
        # تنظيف دوري بسيط: لا نُبقي مفاتيح نوافذ منتهية تنمو بلا حد.
        if now - _memory_last_cleanup > max(window, 60):
            expired = [k for k, (_, expires) in _memory.items() if expires <= now]
            for stale in expired:
                _memory.pop(stale, None)
            _memory_last_cleanup = now

        count, expires = _memory.get(key, (0, now + window))
        if expires <= now:
            count, expires = 0, now + window
        count += 1
        _memory[key] = (count, expires)
        return count


class RateLimitMiddleware:
    """يفرض حدّاً لكل دلو (دخول/مصادقة/تجميع/عام) لكل عنوان عميل."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        settings = get_settings()
        sec = settings.security
        method = str(scope.get("method") or "GET").upper()
        path = str(scope.get("path") or "")

        if not sec.rate_limit_enabled or method == "OPTIONS" or path.startswith(_EXEMPT_PREFIXES):
            await self.app(scope, receive, send)
            return

        bucket, limit = _bucket(path)
        window = sec.window
        now = time.monotonic()
        window_id = int(time.time() // window)
        ip = client_ip(scope)
        key = f"rl:{bucket}:{ip}:{window_id}"

        count = await _increment(key, window)
        if count is None:
            count = _increment_memory(key, window, now)

        remaining = max(0, limit - count)
        reset_in = window - int(time.time() % window)

        if count > limit:
            logger.warning(
                "security_rate_limit_exceeded",
                bucket=bucket,
                ip=ip,
                path=path,
                limit=limit,
                window_seconds=window,
            )
            raw, headers = _json_error(
                status=429,
                title="Too Many Requests",
                detail="تجاوزت معدّل الطلبات المسموح — أعد المحاولة لاحقاً.",
                error_slug="rate-limit-exceeded",
                headers={"retry-after": str(reset_in)},
            )
            headers.extend(
                [
                    (b"x-ratelimit-limit", str(limit).encode("ascii")),
                    (b"x-ratelimit-remaining", b"0"),
                    (b"x-ratelimit-reset", str(reset_in).encode("ascii")),
                ]
            )
            await send({"type": "http.response.start", "status": 429, "headers": headers})
            await send({"type": "http.response.body", "body": raw})
            return

        async def send_with_limit(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers") or [])
                headers.extend(
                    [
                        (b"x-ratelimit-limit", str(limit).encode("ascii")),
                        (b"x-ratelimit-remaining", str(remaining).encode("ascii")),
                        (b"x-ratelimit-reset", str(reset_in).encode("ascii")),
                    ]
                )
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_limit)


def reset_rate_limit_state() -> None:
    """يفرّغ العدّادات المحلية — للاختبارات فقط."""
    with _memory_lock:
        _memory.clear()


def current_limit_for_path(path: str) -> tuple[str, int]:
    """يكشف الدلو والحدّ لمسار — يُستخدم في تقرير التحقق الأمني."""
    return _bucket(path)
