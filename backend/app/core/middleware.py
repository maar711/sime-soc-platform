"""وسيط السياق: معرّف الطلب وسجل الوصول.

مبني كوسيط ASGI خام لا كـ `BaseHTTPMiddleware`.

السبب: `BaseHTTPMiddleware` يشغّل التطبيق في مهمة (task) منفصلة عبر anyio،
وسلوك contextvars بين الوسيط ونقطة النهاية غير مضمون عبر إصدارات Starlette.
وبما أن `request_id` يعتمد كلياً على contextvars ليظهر في كل سجل داخل الطلب،
فالوسيط الخام هو الخيار الصحيح — لا الأسهل.
"""

from __future__ import annotations

import time
from contextlib import suppress
from uuid import uuid4

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.activity import record_api_request
from app.core.config import get_settings
from app.core.logging import bind_request_context, clear_request_context, get_logger
from app.core.metrics import record_request as record_metric

logger = get_logger(__name__)


class RequestContextMiddleware:
    """يربط `request_id` بكل سجلات الطلب، ويُسجّل سطر وصول واحداً لكل طلب."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        # الطلبات غير HTTP (WebSocket, lifespan) تمرّ دون معالجة
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        settings = get_settings()
        header_key = settings.app.request_id_header.lower().encode()

        # معرّف الطلب: من الترويسة إن أرسله المستدعي، وإلا يُولَّد جديداً.
        # إعادة استخدام معرّف المستدعي تربط سلسلة موزّعة كاملة (واجهة ← API ← عامل).
        incoming = dict(scope.get("headers") or [])
        request_id = (incoming.get(header_key) or b"").decode("latin-1") or str(uuid4())

        scope.setdefault("state", {})
        scope["state"]["request_id"] = request_id

        bind_request_context(
            request_id=request_id,
            method=scope.get("method"),
            path=scope.get("path"),
        )

        started = time.perf_counter()
        status_code = 500

        async def send_with_request_id(message: Message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = message["status"]
                headers = list(message.get("headers") or [])
                headers.append((header_key, request_id.encode("latin-1")))
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, receive, send_with_request_id)
        finally:
            duration_ms = round((time.perf_counter() - started) * 1000, 2)
            client = scope.get("client") or (None, None)
            logger.info(
                "http_request",
                status_code=status_code,
                duration_ms=duration_ms,
                client_ip=client[0],
            )
            with suppress(Exception):
                record_api_request(
                    method=str(scope.get("method") or "GET"),
                    path=str(scope.get("path") or ""),
                    status_code=status_code,
                    duration_ms=duration_ms,
                    client_ip=client[0],
                    request_id=request_id,
                )
            with suppress(Exception):
                record_metric(
                    method=str(scope.get("method") or "GET"),
                    path=str(scope.get("path") or ""),
                    status_code=status_code,
                    duration_ms=duration_ms,
                )
            # التنظيف إلزامي: بدونه يتسرّب سياق طلب إلى الطلب التالي
            # على نفس الخيط المُعاد استخدامه.
            clear_request_context()
