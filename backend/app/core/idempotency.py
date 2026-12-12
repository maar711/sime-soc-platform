"""Idempotency-Key middleware — منع تكرار آثار عمليات الكتابة.

يُطبّق فقط على طلبات POST/PUT/PATCH/DELETE تحت /api/v1، ويُخزّن استجابة
JSON في Redis لمدة 24 ساعة. إعادة الطلب بنفس المفتاح تُعيد الاستجابة
المخزّنة بدلاً من تنفيذ العملية مرتين. إن غاب Redis أو لم يكن الطلب
JSON، يمرّ الطلب طبيعياً (fail-open) حتى لا تتعطل المنصة.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.clients import get_redis
from app.core.logging import get_logger

logger = get_logger(__name__)

_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_TTL_SECONDS = 24 * 60 * 60
_MAX_BODY = 1_000_000


def _header_map(scope: Scope) -> dict[bytes, bytes]:
    return {name.lower(): value for name, value in (scope.get("headers") or [])}


def _is_json(headers: list[tuple[bytes, bytes]]) -> bool:
    for name, value in headers:
        if name.lower() == b"content-type":
            return b"application/json" in value.lower()
    return False


async def _send_replay(send: Send, payload: dict[str, Any]) -> None:
    headers = [
        (str(name).encode("latin-1"), str(value).encode("latin-1"))
        for name, value in payload.get("headers", [])
        if str(name).lower() not in {"content-length", "transfer-encoding"}
    ]
    headers.append((b"x-idempotent-replayed", b"true"))
    body = str(payload.get("body", "")).encode("utf-8")
    await send({"type": "http.response.start", "status": int(payload["status"]), "headers": headers})
    await send({"type": "http.response.body", "body": body})


class IdempotencyMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method") or "GET").upper()
        path = str(scope.get("path") or "")
        if method not in _WRITE_METHODS or not path.startswith("/api/v1/"):
            await self.app(scope, receive, send)
            return
        if path.startswith("/api/v1/auth/"):
            await self.app(scope, receive, send)
            return

        headers = _header_map(scope)
        key = headers.get(b"idempotency-key", b"").decode("latin-1").strip()
        if not key:
            await self.app(scope, receive, send)
            return
        auth = headers.get(b"authorization", b"")
        principal = (
            hashlib.sha256(auth).hexdigest()[:16] if auth else "anonymous"
        )

        try:
            redis = get_redis()
        except RuntimeError:
            await self.app(scope, receive, send)
            return

        cache_key = f"soc:idempotency:{principal}:{method}:{path}:{key}"
        try:
            cached = await redis.get(cache_key)
        except Exception:
            cached = None
        if cached:
            try:
                payload = json.loads(cached)
                await _send_replay(send, payload)
                return
            except Exception:
                logger.debug("idempotency_cache_decode_failed", path=path)

        status_code = 500
        response_headers: list[tuple[bytes, bytes]] = []
        body_parts: list[bytes] = []
        passthrough = False

        async def send_wrapper(message: Message) -> None:
            nonlocal status_code, response_headers, passthrough
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
                response_headers = list(message.get("headers") or [])
                if status_code >= 500 or not _is_json(response_headers):
                    passthrough = True
                    await send(message)
                return

            if message["type"] == "http.response.body":
                if passthrough:
                    await send(message)
                    return
                body_parts.append(message.get("body", b""))
                if message.get("more_body", False):
                    return
                body = b"".join(body_parts)
                if len(body) <= _MAX_BODY:
                    try:
                        await redis.set(
                            cache_key,
                            json.dumps(
                                {
                                    "status": status_code,
                                    "headers": [
                                        [name.decode("latin-1"), value.decode("latin-1")]
                                        for name, value in response_headers
                                    ],
                                    "body": body.decode("utf-8"),
                                }
                            ),
                            ex=_TTL_SECONDS,
                        )
                    except Exception:
                        logger.debug("idempotency_cache_write_failed", path=path)
                headers = list(response_headers)
                headers.append((b"x-idempotent-replayed", b"false"))
                await send(
                    {
                        "type": "http.response.start",
                        "status": status_code,
                        "headers": headers,
                    }
                )
                await send({"type": "http.response.body", "body": body})
                return

            await send(message)

        await self.app(scope, receive, send_wrapper)
