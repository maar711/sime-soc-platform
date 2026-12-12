"""لوحة حية — SSE + Redis Cache — Phase 15."""
from __future__ import annotations

import json

from app.core.clients import get_redis

_CACHE_KEY = "dashboard:live"
_CACHE_TTL = 30  # ثوانٍ


async def get_cached(key: str) -> dict | None:
    r = get_redis()
    if r is None:
        return None
    try:
        raw = await r.get(key)
        return json.loads(raw) if raw else None
    except Exception:
        return None


async def set_cached(key: str, data: dict, ttl: int = _CACHE_TTL) -> None:
    r = get_redis()
    if r is None:
        return
    try:
        await r.setex(key, ttl, json.dumps(data, default=str))
    except Exception:
        pass


async def invalidate(key: str) -> None:
    r = get_redis()
    if r is None:
        return
    try:
        await r.delete(key)
    except Exception:
        pass


def sse_payload(data: dict, event_id: int = 0) -> str:
    """يبني payload SSE."""
    lines = [f"id: {event_id}", "event: dashboard_update"]
    lines.append(f"data: {json.dumps(data, default=str)}")
    return "\n".join(lines) + "\n\n"
