"""حلقة نشاط الـ API الحية — لرسم حركة الطلبات في لوحة المراقبة.

هذه طبقة تشغيلية خفيفة، لا مخزن أعمال: أحداث المنصة وتنبيهاتها ونسخها
الاحتياطية تُحفظ في جداولها المخصّصة. أمّا آخر الطلبات فهي ذاكرة قصيرة
(آخر 300 طلب) تُغذّي الرسوم المتحركة فقط، ولا تُستخدم كمصدر حقيقة.
"""

from __future__ import annotations

from collections import deque
from datetime import UTC, datetime
from threading import Lock
from typing import Any

_MAX_REQUESTS = 300
_requests: deque[dict[str, Any]] = deque(maxlen=_MAX_REQUESTS)
_lock = Lock()


def record_api_request(
    *,
    method: str,
    path: str,
    status_code: int,
    duration_ms: float,
    client_ip: str | None = None,
    request_id: str | None = None,
) -> None:
    entry = {
        "method": method.upper(),
        "path": path,
        "status_code": int(status_code),
        "duration_ms": round(float(duration_ms), 2),
        "client_ip": client_ip,
        "request_id": request_id,
        "timestamp": datetime.now(UTC).isoformat(),
    }
    with _lock:
        _requests.append(entry)


def recent_api_requests(limit: int = 50) -> list[dict[str, Any]]:
    safe_limit = max(1, min(int(limit), _MAX_REQUESTS))
    with _lock:
        return list(_requests)[-safe_limit:][::-1]


def clear_api_requests() -> None:
    with _lock:
        _requests.clear()
