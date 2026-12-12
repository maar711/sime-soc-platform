"""مقاييس تشغيلية خفيفة للرصد (Observability).

تجمع عدّادات الطلبات وزمن الاستجابة في الذاكرة لكل عملية، وتُعرض عبر
`GET /api/v1/system/metrics`. هذا ليس بديلاً عن Prometheus في الإنتاج،
لكنه يعطي فحصاً فورياً بلا اعتمادية إضافية.
"""

from __future__ import annotations

import time
from collections import Counter, deque
from statistics import median
from typing import Any

_STARTED_AT = time.time()
_LATENCIES: deque[float] = deque(maxlen=2000)
_BY_METHOD: Counter[str] = Counter()
_BY_STATUS: Counter[str] = Counter()
_BY_PATH: Counter[str] = Counter()
_TOTAL = 0
_ERRORS = 0


def record_request(method: str, path: str, status_code: int, duration_ms: float) -> None:
    global _TOTAL, _ERRORS
    _TOTAL += 1
    if status_code >= 400:
        _ERRORS += 1
    _BY_METHOD[method.upper()] += 1
    _BY_STATUS[f"{status_code // 100}xx"] += 1
    _BY_PATH[path] += 1
    _LATENCIES.append(float(duration_ms))


def _percentile(values: list[float], ratio: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round((len(ordered) - 1) * ratio))))
    return round(ordered[index], 2)


def snapshot() -> dict[str, Any]:
    latencies = list(_LATENCIES)
    return {
        "uptime_seconds": round(time.time() - _STARTED_AT, 1),
        "requests_total": _TOTAL,
        "errors_total": _ERRORS,
        "error_rate_percent": round((_ERRORS / _TOTAL * 100) if _TOTAL else 0.0, 2),
        "by_method": dict(_BY_METHOD),
        "by_status_class": dict(_BY_STATUS),
        "latency_ms": {
            "count": len(latencies),
            "median": round(median(latencies), 2) if latencies else 0.0,
            "p95": _percentile(latencies, 0.95),
            "p99": _percentile(latencies, 0.99),
            "max": round(max(latencies), 2) if latencies else 0.0,
        },
        "top_paths": [
            {"path": path, "count": count}
            for path, count in _BY_PATH.most_common(10)
        ],
    }


def reset() -> None:
    global _TOTAL, _ERRORS
    _TOTAL = 0
    _ERRORS = 0
    _LATENCIES.clear()
    _BY_METHOD.clear()
    _BY_STATUS.clear()
    _BY_PATH.clear()
