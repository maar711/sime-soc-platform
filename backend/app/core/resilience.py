"""Circuit breaker خفيف لحماية الاعتماديات الخارجية.

الحالة محلية لكل عملية (closed → open → half-open) ومقصودة: قاطع الدائرة
حماية سريعة من الفشل المتكرر، وليس مصدر حقيقة موزّعاً. عند تشغيل عدة
نسخ API، لكل نسخة حالتها — وهذا سلوك مقبول ويتوافق مع horizontal scaling.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, TypeVar

T = TypeVar("T")


class CircuitOpenError(RuntimeError):
    """يُرفع عندما يكون القاطع مفتوحاً ويمنع الطلب قبل الوصول للاعتمادية."""


@dataclass
class CircuitBreaker:
    name: str
    failure_threshold: int = 5
    recovery_timeout: float = 30.0
    half_open_max_calls: int = 1
    clock: Callable[[], float] = time.monotonic
    _failures: int = field(default=0, init=False)
    _opened_at: float | None = field(default=None, init=False)
    _half_open_calls: int = field(default=0, init=False)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock, init=False, repr=False)

    @property
    def state(self) -> str:
        if self._opened_at is None:
            return "closed"
        if self.clock() - self._opened_at >= self.recovery_timeout:
            return "half-open"
        return "open"

    def allow(self) -> bool:
        state = self.state
        if state == "closed":
            return True
        if state == "open":
            return False
        if self._half_open_calls < self.half_open_max_calls:
            self._half_open_calls += 1
            return True
        return False

    def record_success(self) -> None:
        self._failures = 0
        self._opened_at = None
        self._half_open_calls = 0

    def record_failure(self) -> None:
        self._failures += 1
        if self._opened_at is None and self._failures >= self.failure_threshold:
            self._opened_at = self.clock()
        elif self._opened_at is not None and self.state == "half-open":
            self._opened_at = self.clock()
            self._half_open_calls = 0

    async def call(self, func: Callable[..., Awaitable[T]], *args: Any, **kwargs: Any) -> T:
        async with self._lock:
            if not self.allow():
                raise CircuitOpenError(f"circuit open: {self.name}")
        try:
            result = await func(*args, **kwargs)
        except Exception:
            async with self._lock:
                self.record_failure()
            raise
        async with self._lock:
            self.record_success()
        return result

    def snapshot(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "state": self.state,
            "failures": self._failures,
            "opened_at": self._opened_at,
        }


_BREAKERS: dict[str, CircuitBreaker] = {}


def get_breaker(name: str, **kwargs: Any) -> CircuitBreaker:
    breaker = _BREAKERS.get(name)
    if breaker is None:
        breaker = CircuitBreaker(name=name, **kwargs)
        _BREAKERS[name] = breaker
    return breaker


def breaker_snapshots() -> list[dict[str, Any]]:
    return [breaker.snapshot() for breaker in _BREAKERS.values()]
