"""اختبارات Circuit Breaker — الفتح والانتقال إلى half-open."""

from __future__ import annotations

import pytest

from app.core.resilience import CircuitBreaker, CircuitOpenError


def test_breaker_opens_after_threshold() -> None:
    now = [100.0]
    breaker = CircuitBreaker("test", failure_threshold=2, recovery_timeout=10, clock=lambda: now[0])
    assert breaker.state == "closed"
    breaker.record_failure()
    assert breaker.state == "closed"
    breaker.record_failure()
    assert breaker.state == "open"
    assert breaker.allow() is False


def test_breaker_half_open_after_recovery_window() -> None:
    now = [100.0]
    breaker = CircuitBreaker("test", failure_threshold=1, recovery_timeout=10, clock=lambda: now[0])
    breaker.record_failure()
    assert breaker.state == "open"
    now[0] = 111.0
    assert breaker.state == "half-open"
    assert breaker.allow() is True
    breaker.record_success()
    assert breaker.state == "closed"


@pytest.mark.asyncio
async def test_breaker_call_records_success_and_failure() -> None:
    breaker = CircuitBreaker("test", failure_threshold=1)

    async def ok() -> str:
        return "ok"

    async def fail() -> str:
        raise RuntimeError("down")

    assert await breaker.call(ok) == "ok"
    with pytest.raises(RuntimeError):
        await breaker.call(fail)
    assert breaker.state == "open"
    with pytest.raises(CircuitOpenError):
        await breaker.call(ok)
