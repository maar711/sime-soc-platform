from __future__ import annotations

import pytest

from app.modules.rules import engine


class _FakeRedis:
    def __init__(self) -> None:
        self.values: dict[str, int] = {}
        self.expires: dict[str, int] = {}
        self.deleted: list[str] = []

    async def incr(self, key: str) -> int:
        self.values[key] = self.values.get(key, 0) + 1
        return self.values[key]

    async def expire(self, key: str, ttl: int) -> bool:
        self.expires[key] = ttl
        return True

    async def delete(self, key: str) -> int:
        self.deleted.append(key)
        self.values.pop(key, None)
        return 1


@pytest.mark.asyncio
async def test_threshold_defers_until_the_count_is_reached(monkeypatch) -> None:
    fake = _FakeRedis()
    monkeypatch.setattr("app.core.clients.get_redis", lambda: fake)
    key = "100020|203.0.113.44|srv-win-01"

    assert await engine._threshold_reached(key, 3, 300) is False
    assert await engine._threshold_reached(key, 3, 300) is False
    assert fake.expires[f"soc:alert-threshold:{key}"] == 300
    assert await engine._threshold_reached(key, 3, 300) is True
    assert fake.deleted == [f"soc:alert-threshold:{key}"]


@pytest.mark.asyncio
async def test_threshold_of_one_does_not_touch_redis(monkeypatch) -> None:
    def _unexpected() -> None:
        raise AssertionError("Redis must not be used for threshold=1")

    monkeypatch.setattr("app.core.clients.get_redis", _unexpected)
    assert await engine._threshold_reached("any", 1, 60) is True


@pytest.mark.asyncio
async def test_threshold_fails_open_when_redis_is_not_initialized(monkeypatch) -> None:
    def _missing() -> None:
        raise RuntimeError("redis not initialized")

    monkeypatch.setattr("app.core.clients.get_redis", _missing)
    assert await engine._threshold_reached("any", 5, 60) is True


@pytest.mark.asyncio
async def test_threshold_fails_open_when_redis_errors(monkeypatch) -> None:
    class _BrokenRedis:
        async def incr(self, key: str) -> int:
            raise ConnectionError("down")

    monkeypatch.setattr("app.core.clients.get_redis", lambda: _BrokenRedis())
    assert await engine._threshold_reached("any", 5, 60) is True
