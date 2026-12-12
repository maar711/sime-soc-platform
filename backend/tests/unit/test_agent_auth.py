"""Agent-token authentication — the only credential endpoint agents hold."""

from __future__ import annotations

import pytest
from starlette.requests import Request

from app.core.agent_auth import derive_agent_token, require_agent_token
from app.core.config import get_settings
from app.core.exceptions import AuthenticationError, DependencyUnavailableError


def _request(headers: dict[str, str] | None = None) -> Request:
    raw = [
        (name.lower().encode("latin-1"), value.encode("latin-1"))
        for name, value in (headers or {}).items()
    ]
    return Request({"type": "http", "method": "POST", "path": "/", "headers": raw})


@pytest.fixture(autouse=True)
def _fresh_settings(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("SIME_AGENT_ENABLED", "true")
    monkeypatch.setenv("SIME_AGENT_TOKEN", "correct-token")
    monkeypatch.delenv("SIME_AGENT_PREVIOUS_TOKEN", raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


async def test_bearer_token_is_accepted() -> None:
    await require_agent_token(_request({"Authorization": "Bearer correct-token"}))


async def test_alternate_header_is_accepted() -> None:
    await require_agent_token(_request({"X-SIME-Agent-Token": "correct-token"}))


async def test_wrong_token_is_rejected() -> None:
    with pytest.raises(AuthenticationError):
        await require_agent_token(_request({"Authorization": "Bearer wrong-token"}))


async def test_missing_token_is_rejected() -> None:
    with pytest.raises(AuthenticationError):
        await require_agent_token(_request())


async def test_previous_token_stays_valid_during_rotation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SIME_AGENT_PREVIOUS_TOKEN", "old-token")
    get_settings.cache_clear()
    await require_agent_token(_request({"Authorization": "Bearer old-token"}))


async def test_enrolled_per_agent_token_is_accepted() -> None:
    agent_id = "sime-pc-01"
    token = derive_agent_token("correct-token", agent_id)
    await require_agent_token(
        _request(
            {
                "Authorization": f"Bearer {token}",
                "X-SIME-Agent-Id": agent_id,
            }
        )
    )


async def test_enrolled_token_for_another_agent_is_rejected() -> None:
    token = derive_agent_token("correct-token", "sime-other")
    with pytest.raises(AuthenticationError):
        await require_agent_token(
            _request(
                {
                    "Authorization": f"Bearer {token}",
                    "X-SIME-Agent-Id": "sime-pc-01",
                }
            )
        )


async def test_enrolled_token_requires_agent_id_header() -> None:
    token = derive_agent_token("correct-token", "sime-pc-01")
    with pytest.raises(AuthenticationError):
        await require_agent_token(_request({"Authorization": f"Bearer {token}"}))


async def test_enrollment_key_alone_authenticates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SIME_AGENT_TOKEN", raising=False)
    monkeypatch.setenv("SIME_AGENT_ENROLLMENT_KEY", "master-key")
    get_settings.cache_clear()
    token = derive_agent_token("master-key", "sime-pc-01")
    await require_agent_token(
        _request(
            {
                "Authorization": f"Bearer {token}",
                "X-SIME-Agent-Id": "sime-pc-01",
            }
        )
    )


async def test_unconfigured_token_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SIME_AGENT_TOKEN", raising=False)
    get_settings.cache_clear()
    with pytest.raises(DependencyUnavailableError):
        await require_agent_token(_request({"Authorization": "Bearer anything"}))


async def test_disabled_intake_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SIME_AGENT_ENABLED", "false")
    get_settings.cache_clear()
    with pytest.raises(DependencyUnavailableError):
        await require_agent_token(_request({"Authorization": "Bearer correct-token"}))
