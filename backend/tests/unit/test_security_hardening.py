"""اختبارات التحصين الأمني — رؤوس، CSRF، الحدود، وتدوير رموز الاستعادة.

كل اختبار يستهدف ضابطاً واحداً، ويفشل عند إضعافه لا عند تغيير الشكل.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator

import pytest
from fastapi import FastAPI
from fastapi.responses import PlainTextResponse
from fastapi.testclient import TestClient

from app.core import rate_limit
from app.core.config import AppSettings, Settings, get_settings
from app.core.security import hash_password_reset_token, new_password_reset_token
from app.core.security_hardening import (
    HTTPSRedirectMiddleware,
    OriginValidationMiddleware,
    RequestSizeLimitMiddleware,
    SecurityHeadersMiddleware,
    _origin_of,
    is_trusted_proxy,
)
from app.modules.authentication import password_reset
from app.modules.authentication import repository as auth_repo


@pytest.fixture
def configure(monkeypatch: pytest.MonkeyPatch) -> Iterator[object]:
    """يضبط متغيّرات بيئة ثم يُعيد قراءة الإعدادات المخزَّنة مؤقتاً."""

    def _apply(**env: str) -> Settings:
        for key, value in env.items():
            monkeypatch.setenv(key, value)
        get_settings.cache_clear()
        return get_settings()

    yield _apply
    get_settings.cache_clear()


def _app_with(middleware, route_path: str = "/probe") -> FastAPI:
    app = FastAPI()

    @app.get(route_path)
    async def get_probe() -> PlainTextResponse:
        return PlainTextResponse("ok")

    @app.post(route_path)
    async def post_probe() -> PlainTextResponse:
        return PlainTextResponse("ok")

    @app.post("/echo")
    async def echo(payload: dict[str, str]) -> dict[str, str]:
        return payload

    app.add_middleware(middleware)
    return app


# ═══════════════════════════════════════════════════════════════════
# الرؤوس الأمنية
# ═══════════════════════════════════════════════════════════════════
def test_security_headers_are_added_to_success_and_error(configure) -> None:
    configure(SOC_SECURITY_HEADERS_ENABLED="true")
    client = TestClient(_app_with(SecurityHeadersMiddleware))

    ok = client.get("/probe")
    assert ok.headers["X-Content-Type-Options"] == "nosniff"
    assert ok.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'none'" in ok.headers["Content-Security-Policy"]
    assert "camera=()" in ok.headers["Permissions-Policy"]

    missing = client.get("/no-such-route")
    assert missing.status_code == 404
    assert missing.headers["X-Content-Type-Options"] == "nosniff"


# ═══════════════════════════════════════════════════════════════════
# CSRF / Origin
# ═══════════════════════════════════════════════════════════════════
def test_csrf_blocks_untrusted_origin(configure) -> None:
    configure(
        SOC_SECURITY_CSRF_ENABLED="true",
        SOC_CORS_ORIGINS="https://soc.example.com",
    )
    client = TestClient(_app_with(OriginValidationMiddleware))

    blocked = client.post("/probe", headers={"Origin": "https://evil.example"})
    assert blocked.status_code == 403

    allowed = client.post("/probe", headers={"Origin": "https://soc.example.com"})
    assert allowed.status_code == 200


def test_csrf_double_submit_requires_matching_header(configure) -> None:
    configure(
        SOC_SECURITY_CSRF_ENABLED="true",
        SOC_CORS_ORIGINS="https://soc.example.com",
    )
    client = TestClient(_app_with(OriginValidationMiddleware))
    client.cookies.set("soc_csrf", "token-123")
    client.cookies.set("soc_refresh", "session-cookie")

    without_header = client.post(
        "/probe", headers={"Origin": "https://soc.example.com"}
    )
    assert without_header.status_code == 403

    wrong_header = client.post(
        "/probe",
        headers={"Origin": "https://soc.example.com", "X-CSRF-Token": "other"},
    )
    assert wrong_header.status_code == 403

    with_header = client.post(
        "/probe",
        headers={"Origin": "https://soc.example.com", "X-CSRF-Token": "token-123"},
    )
    assert with_header.status_code == 200


def test_origin_helper_normalises_and_rejects_garbage() -> None:
    assert _origin_of("https://SOC.example.com/path") == "https://soc.example.com"
    assert _origin_of("not-an-origin") is None
    assert _origin_of(None) is None


# ═══════════════════════════════════════════════════════════════════
# حدود الجسم
# ═══════════════════════════════════════════════════════════════════
def test_request_size_limit_rejects_oversized_body(configure) -> None:
    configure(SOC_MAX_REQUEST_BYTES="64")
    client = TestClient(_app_with(RequestSizeLimitMiddleware))

    ok = client.post("/echo", json={"value": "small"})
    assert ok.status_code == 200

    too_large = client.post("/echo", json={"value": "x" * 500})
    assert too_large.status_code == 413


# ═══════════════════════════════════════════════════════════════════
# HTTPS
# ═══════════════════════════════════════════════════════════════════
def test_https_redirect_is_enforced_when_requested(configure) -> None:
    configure(SOC_REQUIRE_HTTPS="true")
    client = TestClient(_app_with(HTTPSRedirectMiddleware), follow_redirects=False)

    redirected = client.get("/probe")
    assert redirected.status_code == 308
    assert redirected.headers["location"].startswith("https://")


def test_only_private_or_configured_addresses_are_trusted_proxies() -> None:
    app = AppSettings(env="development", secret_key="x" * 32)

    assert is_trusted_proxy("127.0.0.1", app) is True
    assert is_trusted_proxy("10.1.2.3", app) is True
    assert is_trusted_proxy("172.18.0.9", app) is True
    assert is_trusted_proxy("8.8.8.8", app) is False
    assert is_trusted_proxy("not-an-ip", app) is False


def test_https_redirect_leaves_health_alone(configure) -> None:
    configure(SOC_REQUIRE_HTTPS="true")
    app = _app_with(HTTPSRedirectMiddleware, route_path="/api/v1/system/health/live")
    client = TestClient(app, follow_redirects=False)

    response = client.get("/api/v1/system/health/live")
    assert response.status_code == 200


# ═══════════════════════════════════════════════════════════════════
# تحديد المعدّل
# ═══════════════════════════════════════════════════════════════════
def test_rate_limit_buckets_by_path() -> None:
    assert rate_limit.current_limit_for_path("/api/v1/auth/login")[0] == "login"
    assert rate_limit.current_limit_for_path("/api/v1/auth/refresh")[0] == "auth"
    assert rate_limit.current_limit_for_path("/api/v1/ingest/raw")[0] == "ingest"
    assert rate_limit.current_limit_for_path("/api/v1/events")[0] == "general"


def test_in_memory_rate_counter_expires(monkeypatch: pytest.MonkeyPatch) -> None:
    rate_limit.reset_rate_limit_state()
    monkeypatch.setattr(rate_limit.time, "monotonic", lambda: 100.0)

    assert rate_limit._increment_memory("k", 60, 100.0) == 1
    assert rate_limit._increment_memory("k", 60, 100.0) == 2
    # نافذة جديدة بعد انتهاء المدة
    assert rate_limit._increment_memory("k", 60, 200.0) == 1


# ═══════════════════════════════════════════════════════════════════
# استعادة كلمة السر
# ═══════════════════════════════════════════════════════════════════
def test_reset_token_is_opaque_hashed_and_unique() -> None:
    first = new_password_reset_token()
    second = new_password_reset_token()

    assert first != second
    assert len(first) >= 40
    assert hash_password_reset_token(first) == hash_password_reset_token(first)
    assert hash_password_reset_token(first) != hash_password_reset_token(second)
    assert first not in hash_password_reset_token(first)


async def test_password_reset_token_is_one_time(configure, monkeypatch) -> None:
    configure(AUTH_EXPOSE_RESET_TOKEN="true")

    class FakeUser:
        id = uuid.uuid4()
        is_active = True

    async def fake_lookup(_session, _identifier):
        return FakeUser()

    monkeypatch.setattr(auth_repo, "get_user_by_username", fake_lookup)
    password_reset.reset_password_reset_state()

    token = await password_reset.request_password_reset(
        object(), identifier="analyst"
    )
    assert token is not None

    key = f"pwdreset:{hash_password_reset_token(token)}"
    assert await password_reset._store_pop(key) == str(FakeUser.id)
    assert await password_reset._store_pop(key) is None


async def test_password_reset_does_not_reveal_unknown_user(configure, monkeypatch) -> None:
    configure(AUTH_EXPOSE_RESET_TOKEN="true")

    async def missing(_session, _identifier):
        return None

    monkeypatch.setattr(auth_repo, "get_user_by_username", missing)
    monkeypatch.setattr(auth_repo, "get_user_by_email", missing)

    assert await password_reset.request_password_reset(object(), identifier="ghost") is None


# ═══════════════════════════════════════════════════════════════════
# حرّاس الإنتاج
# ═══════════════════════════════════════════════════════════════════
def test_production_refuses_debug_mode() -> None:
    with pytest.raises(ValueError) as exc:
        AppSettings(
            env="production",
            secret_key="a-valid-secret-for-this-test-only",
            debug=True,
        )
    assert "SOC_DEBUG" in str(exc.value)


def test_production_refuses_wildcard_cors() -> None:
    with pytest.raises(ValueError) as exc:
        AppSettings(
            env="production",
            secret_key="a-valid-secret-for-this-test-only",
            debug=False,
            cors_origins="*",
        )
    assert "CORS" in str(exc.value)
