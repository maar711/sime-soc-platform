from __future__ import annotations

import base64
from unittest.mock import AsyncMock

import httpx
import pytest

from app.core import health
from app.core.config import Settings, WazuhIndexerSettings
from app.core.constants import DependencyStatus
from app.schemas.system import DependencyHealth


def test_optional_dependency_does_not_change_overall_status() -> None:
    dependencies = [
        DependencyHealth(name="postgres", status=DependencyStatus.OK),
        DependencyHealth(
            name="syslog-ng",
            status=DependencyStatus.UNAVAILABLE,
            required=False,
        ),
    ]

    assert health._overall_status(dependencies) == DependencyStatus.OK


@pytest.mark.asyncio
async def test_health_report_includes_collection_services(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = Settings()

    for probe_name in (
        "probe_postgres",
        "probe_redis",
        "probe_elasticsearch",
        "probe_wazuh_manager",
        "probe_syslog_ng",
        "probe_wazuh_indexer",
        "probe_wazuh_dashboard",
    ):
        dependency_name = probe_name.removeprefix("probe_").replace("_", "-")

        async def probe(*_args: object, name: str = dependency_name) -> DependencyHealth:
            return DependencyHealth(name=name, status=DependencyStatus.OK)

        monkeypatch.setattr(health, probe_name, AsyncMock(side_effect=probe))

    async def http_probe(*, name: str, **_kwargs: object) -> DependencyHealth:
        return DependencyHealth(name=name, status=DependencyStatus.OK)

    monkeypatch.setattr(health, "probe_http_endpoint", http_probe)

    dependencies = await health.check_dependencies(settings)

    assert {dependency.name for dependency in dependencies} == {
        "postgres",
        "redis",
        "elasticsearch",
        "frontend",
        "wazuh-manager",
        "syslog-ng",
        "filebeat",
        "kibana",
        "wazuh-dashboard",
        "wazuh-indexer",
    }
    assert next(item for item in dependencies if item.name == "frontend").required
    assert not next(item for item in dependencies if item.name == "filebeat").required


@pytest.mark.asyncio
async def test_wazuh_dashboard_health_uses_indexer_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = Settings(
        wazuh_indexer=WazuhIndexerSettings(password="test-password"),
    )
    captured: dict[str, object] = {}

    async def http_probe(**kwargs: object) -> DependencyHealth:
        captured.update(kwargs)
        return DependencyHealth(name="wazuh-dashboard", status=DependencyStatus.OK)

    monkeypatch.setattr(health, "probe_http_endpoint", http_probe)

    await health.probe_wazuh_dashboard(settings)

    assert captured["name"] == "wazuh-dashboard"
    assert captured["endpoint"] == settings.health.wazuh_dashboard_url
    assert captured["verify_tls"] is False
    auth = captured["auth"]
    assert isinstance(auth, httpx.BasicAuth)
    request = next(auth.auth_flow(httpx.Request("GET", "https://wazuh.dashboard")))
    expected_credentials = base64.b64encode(b"admin:test-password").decode()
    assert request.headers["authorization"] == f"Basic {expected_credentials}"


@pytest.mark.asyncio
async def test_wazuh_dashboard_health_is_not_configured_without_indexer_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probe = AsyncMock()
    monkeypatch.setattr(health, "probe_http_endpoint", probe)
    settings = Settings(wazuh_indexer=WazuhIndexerSettings(url="", password=""))

    result = await health.probe_wazuh_dashboard(settings)

    assert result.status == DependencyStatus.NOT_CONFIGURED
    probe.assert_not_awaited()
