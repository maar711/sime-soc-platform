# ruff: noqa: RUF002
"""تحقق آلي من أهداف المشروع الـ21 — أدلة ملفات ومسارات وعقود.

هذه الاختبارات لا تستبدل اختبارات السلوك الموجودة، بل تمنع «الانحدار
الصامت»: هدف يختفي مساره أو ملفه أو مخططه دون أن يلاحظ أحد.
"""

from __future__ import annotations

from pathlib import Path

from app.main import app

_ROOT = Path(__file__).resolve().parents[3]


def _paths() -> set[str]:
    return set(app.openapi()["paths"])


def _mapping(name: str) -> Path:
    return _ROOT / "normalization" / "mappings" / f"{name}.yml"


def test_goal_01_central_collection() -> None:
    paths = _paths()
    assert {"/api/v1/ingest/raw", "/api/v1/ingest/raw/batch", "/api/v1/ingest/pipeline/run"} <= paths
    assert (_ROOT / "collectors").is_dir()


def test_goal_02_windows_logs() -> None:
    assert _mapping("windows").is_file()
    assert (_ROOT / "tests" / "fixtures" / "logs" / "windows_security.json").is_file()


def test_goal_03_linux_logs() -> None:
    assert _mapping("linux").is_file()
    assert (_ROOT / "tests" / "fixtures" / "logs" / "linux_auth.log").is_file()


def test_goal_04_network_syslog() -> None:
    assert _mapping("network_device").is_file()
    assert (_ROOT / "tests" / "fixtures" / "logs" / "cisco_asa.log").is_file()


def test_goal_05_firewall_logs() -> None:
    assert _mapping("firewall").is_file()
    assert (_ROOT / "tests" / "fixtures" / "logs" / "fortigate.log").is_file()


def test_goal_06_web_server_logs() -> None:
    assert _mapping("web_server").is_file()
    assert (_ROOT / "tests" / "fixtures" / "logs" / "nginx_access.log").is_file()


def test_goal_07_application_logs() -> None:
    assert _mapping("application").is_file()
    assert (_ROOT / "tests" / "fixtures" / "logs" / "app_json.log").is_file()


def test_goal_08_database_logs_are_not_a_supported_family() -> None:
    from app.modules.ingestion.router import _SOURCE_TYPES

    assert "database" not in _SOURCE_TYPES


def test_goal_09_parsing_and_decoding() -> None:
    decoder = _ROOT / "parsers" / "decoders" / "local_soc.xml"
    assert decoder.is_file()
    assert "<decoder" in decoder.read_text(encoding="utf-8")


def test_goal_10_normalization_contract() -> None:
    schema = _ROOT / "schemas" / "normalized-event.v1.schema.json"
    assert schema.is_file()
    assert "event_id" in schema.read_text(encoding="utf-8")


def test_goal_11_quality_and_dlq() -> None:
    paths = _paths()
    assert {"/api/v1/quality/dlq", "/api/v1/quality/dlq/stats", "/api/v1/quality/integrity/{source_type}"} <= paths


def test_goal_12_raw_preservation() -> None:
    from app.db.models.events import RawEvent

    assert {"raw_id", "raw_payload", "payload_hash", "processing_status"} <= set(RawEvent.__table__.columns.keys())
    assert (_ROOT / "schemas" / "raw-log.v1.schema.json").is_file()


def test_goal_13_central_storage_and_indexing() -> None:
    paths = _paths()
    assert {"/api/v1/events", "/api/v1/events/{event_id}", "/api/v1/events/raw/{raw_id}"} <= paths
    assert (_ROOT / "ops" / "elasticsearch" / "index-templates" / "soc-events.json").is_file()


def test_goal_14_rule_based_alerts() -> None:
    paths = _paths()
    assert {
        "/api/v1/alerts",
        "/api/v1/alerts/stream",
        "/api/v1/alerts/{alert_id}/acknowledge",
        "/api/v1/alerts/{alert_id}/close",
    } <= paths
    assert (_ROOT / "rules" / "local_rules.xml").is_file()


def test_goal_15_dashboard_and_search() -> None:
    paths = _paths()
    assert {
        "/api/v1/dashboard",
        "/api/v1/dashboard/stream",
        "/api/v1/events/search",
    } <= paths
    assert (_ROOT / "frontend" / "src" / "pages" / "DashboardPage.tsx").is_file()
    assert (_ROOT / "frontend" / "src" / "pages" / "EventsPage.tsx").is_file()


def test_goal_16_asset_inventory() -> None:
    paths = _paths()
    assert {
        "/api/v1/assets",
        "/api/v1/assets/{asset_id}",
        "/api/v1/assets/import",
        "/api/v1/assets/{asset_id}/timeline",
        "/api/v1/assets/{asset_id}/risk",
    } <= paths


def test_goal_17_authentication() -> None:
    paths = _paths()
    assert {
        "/api/v1/auth/login",
        "/api/v1/auth/refresh",
        "/api/v1/auth/logout",
        "/api/v1/auth/change-password",
    } <= paths


def test_goal_18_rbac() -> None:
    paths = _paths()
    assert {"/api/v1/roles", "/api/v1/permissions", "/api/v1/users/{user_id}/roles"} <= paths
    assert (_ROOT / "authentication" / "policies" / "roles.yml").is_file()


def test_goal_19_audit_trail() -> None:
    paths = _paths()
    assert {"/api/v1/audit/logs", "/api/v1/audit/logins", "/api/v1/audit/actions"} <= paths


def test_goal_20_source_and_collector_health() -> None:
    paths = _paths()
    assert {
        "/api/v1/sources",
        "/api/v1/sources/{log_source_id}/test-connectivity",
        "/api/v1/sources/heartbeat/{collector_id}",
        "/api/v1/dashboard/sources/health",
    } <= paths


def test_goal_21_handoff_contract() -> None:
    paths = _paths()
    assert {
        "/api/v1/handoff/subscriptions",
        "/api/v1/handoff/subscriptions/{subscription_id}/events.ndjson",
        "/api/v1/handoff/replay",
    } <= paths
    schema = _ROOT / "schemas" / "handoff-event.v1.schema.json"
    document = _ROOT / "docs" / "handoff-webhook.md"
    assert schema.is_file() and document.is_file()
