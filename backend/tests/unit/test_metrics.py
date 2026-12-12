"""اختبارات مقاييس الرصد."""

from __future__ import annotations

from app.core.metrics import record_request, reset, snapshot


def test_metrics_snapshot_aggregates_requests() -> None:
    reset()
    record_request("GET", "/api/v1/events", 200, 12.5)
    record_request("GET", "/api/v1/events", 200, 27.5)
    record_request("POST", "/api/v1/reports/backup/save", 500, 80.0)
    data = snapshot()
    assert data["requests_total"] == 3
    assert data["errors_total"] == 1
    assert data["by_method"]["GET"] == 2
    assert data["by_status_class"]["2xx"] == 2
    assert data["by_status_class"]["5xx"] == 1
    assert data["latency_ms"]["p95"] >= 27.5
    assert data["top_paths"][0]["path"] == "/api/v1/events"
