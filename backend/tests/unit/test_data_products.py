import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.modules.data_products.contracts import (
    list_contracts_service,
    validate_payload_service,
)
from app.modules.data_products.service import (
    _overall_status,
    _percent,
    clamp_window_hours,
    get_handoff_health_service,
)
from app.modules.ingestion.service import build_raw_envelope
from app.modules.normalization.service import normalize_raw_to_event


class _Scalars:
    def __init__(self, rows):
        self._rows = rows

    def scalars(self):
        return self

    def all(self):
        return self._rows


def _alert_payload() -> dict:
    now = datetime.now(UTC).isoformat()
    return {
        "alert_id": "alert-contract-1",
        "event_id": "evt-contract-1",
        "rule_id": "100001",
        "title": "Brute force",
        "severity": "high",
        "status": "closed",
        "risk_score": 80,
        "first_seen": now,
        "last_seen": now,
        "updated_at": now,
        "ack_at": now,
        "closed_at": now,
        "close_reason": "true_positive_resolved",
        "tags": ["ssh"],
    }


def test_contract_registry_exposes_project_one_outputs() -> None:
    result = list_contracts_service()

    names = {contract["name"] for contract in result["contracts"]}
    assert {"raw-log", "normalized-event", "handoff-event", "alert"} <= names
    assert result["contract_count"] >= 4
    assert all(len(contract["schema_sha256"]) == 64 for contract in result["contracts"])
    assert all(contract["owner"] == "project_1" for contract in result["contracts"])


def test_alert_contract_accepts_decision_payload() -> None:
    result = validate_payload_service("alert", "1.0", _alert_payload())

    assert result["valid"] is True
    assert result["error_count"] == 0
    assert result["contract"] == "alert"


def test_alert_contract_rejects_missing_required_field() -> None:
    payload = _alert_payload()
    payload.pop("severity")

    result = validate_payload_service("alert", "1.0", payload)

    assert result["valid"] is False
    assert result["error_count"] >= 1
    assert any(error["path"] == "/" for error in result["errors"])


def test_normalized_event_contract_validates_real_normalized_event() -> None:
    line = json.dumps(
        {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": "INFO",
            "logger": "soc.contract",
            "message": "CONTRACT_SMOKE_TEST",
            "app": "soc-platform",
            "status": "success",
        }
    )
    raw = build_raw_envelope(
        line,
        source_type="application",
        collector_id="contract-test",
        source_name="contract-test",
        original_format="json",
    )
    event, _ = normalize_raw_to_event(raw, "evt-contract-smoke")
    assert event is not None

    result = validate_payload_service("normalized-event", "1.0", event)

    assert result["valid"] is True, result["errors"]


@pytest.mark.asyncio
async def test_handoff_health_classifies_subscriptions() -> None:
    now = datetime.now(UTC)
    healthy = SimpleNamespace(
        id=uuid4(),
        name="project_2-events",
        consumer="project_2",
        resource="events",
        channel="pull_ndjson",
        is_active=True,
        last_status="delivered",
        last_delivery_at=now,
        last_attempt_at=now,
        cursor_updated_at=now,
        failures=0,
        consecutive_failures=0,
        last_error=None,
    )
    failing = SimpleNamespace(
        id=uuid4(),
        name="project_3-alerts",
        consumer="project_3",
        resource="alerts",
        channel="webhook",
        is_active=True,
        last_status="failed",
        last_delivery_at=now - timedelta(hours=2),
        last_attempt_at=now,
        cursor_updated_at=now - timedelta(hours=2),
        failures=4,
        consecutive_failures=2,
        last_error="timeout",
    )
    disabled = SimpleNamespace(
        id=uuid4(),
        name="project_1-alerts",
        consumer="project_1",
        resource="alerts",
        channel="pull_ndjson",
        is_active=False,
        last_status="disabled",
        last_delivery_at=None,
        last_attempt_at=None,
        cursor_updated_at=None,
        failures=0,
        consecutive_failures=0,
        last_error=None,
    )
    pending = SimpleNamespace(
        id=uuid4(),
        name="project_2-alerts",
        consumer="project_2",
        resource="alerts",
        channel="pull_ndjson",
        is_active=True,
        last_status="pending",
        last_delivery_at=None,
        last_attempt_at=None,
        cursor_updated_at=None,
        failures=0,
        consecutive_failures=0,
        last_error=None,
    )
    session = SimpleNamespace(
        execute=AsyncMock(return_value=_Scalars([healthy, failing, disabled, pending]))
    )

    result = await get_handoff_health_service(session, include_inactive=True)

    states = {item["name"]: item["state"] for item in result["subscriptions"]}
    assert states == {
        "project_2-events": "healthy",
        "project_3-alerts": "failing",
        "project_1-alerts": "disabled",
        "project_2-alerts": "pending",
    }
    assert result["summary"]["failing"] == 1
    assert result["summary"]["pending"] == 1
    assert result["status"] == "fail"
    assert result["contract_version"] == "1.0"


def test_quality_helpers_enforce_bounds_and_status_precedence() -> None:
    assert clamp_window_hours(0) == 1
    assert clamp_window_hours(9999) == 168
    assert _percent(99, 100) == 99.0
    assert _percent(1, 0) == 0.0
    assert _overall_status([], has_data=False) == "no_data"
    assert _overall_status([{"status": "pass"}], has_data=True) == "pass"
    assert _overall_status([{"status": "pass"}, {"status": "warn"}], has_data=True) == "warn"
    assert _overall_status([{"status": "warn"}, {"status": "fail"}], has_data=True) == "fail"
