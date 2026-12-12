from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

import pytest

from app.core.exceptions import ValidationFailedError
from app.modules.handoff.service import (
    _alert_for_handoff,
    _decode_alert_cursor,
    _encode_alert_cursor,
    _raw_for_handoff,
    _validate_consumer_resource,
)


def test_project_1_gets_events_and_alerts_only() -> None:
    _validate_consumer_resource("project_1", "events")
    _validate_consumer_resource("project_1", "alerts")
    with pytest.raises(ValidationFailedError):
        _validate_consumer_resource("project_1", "raw_events")


def test_raw_events_are_reserved_for_project_3() -> None:
    with pytest.raises(ValidationFailedError):
        _validate_consumer_resource("project_2", "raw_events")
    _validate_consumer_resource("project_3", "raw_events")


def test_alert_payload_is_complete_and_json_safe() -> None:
    now = datetime(2026, 12, 4, tzinfo=UTC)
    alert = SimpleNamespace(
        alert_id="alert-1",
        event_id="evt-1",
        rule_id="100003",
        rule_level=7,
        title="رفض جدار الحماية",
        description="حجب متكرر",
        severity="high",
        severity_score=80,
        risk_score=88,
        confidence=70,
        status="closed",
        occurrence_count=3,
        first_seen=now,
        last_seen=now,
        updated_at=now,
        asset_id=uuid4(),
        tags=["firewall"],
        sla_breached=False,
        sla_due_at=None,
        assignee_id=None,
        assigned_by=None,
        assigned_at=None,
        ack_by=None,
        ack_at=None,
        ack_comment=None,
        closed_by=uuid4(),
        closed_at=now,
        close_reason="true_positive_resolved",
        close_comment="تمت المعالجة",
    )

    payload = _alert_for_handoff(alert)

    assert payload["alert_id"] == "alert-1"
    assert payload["event_id"] == "evt-1"
    assert payload["first_seen"] == now.isoformat()
    assert payload["updated_at"] == now.isoformat()
    assert payload["status"] == "closed"
    assert payload["closed_at"] == now.isoformat()
    assert payload["close_reason"] == "true_positive_resolved"
    assert payload["tags"] == ["firewall"]
    assert payload["asset_id"] is not None


def test_alert_cursor_tracks_updated_at_to_propagate_decisions() -> None:
    now = datetime(2026, 12, 5, 12, 30, tzinfo=UTC)
    alert = SimpleNamespace(updated_at=now, alert_id="alert-9")

    cursor = _encode_alert_cursor(alert)
    timestamp, alert_id, updated_cursor = _decode_alert_cursor(cursor)

    assert cursor.startswith("alert-updated:")
    assert timestamp == now
    assert alert_id == "alert-9"
    assert updated_cursor is True


def test_raw_payload_keeps_the_original_bytes_and_processing_state() -> None:
    now = datetime(2026, 12, 4, tzinfo=UTC)
    raw = SimpleNamespace(
        raw_id="raw-1",
        source_id="src-1",
        collector_id="collector-1",
        collector_type="syslog_ng",
        source_type="vpn",
        source_name="OPNsense VPN",
        source_ip="192.168.20.1",
        source_hostname="opnsense",
        original_timestamp=now,
        received_at=now,
        payload_format="plain",
        payload_hash="abc123",
        processing_status="processed",
        processing_error=None,
        normalized_event_id="evt-1",
        raw_payload="openvpn: peer connection established",
    )

    payload = _raw_for_handoff(raw)

    assert payload["source_type"] == "vpn"
    assert payload["raw_payload"] == "openvpn: peer connection established"
    assert payload["processing_status"] == "processed"
    assert payload["normalized_event_id"] == "evt-1"
