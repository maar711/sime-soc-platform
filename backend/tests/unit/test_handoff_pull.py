import json
import uuid
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase
from unittest.mock import AsyncMock, patch

from app.core.exceptions import ValidationFailedError
from app.modules.handoff.service import (
    _decode_event_cursor,
    pull_subscription_events_service,
)


class _ScalarsResult:
    def __init__(self, value):
        self.value = value

    def scalars(self):
        return self

    def first(self):
        return self.value

    def all(self):
        return self.value


class TestHandoffPull(IsolatedAsyncioTestCase):
    async def test_returns_ndjson_records_and_next_cursor_without_advancing_subscription(self) -> None:
        event_time = datetime(2026, 11, 13, 18, 45, tzinfo=UTC)
        event = SimpleNamespace(
            event_id="evt-1",
            event_timestamp=event_time,
            payload={"event_id": "evt-1", "message": "normalized"},
        )
        subscription = SimpleNamespace(
            id=uuid.uuid4(),
            is_active=True,
            channel="pull_ndjson",
            cursor=None,
            filters={},
            format="full",
        )
        session = SimpleNamespace(execute=AsyncMock(return_value=_ScalarsResult([event])))

        with patch(
            "app.modules.handoff.service.get_subscription_by_id_service",
            AsyncMock(return_value=subscription),
        ):
            lines, next_cursor, has_more = await pull_subscription_events_service(
                session,
                subscription.id,
                cursor=None,
                limit=10,
            )

        self.assertEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[0])["event_id"], "evt-1")
        self.assertEqual(next_cursor, "2026-11-13T18:45:00Z|evt-1")
        self.assertFalse(has_more)
        self.assertIsNone(subscription.cursor)

    async def test_alert_pull_uses_updated_at_cursor_so_decisions_are_redelivered(self) -> None:
        updated = datetime(2026, 12, 5, 18, 0, tzinfo=UTC)
        alert = SimpleNamespace(
            alert_id="alert-1",
            event_id="evt-1",
            rule_id="100003",
            rule_level=7,
            title="تنبيه",
            description=None,
            severity="high",
            severity_score=80,
            risk_score=88,
            confidence=70,
            status="closed",
            occurrence_count=1,
            first_seen=datetime(2026, 12, 1, tzinfo=UTC),
            last_seen=updated,
            updated_at=updated,
            asset_id=None,
            assignee_id=None,
            assigned_by=None,
            assigned_at=None,
            ack_by=None,
            ack_at=None,
            ack_comment=None,
            closed_by=None,
            closed_at=updated,
            close_reason="true_positive_resolved",
            close_comment=None,
            tags=[],
            sla_breached=False,
            sla_due_at=None,
        )
        subscription = SimpleNamespace(
            id=uuid.uuid4(),
            is_active=True,
            channel="pull_ndjson",
            resource="alerts",
            cursor=None,
            filters={},
            format="full",
        )
        session = SimpleNamespace(execute=AsyncMock(return_value=_ScalarsResult([alert])))

        with patch(
            "app.modules.handoff.service.get_subscription_by_id_service",
            AsyncMock(return_value=subscription),
        ):
            lines, next_cursor, has_more = await pull_subscription_events_service(
                session,
                subscription.id,
                cursor=None,
                limit=10,
            )

        payload = json.loads(lines[0])
        self.assertEqual(payload["status"], "closed")
        self.assertEqual(payload["updated_at"], updated.isoformat())
        self.assertTrue(next_cursor is not None and next_cursor.startswith("alert-updated:"))
        self.assertFalse(has_more)

    async def test_rejects_malformed_cursor(self) -> None:
        with self.assertRaises(ValidationFailedError):
            _decode_event_cursor("not-a-cursor")
