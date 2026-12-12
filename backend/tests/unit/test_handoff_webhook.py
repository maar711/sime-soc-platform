import hashlib
import hmac
import json
import uuid
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase
from unittest.mock import AsyncMock, patch

import httpx
from pydantic import SecretStr

from app.core.constants import ActorType
from app.core.exceptions import ValidationFailedError
from app.modules.handoff import service, worker


class _Result:
    def __init__(self, value):
        self.value = value

    def scalars(self):
        return self

    def first(self):
        return self.value

    def scalar_one_or_none(self):
        return self.value


class TestWebhookConfiguration(IsolatedAsyncioTestCase):
    def test_requires_an_allowlisted_host_and_configured_secret_reference(self) -> None:
        settings = SimpleNamespace(
            app=SimpleNamespace(is_production=False),
            handoff=SimpleNamespace(
                allowed_webhook_hosts=frozenset({"receiver.example"}),
                webhook_secrets={
                    "project_2": SecretStr("not-a-real-secret-value-at-least-32-bytes")
                },
            ),
        )
        with patch("app.modules.handoff.service.get_settings", return_value=settings):
            service.validate_webhook_configuration(
                "https://receiver.example/events",
                "project_2",
            )
            with self.assertRaises(ValidationFailedError):
                service.validate_webhook_configuration(
                    "https://unlisted.example/events",
                    "project_2",
                )
            with self.assertRaises(ValidationFailedError):
                service.validate_webhook_configuration(
                    "https://receiver.example/events?token=unsafe",
                    "project_2",
                )
            with self.assertRaises(ValidationFailedError):
                settings.handoff.webhook_secrets["project_2"] = SecretStr("too-short")
                service.validate_webhook_configuration(
                    "https://receiver.example/events",
                    "project_2",
                )


class TestWebhookDelivery(IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.subscription = SimpleNamespace(
            id=uuid.uuid4(),
            cursor=None,
            target_url="https://receiver.example/events",
            secret_ref="project_2",
            last_attempt_at=datetime.now(UTC),
        )
        self.settings = SimpleNamespace(
            batch_size=20,
            retry_base_seconds=1.0,
            retry_max_seconds=60.0,
            max_consecutive_failures=8,
            webhook_secrets={"project_2": SecretStr("test-signing-key")},
        )

    async def test_successful_webhook_ack_is_audited_as_system_actor(self) -> None:
        subscription = SimpleNamespace(
            id=self.subscription.id,
            is_active=True,
            channel="webhook",
            cursor=None,
            cursor_updated_at=None,
            last_delivery_at=None,
            last_attempt_at=None,
            last_status="pending",
            consecutive_failures=0,
            last_error="prior failure",
        )
        session = SimpleNamespace(
            execute=AsyncMock(
                side_effect=[
                    _Result(subscription),
                    _Result("evt-1"),
                ]
            ),
            commit=AsyncMock(),
        )
        with patch(
            "app.modules.handoff.service.record_audit",
            AsyncMock(),
        ) as record_audit:
            await service.acknowledge_subscription_cursor_service(
                session,
                subscription.id,
                "2026-11-15T12:00:00Z|evt-1",
                expected_channel="webhook",
            )

        self.assertEqual(subscription.last_status, "delivered")
        self.assertEqual(subscription.consecutive_failures, 0)
        self.assertIsNone(subscription.last_error)
        self.assertEqual(record_audit.await_args.kwargs["actor_type"], ActorType.SYSTEM)
        session.commit.assert_awaited_once()

    async def test_sends_signed_ndjson_and_advances_cursor_only_after_success(self) -> None:
        payload = {"event_id": "evt-1", "message": "normalized"}
        line = json.dumps(payload, separators=(",", ":"))
        received: list[httpx.Request] = []

        def receive(request: httpx.Request) -> httpx.Response:
            received.append(request)
            return httpx.Response(202)

        with (
            patch(
                "app.modules.handoff.worker.get_settings",
                return_value=SimpleNamespace(handoff=self.settings),
            ),
            patch(
                "app.modules.handoff.worker.list_active_webhook_subscriptions_service",
                AsyncMock(return_value=[self.subscription]),
            ),
            patch(
                "app.modules.handoff.worker.claim_webhook_delivery_service",
                AsyncMock(return_value=self.subscription),
            ),
            patch(
                "app.modules.handoff.worker.validate_webhook_configuration",
            ),
            patch(
                "app.modules.handoff.worker.pull_subscription_events_service",
                AsyncMock(return_value=([line], "2026-11-15T12:00:00Z|evt-1", False)),
            ),
            patch(
                "app.modules.handoff.worker.acknowledge_subscription_cursor_service",
                AsyncMock(),
            ) as acknowledge,
            patch(
                "app.modules.handoff.worker.record_webhook_failure_service",
                AsyncMock(),
            ) as record_failure,
        ):
            async with httpx.AsyncClient(transport=httpx.MockTransport(receive)) as client:
                stats = await worker.deliver_webhook_subscriptions_once(
                    AsyncMock(),
                    client,
                )

        self.assertEqual(stats["delivered"], 1)
        self.assertEqual(stats["failed"], 0)
        self.assertEqual(received[0].content, (line + "\n").encode())
        self.assertEqual(received[0].headers["content-type"], "application/x-ndjson")
        timestamp = received[0].headers["x-soc-timestamp"]
        cursor = received[0].headers["x-soc-next-cursor"]
        signature_payload = (
            timestamp.encode()
            + b"."
            + cursor.encode()
            + b"."
            + received[0].content
        )
        expected = hmac.new(
            b"test-signing-key",
            signature_payload,
            hashlib.sha256,
        ).hexdigest()
        self.assertEqual(received[0].headers["x-soc-signature"], f"sha256={expected}")
        acknowledge.assert_awaited_once()
        record_failure.assert_not_awaited()

    async def test_non_success_response_does_not_advance_cursor_and_is_recorded(self) -> None:
        def reject(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(503)

        with (
            patch(
                "app.modules.handoff.worker.get_settings",
                return_value=SimpleNamespace(handoff=self.settings),
            ),
            patch(
                "app.modules.handoff.worker.list_active_webhook_subscriptions_service",
                AsyncMock(return_value=[self.subscription]),
            ),
            patch(
                "app.modules.handoff.worker.claim_webhook_delivery_service",
                AsyncMock(return_value=self.subscription),
            ),
            patch("app.modules.handoff.worker.validate_webhook_configuration"),
            patch(
                "app.modules.handoff.worker.pull_subscription_events_service",
                AsyncMock(return_value=(
                    ['{"event_id":"evt-1"}'],
                    "2026-11-15T12:00:00Z|evt-1",
                    False,
                )),
            ),
            patch(
                "app.modules.handoff.worker.acknowledge_subscription_cursor_service",
                AsyncMock(),
            ) as acknowledge,
            patch(
                "app.modules.handoff.worker.record_webhook_failure_service",
                AsyncMock(),
            ) as record_failure,
        ):
            async with httpx.AsyncClient(transport=httpx.MockTransport(reject)) as client:
                stats = await worker.deliver_webhook_subscriptions_once(
                    AsyncMock(),
                    client,
                )

        self.assertEqual(stats["failed"], 1)
        acknowledge.assert_not_awaited()
        record_failure.assert_awaited_once()
        self.assertEqual(record_failure.await_args.args[2], "http_status_503")
