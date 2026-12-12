"""Durable near-real-time delivery of normalized events to webhook consumers."""

from __future__ import annotations

import hashlib
import hmac
from datetime import UTC, datetime

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import HandoffSettings, get_settings
from app.core.constants import HandoffChannel
from app.core.exceptions import ConflictError, NotFoundError, ValidationFailedError
from app.core.resilience import get_breaker
from app.db.models import HandoffSubscription
from app.modules.handoff.service import (
    HANDOFF_CONTRACT_VERSION,
    acknowledge_subscription_cursor_service,
    claim_webhook_delivery_service,
    list_active_webhook_subscriptions_service,
    pull_subscription_events_service,
    record_webhook_failure_service,
    release_empty_webhook_claim_service,
    validate_webhook_configuration,
)


async def deliver_webhook_subscriptions_once(
    session: AsyncSession,
    client: httpx.AsyncClient,
) -> dict[str, int]:
    """Delivers at most one due batch per active webhook subscription."""
    settings = get_settings().handoff
    subscriptions = await list_active_webhook_subscriptions_service(session)
    stats = {"subscriptions": len(subscriptions), "delivered": 0, "failed": 0}

    for subscription in subscriptions:
        claimed = await claim_webhook_delivery_service(
            session,
            subscription.id,
            subscription.cursor,
            retry_base_seconds=settings.retry_base_seconds,
            retry_max_seconds=settings.retry_max_seconds,
        )
        if claimed is None:
            continue
        claimed_at = claimed.last_attempt_at
        if claimed_at is None:
            await _record_failure(session, claimed, settings, "attempt_timestamp_missing")
            stats["failed"] += 1
            continue

        try:
            if claimed.target_url is None or claimed.secret_ref is None:
                raise ValidationFailedError("Webhook configuration is incomplete")
            validate_webhook_configuration(claimed.target_url, claimed.secret_ref)
            target_url = claimed.target_url
            secret_ref = claimed.secret_ref
            lines, next_cursor, _has_more = await pull_subscription_events_service(
                session,
                claimed.id,
                cursor=claimed.cursor,
                limit=settings.batch_size,
                expected_channel=HandoffChannel.WEBHOOK,
            )
            if not lines:
                await release_empty_webhook_claim_service(
                    session,
                    claimed.id,
                    claimed_at,
                )
                continue
            if next_cursor is None:
                await _record_failure(session, claimed, settings, "batch_cursor_missing")
                stats["failed"] += 1
                continue

            secret = settings.webhook_secrets[secret_ref].get_secret_value()
            body = ("".join(f"{line}\n" for line in lines)).encode("utf-8")
            timestamp = str(int(datetime.now(UTC).timestamp()))
            signature_payload = (
                timestamp.encode("ascii")
                + b"."
                + next_cursor.encode("utf-8")
                + b"."
                + body
            )
            signature = hmac.new(
                secret.encode("utf-8"), signature_payload, hashlib.sha256
            ).hexdigest()
            breaker = get_breaker(f"handoff-webhook:{claimed.id}")
            if not breaker.allow():
                await _record_failure(session, claimed, settings, "circuit_open")
                stats["failed"] += 1
                continue
            try:
                response = await client.post(
                    target_url,
                    content=body,
                    headers={
                        "Content-Type": "application/x-ndjson",
                        "X-SOC-Contract-Version": HANDOFF_CONTRACT_VERSION,
                        "X-SOC-Timestamp": timestamp,
                        "X-SOC-Signature": f"sha256={signature}",
                        "X-SOC-Subscription-ID": str(claimed.id),
                        "X-SOC-Event-Count": str(len(lines)),
                        "X-SOC-Next-Cursor": next_cursor,
                    },
                )
            except httpx.RequestError:
                breaker.record_failure()
                raise
            if response.status_code >= 500:
                breaker.record_failure()
            else:
                breaker.record_success()
            if not response.is_success:
                await _record_failure(
                    session,
                    claimed,
                    settings,
                    f"http_status_{response.status_code}",
                )
                stats["failed"] += 1
                continue

            await acknowledge_subscription_cursor_service(
                session,
                claimed.id,
                next_cursor,
                expected_channel=HandoffChannel.WEBHOOK,
            )
            stats["delivered"] += len(lines)
        except httpx.RequestError:
            await _record_failure(session, claimed, settings, "transport_error")
            stats["failed"] += 1
        except ValidationFailedError:
            await _record_failure(session, claimed, settings, "webhook_configuration_invalid")
            stats["failed"] += 1
        except (ConflictError, NotFoundError):
            # An administrator may deactivate the subscription during this tick.
            await session.rollback()
            continue

    return stats


async def _record_failure(
    session: AsyncSession,
    subscription: HandoffSubscription,
    settings: HandoffSettings,
    error_code: str,
) -> None:
    await record_webhook_failure_service(
        session,
        subscription.id,
        error_code,
        max_consecutive_failures=settings.max_consecutive_failures,
    )
