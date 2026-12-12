"""منطق التسليم الآلي — Phase 11.

━━━ Handoff Subscriptions ━━━

كل مشروع (2 أو 3) يشترك في التنبيهات التي تهمه. الاشتراك يحدد:
- أي تنبيهات (فلتر)
- بأي تنسيق (core/full)
- عبر أي قناة (pull_ndjson / webhook)

تُسلَّم الأحداث الموحّدة عبر NDJSON pull، ويُحفَظ المؤشر بعد إقرار المستهلك.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import secrets
import uuid
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from typing import Any, cast
from urllib.parse import urlsplit

import httpx
from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import ActorLike, record_audit
from app.core.config import get_settings
from app.core.constants import (
    ActorType,
    AuditAction,
    HandoffChannel,
    HandoffDeliveryStatus,
    HandoffResource,
)
from app.core.context import RequestContext
from app.core.dependencies import Principal
from app.core.exceptions import ConflictError, NotFoundError, ValidationFailedError
from app.db.models import AlertState, HandoffSubscription, NormalizedEvent, RawEvent

HANDOFF_CONTRACT_VERSION = "1.0"

_ALLOWED_RESOURCES: dict[str, set[str]] = {
    "project_1": {
        HandoffResource.EVENTS.value,
        HandoffResource.ALERTS.value,
    },
    "project_2": {
        HandoffResource.EVENTS.value,
        HandoffResource.ALERTS.value,
    },
    "project_3": {
        HandoffResource.EVENTS.value,
        HandoffResource.ALERTS.value,
        HandoffResource.RAW_EVENTS.value,
    },
}


def _validate_consumer_resource(consumer: str, resource: str) -> None:
    allowed = _ALLOWED_RESOURCES.get(consumer)
    if allowed is None:
        raise ValidationFailedError("المستهلك يجب أن يكون project_1 أو project_2 أو project_3")
    if resource not in allowed:
        raise ValidationFailedError(
            f"المستهلك {consumer} لا يدعم المورد {resource}"
        )


def validate_webhook_configuration(
    target_url: str | None,
    secret_ref: str | None,
) -> None:
    """Reject untrusted destinations and unresolved signing-secret references."""
    settings = get_settings()
    handoff = settings.handoff
    if not target_url or not secret_ref:
        raise ValidationFailedError("يتطلب Webhook عنواناً ومرجع سرّ توقيع")
    if any(character.isspace() or ord(character) < 32 for character in target_url):
        raise ValidationFailedError("عنوان Webhook غير صالح")

    try:
        parsed = urlsplit(target_url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValidationFailedError("عنوان Webhook غير صالح") from exc

    if (
        parsed.scheme not in {"http", "https"}
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or port == 0
        or (settings.app.is_production and parsed.scheme != "https")
    ):
        raise ValidationFailedError("عنوان Webhook غير صالح أو غير آمن")

    try:
        normalized_host = hostname.encode("idna").decode("ascii").rstrip(".").lower()
    except UnicodeError as exc:
        raise ValidationFailedError("مضيف Webhook غير صالح") from exc
    if normalized_host not in handoff.allowed_webhook_hosts:
        raise ValidationFailedError("مضيف Webhook غير موجود في قائمة المضيفين المسموحين")
    secret = handoff.webhook_secrets.get(secret_ref)
    if secret is None or len(secret.get_secret_value().encode("utf-8")) < 32:
        raise ValidationFailedError("مرجع سرّ توقيع Webhook غير مضبوط في البيئة")


async def list_subscriptions_service(
    session: AsyncSession,
    *,
    include_inactive: bool = False,
) -> list[HandoffSubscription]:
    statement = select(HandoffSubscription).order_by(
        HandoffSubscription.created_at.desc()
    )
    if not include_inactive:
        statement = statement.where(HandoffSubscription.is_active.is_(True))
    return list((await session.execute(statement)).scalars().all())


async def list_active_webhook_subscriptions_service(
    session: AsyncSession,
) -> list[HandoffSubscription]:
    statement = (
        select(HandoffSubscription)
        .where(
            HandoffSubscription.is_active.is_(True),
            HandoffSubscription.channel == HandoffChannel.WEBHOOK,
        )
        .order_by(HandoffSubscription.created_at)
    )
    return list((await session.execute(statement)).scalars().all())


async def replay_historical_events_service(
    session: AsyncSession,
    *,
    time_from: datetime,
    time_to: datetime,
    consumer: str,
    resource: str = HandoffResource.EVENTS.value,
    format: str = "full",
    limit: int = 500,
    offset: int = 0,
) -> tuple[list[dict[str, Any]], int]:
    """Returns a bounded historical replay without advancing consumer cursors."""
    if time_from > time_to:
        raise ValidationFailedError("بداية المدى التاريخي يجب أن تسبق نهايته")
    _validate_consumer_resource(consumer, resource)
    _validate_handoff_format(format)

    if resource == HandoffResource.ALERTS.value:
        condition = (
            AlertState.first_seen >= time_from,
            AlertState.first_seen <= time_to,
        )
        total = int(
            (
                await session.execute(
                    select(func.count()).select_from(AlertState).where(*condition)
                )
            ).scalar_one()
            or 0
        )
        alert_rows: list[AlertState] = list(
            (
                await session.execute(
                    select(AlertState)
                    .where(*condition)
                    .order_by(AlertState.first_seen, AlertState.alert_id)
                    .offset(offset)
                    .limit(limit)
                )
            )
            .scalars()
            .all()
        )
        return [_alert_for_handoff(row) for row in alert_rows], total

    if resource == HandoffResource.RAW_EVENTS.value:
        if consumer != "project_3":
            raise ValidationFailedError("السجلات الخام تُسلَّم للمشروع 3 فقط")
        condition = (
            RawEvent.received_at >= time_from,
            RawEvent.received_at <= time_to,
        )
        total = int(
            (
                await session.execute(
                    select(func.count()).select_from(RawEvent).where(*condition)
                )
            ).scalar_one()
            or 0
        )
        raw_rows: list[RawEvent] = list(
            (
                await session.execute(
                    select(RawEvent)
                    .where(*condition)
                    .order_by(RawEvent.received_at, RawEvent.raw_id)
                    .offset(offset)
                    .limit(limit)
                )
            )
            .scalars()
            .all()
        )
        return [_raw_for_handoff(row) for row in raw_rows], total

    count_statement = select(NormalizedEvent.event_id).where(
        NormalizedEvent.event_timestamp >= time_from,
        NormalizedEvent.event_timestamp <= time_to,
    )
    total = len(list((await session.execute(count_statement)).all()))
    statement = (
        select(NormalizedEvent)
        .where(
            NormalizedEvent.event_timestamp >= time_from,
            NormalizedEvent.event_timestamp <= time_to,
        )
        .order_by(NormalizedEvent.event_timestamp, NormalizedEvent.event_id)
        .offset(offset)
        .limit(limit)
    )
    event_rows: list[NormalizedEvent] = list((await session.execute(statement)).scalars().all())
    payloads = [_event_for_handoff(row, format) for row in event_rows]
    return payloads, total


# ═══════════════════════════════════════════════════════════════════
# الترحيل الصادق — نسخة احتياطية + تحقق اتصال + تسليم فعلي
# ═══════════════════════════════════════════════════════════════════
_REPLAY_BACKUP_DIR = "backups"


def _target_host_port(target_url: str) -> tuple[str, int]:
    parsed = urlsplit(target_url)
    host = parsed.hostname
    if not host:
        raise ValidationFailedError("عنوان المستقبل غير صالح")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return host, port


async def _probe_target(target_url: str, timeout_sec: float = 5.0) -> tuple[bool, str | None]:
    """يفتح اتصال TCP حقيقياً بمستقبل الترحيل قبل أي ادعاء بالاتصال."""
    try:
        host, port = _target_host_port(target_url)
    except ValidationFailedError as exc:
        return False, str(exc)
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=timeout_sec,
        )
    except Exception as exc:  # مهلة/رفض/فشل تحليل — كلها تعني «غير متصل»
        return False, type(exc).__name__
    writer.close()
    with suppress(Exception):
        await writer.wait_closed()
    return True, None


async def _write_replay_backup(
    items: list[dict[str, Any]],
    *,
    consumer: str,
    resource: str,
) -> str:
    """يكتب نسخة NDJSON محلية قبل أي محاولة تسليم — دليل ملموس لا وعد."""
    settings = get_settings()
    directory = settings.repo_root / _REPLAY_BACKUP_DIR
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    path = directory / f"handoff-{consumer}-{resource}-{stamp}.ndjson"

    def _write() -> None:
        with path.open("w", encoding="utf-8") as handle:
            for item in items:
                handle.write(json.dumps(item, ensure_ascii=False, default=str) + "\n")

    await asyncio.to_thread(_write)
    return str(path)


async def deliver_historical_replay_service(
    session: AsyncSession,
    *,
    time_from: datetime,
    time_to: datetime,
    consumer: str,
    resource: str = HandoffResource.EVENTS.value,
    format: str = "full",
    limit: int = 500,
    offset: int = 0,
    create_backup: bool = True,
    deliver: bool = True,
) -> dict[str, Any]:
    """يسترجع دفعة تاريخية، ينسخها احتياطياً، ثم يتحقق من الاتصال ويسلّم فعلياً.

    لا يُعيد أبداً «نجاحاً» لمجرد الاسترجاع المحلي. الحالة الصادقة واحدة من:
    ``delivered`` (وصلت فعلاً)، ``connected_only`` (الاتصال مؤكد بلا إرسال)،
    ``backup_only`` (نسخة محلية فقط)، أو ``not_connected``.
    """
    items, total = await replay_historical_events_service(
        session,
        time_from=time_from,
        time_to=time_to,
        consumer=consumer,
        resource=resource,
        format=format,
        limit=limit,
        offset=offset,
    )

    backup_path = (
        await _write_replay_backup(items, consumer=consumer, resource=resource)
        if create_backup
        else None
    )

    statement = select(HandoffSubscription).where(
        HandoffSubscription.consumer == consumer,
        HandoffSubscription.resource == resource,
        HandoffSubscription.is_active.is_(True),
    )
    subscriptions = list((await session.execute(statement)).scalars().all())
    settings = get_settings()
    targets: list[dict[str, Any]] = []
    delivered_count = 0
    connected_targets = 0

    if not subscriptions:
        targets.append(
            {
                "subscription_id": None,
                "target_url": None,
                "status": "no_subscription",
                "message": "لا يوجد اشتراك نشط لهذا المستهلك والمورد — لم يُرسل شيء.",
            }
        )
    else:
        async with httpx.AsyncClient(
            timeout=10.0,
            follow_redirects=False,
            trust_env=False,
        ) as client:
            for subscription in subscriptions:
                if not subscription.target_url:
                    targets.append(
                        {
                            "subscription_id": str(subscription.id),
                            "target_url": None,
                            "status": "not_configured",
                            "message": "الاشتراك نشط لكنه بلا عنوان مستقبل — الاسترجاع محلي فقط.",
                        }
                    )
                    continue

                reachable, probe_error = await _probe_target(subscription.target_url)
                if not reachable:
                    targets.append(
                        {
                            "subscription_id": str(subscription.id),
                            "target_url": subscription.target_url,
                            "status": "unreachable",
                            "error": probe_error,
                            "message": "تعذّر فتح اتصال TCP بالمستقبل — لم يُرسل شيء.",
                        }
                    )
                    continue

                connected_targets += 1
                if not deliver:
                    targets.append(
                        {
                            "subscription_id": str(subscription.id),
                            "target_url": subscription.target_url,
                            "status": "connected_only",
                            "message": "الاتصال بالمستقبل مؤكد فعلياً؛ لم يُرسل أي سجل في هذا الوضع.",
                        }
                    )
                    continue

                try:
                    validate_webhook_configuration(
                        subscription.target_url, subscription.secret_ref
                    )
                except ValidationFailedError as exc:
                    targets.append(
                        {
                            "subscription_id": str(subscription.id),
                            "target_url": subscription.target_url,
                            "status": "connected_not_deliverable",
                            "error": str(exc),
                            "message": "الاتصال مؤكد لكن إعداد التوقيع/القائمة المسموحة ناقص.",
                        }
                    )
                    continue

                secret_ref = subscription.secret_ref
                if secret_ref is None:
                    continue
                secret = settings.handoff.webhook_secrets[secret_ref].get_secret_value()
                body = (
                    "".join(
                        f"{json.dumps(item, ensure_ascii=False, default=str)}\n"
                        for item in items
                    )
                ).encode("utf-8")
                timestamp = str(int(datetime.now(UTC).timestamp()))
                replay_cursor = f"replay-{uuid.uuid4().hex}"
                signature = hmac.new(
                    secret.encode("utf-8"),
                    timestamp.encode("ascii") + b"." + replay_cursor.encode("utf-8") + b"." + body,
                    hashlib.sha256,
                ).hexdigest()
                try:
                    response = await client.post(
                        subscription.target_url,
                        content=body,
                        headers={
                            "Content-Type": "application/x-ndjson",
                            "X-SOC-Contract-Version": HANDOFF_CONTRACT_VERSION,
                            "X-SOC-Timestamp": timestamp,
                            "X-SOC-Signature": f"sha256={signature}",
                            "X-SOC-Subscription-ID": str(subscription.id),
                            "X-SOC-Event-Count": str(len(items)),
                            "X-SOC-Next-Cursor": replay_cursor,
                            "X-SOC-Replay": "true",
                        },
                    )
                except httpx.RequestError as exc:
                    targets.append(
                        {
                            "subscription_id": str(subscription.id),
                            "target_url": subscription.target_url,
                            "status": "delivery_failed",
                            "error": type(exc).__name__,
                            "message": "فشل الإرسال بعد نجاح فتح الاتصال.",
                        }
                    )
                    continue

                if response.is_success:
                    delivered_count += len(items)
                    targets.append(
                        {
                            "subscription_id": str(subscription.id),
                            "target_url": subscription.target_url,
                            "status": "delivered",
                            "http_status": response.status_code,
                            "count": len(items),
                            "message": "تأكيد استلام من المستقبل.",
                        }
                    )
                else:
                    targets.append(
                        {
                            "subscription_id": str(subscription.id),
                            "target_url": subscription.target_url,
                            "status": "rejected",
                            "http_status": response.status_code,
                            "error": response.text[:200],
                            "message": "المستقبل رفض الدفعة — لم يُعتبر الترحيل ناجحاً.",
                        }
                    )

    if delivered_count:
        honest_status = "delivered"
    elif connected_targets and not deliver:
        honest_status = "connected_only"
    elif backup_path:
        honest_status = "backup_only"
    else:
        honest_status = "not_connected"

    return {
        "items": items,
        "total": total,
        "offset": offset,
        "limit": limit,
        "has_next": offset + len(items) < total,
        "backup_path": backup_path,
        "delivered_count": delivered_count,
        "connected_targets": connected_targets,
        "delivery_requested": deliver,
        "honest_status": honest_status,
        "targets": targets,
    }


async def list_active_subscriptions_service(
    session: AsyncSession,
) -> list[HandoffSubscription]:
    """يسترجع جميع الاشتراكات النشطة."""
    return await list_subscriptions_service(session)


async def get_subscription_by_id_service(
    session: AsyncSession,
    subscription_id: uuid.UUID,
) -> HandoffSubscription | None:
    """يسترجع اشتراكاً واحداً."""
    q = select(HandoffSubscription).where(HandoffSubscription.id == subscription_id)
    return (await session.execute(q)).scalars().first()


async def create_subscription_service(
    session: AsyncSession,
    name: str,
    consumer: str,
    channel: str,
    filters: dict[str, Any],
    format: str = "core",
    resource: str = HandoffResource.EVENTS.value,
    target_url: str | None = None,
    secret_ref: str | None = None,
    secret_hash: str | None = None,
    created_by: uuid.UUID | None = None,
) -> HandoffSubscription:
    """ينشئ اشتراكاً جديداً."""
    _validate_consumer_resource(consumer, resource)
    _validate_handoff_format(format)
    if channel == HandoffChannel.WEBHOOK:
        validate_webhook_configuration(target_url, secret_ref)
    elif channel == HandoffChannel.PULL_NDJSON:
        if target_url is not None or secret_ref is not None:
            raise ValidationFailedError("قناة pull_ndjson لا تقبل عنواناً أو مرجع سرّ")
    elif channel == HandoffChannel.KAFKA:
        raise ConflictError("قناة Kafka غير منفذة؛ استخدم pull_ndjson أو webhook")
    else:
        raise ValidationFailedError("قناة التسليم غير معروفة")

    sub = HandoffSubscription(
        name=name,
        consumer=consumer,
        resource=resource,
        channel=channel,
        filters=filters,
        format=format,
        target_url=target_url,
        secret_ref=secret_ref,
        secret_hash=secret_hash or hashlib.sha256(secrets.token_bytes(32)).hexdigest(),
        is_active=True,
        created_by=created_by,
    )
    session.add(sub)
    await session.flush()
    await session.commit()
    return sub


async def update_subscription_service(
    session: AsyncSession,
    subscription_id: uuid.UUID,
    name: str | None = None,
    filters: dict[str, Any] | None = None,
    format: str | None = None,
    resource: str | None = None,
    target_url: str | None = None,
    secret_ref: str | None = None,
    is_active: bool | None = None,
) -> HandoffSubscription | None:
    """يُحدّث اشتراكاً."""
    sub = await get_subscription_by_id_service(session, subscription_id)
    if not sub:
        return None

    if resource is not None and resource != sub.resource:
        _validate_consumer_resource(sub.consumer, resource)
        sub.resource = resource
        sub.cursor = None
        sub.cursor_updated_at = None
    if format is not None:
        _validate_handoff_format(format)
    if name is not None:
        sub.name = name
    if filters is not None:
        sub.filters = filters
    if format is not None:
        sub.format = format
    if target_url is not None:
        sub.target_url = target_url
    if secret_ref is not None:
        sub.secret_ref = secret_ref
    if sub.channel == HandoffChannel.WEBHOOK and (
        is_active is True or target_url is not None or secret_ref is not None
    ):
        validate_webhook_configuration(sub.target_url, sub.secret_ref)
    if is_active is not None:
        sub.is_active = is_active
        if is_active:
            sub.disabled_at = None
            sub.disabled_reason = None
            sub.consecutive_failures = 0
            sub.last_error = None
            sub.last_attempt_at = None
            sub.last_status = HandoffDeliveryStatus.PENDING

    await session.flush()
    await session.commit()
    return sub


async def deactivate_subscription_service(
    session: AsyncSession,
    subscription_id: uuid.UUID,
) -> bool:
    """يُعطّل اشتراكاً."""
    sub = await get_subscription_by_id_service(session, subscription_id)
    if not sub:
        return False
    sub.is_active = False
    await session.flush()
    await session.commit()
    return True


async def list_subscriptions_for_alert_service(
    session: AsyncSession,
    alert_severity: str,
    alert_rule_id: str,
    alert_tags: list[str] | None = None,
) -> list[HandoffSubscription]:
    """يسترجع الاشتراكات النشطة التي تطابق تنبيهاً معيناً."""
    all_active = await list_active_subscriptions_service(session)
    matched = []
    for sub in all_active:
        if _alert_matches_filter(alert_severity, alert_rule_id, alert_tags or [], sub.filters):
            matched.append(sub)
    return matched


def _alert_matches_filter(
    severity: str,
    rule_id: str,
    tags: list[str],
    filters: dict[str, Any],
) -> bool:
    """يتحقق إذا كان التنبيه يطابق فلتر الاشتراك."""
    if "severities" in filters and severity not in filters["severities"]:
        return False
    if "rule_ids" in filters and rule_id not in filters["rule_ids"]:
        return False
    return not filters.get("tags") or any(tag in tags for tag in filters["tags"])


def _decode_event_cursor(cursor: str) -> tuple[datetime, str]:
    try:
        timestamp, event_id = cursor.split("|", maxsplit=1)
        event_timestamp = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except (ValueError, TypeError) as exc:
        raise ValidationFailedError("مؤشر التسليم غير صالح") from exc
    if event_timestamp.tzinfo is None or not event_id:
        raise ValidationFailedError("مؤشر التسليم غير صالح")
    return event_timestamp.astimezone(UTC), event_id


def _encode_cursor(timestamp: datetime, item_id: str) -> str:
    value = timestamp.astimezone(UTC).isoformat().replace("+00:00", "Z")
    return f"{value}|{item_id}"


_ALERT_CURSOR_PREFIX = "alert-updated:"


def _encode_alert_cursor(alert: AlertState) -> str:
    return _ALERT_CURSOR_PREFIX + _encode_cursor(alert.updated_at, alert.alert_id)


def _decode_alert_cursor(cursor: str) -> tuple[datetime, str, bool]:
    if cursor.startswith(_ALERT_CURSOR_PREFIX):
        timestamp, alert_id = _decode_event_cursor(cursor[len(_ALERT_CURSOR_PREFIX) :])
        return timestamp, alert_id, True
    timestamp, alert_id = _decode_event_cursor(cursor)
    return timestamp, alert_id, False


def _encode_event_cursor(event: NormalizedEvent) -> str:
    return _encode_cursor(event.event_timestamp, event.event_id)


def _matches_tags(event: NormalizedEvent, filters: dict[str, Any]) -> bool:
    requested = _filter_values(filters, "tags")
    if not requested:
        return True
    payload = event.payload or {}
    rule = payload.get("rule") or {}
    tags = rule.get("tags") or []
    return isinstance(tags, list) and any(tag in tags for tag in requested)


def _filter_values(filters: dict[str, Any], name: str) -> list[str]:
    value = filters.get(name)
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValidationFailedError(f"فلتر الاشتراك {name} يجب أن يكون قائمة نصية")
    return value


def _validate_handoff_format(format_name: str) -> None:
    if format_name not in {"core", "full", "p2", "p3"}:
        raise ValidationFailedError("صيغة التسليم يجب أن تكون core أو full أو p2 أو p3")


def _event_for_handoff(event: NormalizedEvent, format_name: str) -> dict[str, Any]:
    payload = event.payload or {}
    if format_name == "full":
        return payload
    if format_name in {"p2", "p3"}:
        from app.modules.reports.service import _format_event

        return _format_event(event, format_name)
    return {
        "event_id": payload.get("event_id") or event.event_id,
        "@timestamp": payload.get("@timestamp") or event.event_timestamp.isoformat(),
        "source": payload.get("source"),
        "destination": payload.get("destination"),
        "event": payload.get("event"),
        "host": payload.get("host"),
        "user": payload.get("user"),
        "rule": payload.get("rule"),
        "message": payload.get("message"),
        "collector": payload.get("collector"),
        "pipeline": payload.get("pipeline"),
    }


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _alert_for_handoff(alert: AlertState) -> dict[str, Any]:
    return {
        "alert_id": alert.alert_id,
        "event_id": alert.event_id,
        "rule_id": alert.rule_id,
        "rule_level": alert.rule_level,
        "title": alert.title,
        "description": alert.description,
        "severity": alert.severity,
        "severity_score": alert.severity_score,
        "risk_score": alert.risk_score,
        "confidence": alert.confidence,
        "status": alert.status,
        "occurrence_count": alert.occurrence_count,
        "first_seen": alert.first_seen.isoformat() if alert.first_seen else None,
        "last_seen": alert.last_seen.isoformat() if alert.last_seen else None,
        "updated_at": _iso(getattr(alert, "updated_at", None)),
        "asset_id": str(alert.asset_id) if alert.asset_id else None,
        "assignee_id": (
            str(alert.assignee_id) if getattr(alert, "assignee_id", None) else None
        ),
        "assigned_by": (
            str(alert.assigned_by) if getattr(alert, "assigned_by", None) else None
        ),
        "assigned_at": _iso(getattr(alert, "assigned_at", None)),
        "ack_by": str(alert.ack_by) if getattr(alert, "ack_by", None) else None,
        "ack_at": _iso(getattr(alert, "ack_at", None)),
        "ack_comment": getattr(alert, "ack_comment", None),
        "closed_by": (
            str(alert.closed_by) if getattr(alert, "closed_by", None) else None
        ),
        "closed_at": _iso(getattr(alert, "closed_at", None)),
        "close_reason": getattr(alert, "close_reason", None),
        "close_comment": getattr(alert, "close_comment", None),
        "tags": alert.tags or [],
        "sla_breached": alert.sla_breached,
        "sla_due_at": alert.sla_due_at.isoformat() if alert.sla_due_at else None,
    }


def _raw_for_handoff(raw: RawEvent) -> dict[str, Any]:
    return {
        "raw_id": raw.raw_id,
        "source_id": raw.source_id,
        "collector_id": raw.collector_id,
        "collector_type": raw.collector_type,
        "source_type": raw.source_type,
        "source_name": raw.source_name,
        "source_ip": raw.source_ip,
        "source_hostname": raw.source_hostname,
        "original_timestamp": (
            raw.original_timestamp.isoformat() if raw.original_timestamp else None
        ),
        "received_at": raw.received_at.isoformat() if raw.received_at else None,
        "payload_format": raw.payload_format,
        "payload_hash": raw.payload_hash,
        "processing_status": raw.processing_status,
        "processing_error": raw.processing_error,
        "normalized_event_id": raw.normalized_event_id,
        "raw_payload": raw.raw_payload,
    }


async def pull_subscription_events_service(
    session: AsyncSession,
    subscription_id: uuid.UUID,
    *,
    cursor: str | None,
    limit: int,
    format_override: str | None = None,
    expected_channel: str = HandoffChannel.PULL_NDJSON,
) -> tuple[list[str], str | None, bool]:
    """Fetches filtered normalized events as NDJSON records without advancing the cursor."""
    subscription = await get_subscription_by_id_service(session, subscription_id)
    if subscription is None:
        raise NotFoundError("الاشتراك غير موجود")
    if not subscription.is_active:
        raise ConflictError("الاشتراك معطّل")
    if subscription.channel != expected_channel:
        raise ConflictError(f"قناة الاشتراك ليست {expected_channel}")
    resource = getattr(subscription, "resource", HandoffResource.EVENTS.value)
    if format_override is not None and resource == HandoffResource.EVENTS.value:
        _validate_handoff_format(format_override)
    effective_format = format_override or subscription.format

    start_cursor = cursor if cursor is not None else subscription.cursor
    filters = subscription.filters or {}

    if resource == HandoffResource.ALERTS.value:
        return await _pull_alert_records(
            session,
            start_cursor=start_cursor,
            limit=limit,
            filters=filters,
        )
    if resource == HandoffResource.RAW_EVENTS.value:
        return await _pull_raw_records(
            session,
            start_cursor=start_cursor,
            limit=limit,
            filters=filters,
        )

    statement = select(NormalizedEvent).order_by(
        NormalizedEvent.event_timestamp, NormalizedEvent.event_id
    )
    if start_cursor:
        timestamp, event_id = _decode_event_cursor(start_cursor)
        statement = statement.where(
            or_(
                NormalizedEvent.event_timestamp > timestamp,
                and_(
                    NormalizedEvent.event_timestamp == timestamp,
                    NormalizedEvent.event_id > event_id,
                ),
            )
        )

    source_types = _filter_values(filters, "source_types") or _filter_values(filters, "sources")
    if source_types:
        statement = statement.where(NormalizedEvent.source_type.in_(source_types))
    severities = _filter_values(filters, "severities")
    if severities:
        labels = [str(value) for value in severities if not str(value).isdigit()]
        numeric = [int(value) for value in severities if str(value).isdigit()]
        conditions = []
        if labels:
            conditions.append(NormalizedEvent.severity_label.in_(labels))
        if numeric:
            conditions.append(NormalizedEvent.severity.in_(numeric))
        if conditions:
            statement = statement.where(or_(*conditions))
    rule_ids = _filter_values(filters, "rule_ids")
    if rule_ids:
        statement = statement.where(NormalizedEvent.rule_id.in_(rule_ids))

    has_tag_filter = bool(_filter_values(filters, "tags"))
    scan_limit = min(max(limit * 20, limit + 1), 5000) if has_tag_filter else limit + 1
    rows = list(
        (
            await session.execute(statement.limit(scan_limit))
        ).scalars().all()
    )
    matched = [row for row in rows if _matches_tags(row, filters)]
    selected = matched[:limit]
    has_more = (
        len(matched) > limit or (has_tag_filter and len(rows) == scan_limit)
        if has_tag_filter
        else len(rows) > limit
    )
    if selected:
        next_cursor: str | None = _encode_event_cursor(selected[-1])
    elif rows and has_tag_filter:
        next_cursor = _encode_event_cursor(rows[-1])
    else:
        next_cursor = start_cursor

    lines = [
        json.dumps(
            _event_for_handoff(row, effective_format),
            ensure_ascii=False,
            separators=(",", ":"),
        )
        for row in selected
    ]
    return lines, next_cursor, has_more


async def queue_alert_handoff_service(
    session: AsyncSession,
    alert_id: str,
) -> dict[str, Any] | None:
    """يُسجّل قراراً/تنبيهاً للترحيل دون اشتراط اتصال لحظي.

    تحديث ``updated_at`` يجعل التنبيه يدخل تدفّق التسليم المعتمد على الزمن؛
    فيلتقطه عامل الـ webhook عند توفر الاتصال، أو يسحبه مستهلك pull في
    زيارته التالية. لا يُفقد القرار إذا كانت المنصة الأخرى غير متصلة.
    """
    alert = (
        await session.execute(select(AlertState).where(AlertState.alert_id == alert_id))
    ).scalars().first()
    if alert is None:
        return None

    now = datetime.now(UTC)
    alert.updated_at = now
    await session.flush()
    await session.commit()

    subscriptions = await list_subscriptions_for_alert_service(
        session,
        alert.severity,
        alert.rule_id,
        alert.tags or [],
    )
    webhook_count = sum(
        1 for sub in subscriptions if sub.channel == HandoffChannel.WEBHOOK
    )
    pull_count = sum(
        1 for sub in subscriptions if sub.channel == HandoffChannel.PULL_NDJSON
    )
    if subscriptions:
        message = (
            f"تم تجهيز التنبيه للترحيل إلى {len(subscriptions)} اشتراك نشط "
            f"({webhook_count} webhook، {pull_count} pull). سيُسلَّم تلقائياً "
            "عند توفر الاتصال أو عند السحب التالي — لا حاجة لاتصال لحظي الآن."
        )
    else:
        message = (
            "تم تسجيل القرار محلياً، لكن لا يوجد اشتراك نشط لمورد التنبيهات. "
            "أنشئ اشتراكاً في صفحة التسليم ليُسلَّم عند توفر الاتصال."
        )

    return {
        "alert_id": alert.alert_id,
        "status": alert.status,
        "queued_at": now.isoformat(),
        "subscriptions": len(subscriptions),
        "webhook_subscriptions": webhook_count,
        "pull_subscriptions": pull_count,
        "queued": True,
        "message": message,
    }


async def _pull_alert_records(
    session: AsyncSession,
    *,
    start_cursor: str | None,
    limit: int,
    filters: dict[str, Any],
) -> tuple[list[str], str | None, bool]:
    statement = select(AlertState).order_by(AlertState.updated_at, AlertState.alert_id)
    if start_cursor:
        timestamp, alert_id, updated_cursor = _decode_alert_cursor(start_cursor)
        if updated_cursor:
            statement = statement.where(
                or_(
                    AlertState.updated_at > timestamp,
                    and_(
                        AlertState.updated_at == timestamp,
                        AlertState.alert_id > alert_id,
                    ),
                )
            )
        else:
            statement = statement.where(
                or_(
                    AlertState.updated_at > timestamp,
                    and_(
                        AlertState.updated_at == timestamp,
                        AlertState.alert_id > alert_id,
                    ),
                    AlertState.first_seen > timestamp,
                )
            )

    severities = [str(value) for value in _filter_values(filters, "severities")]
    if severities:
        statement = statement.where(AlertState.severity.in_(severities))
    rule_ids = _filter_values(filters, "rule_ids")
    if rule_ids:
        statement = statement.where(AlertState.rule_id.in_(rule_ids))
    tags = _filter_values(filters, "tags")
    scan_limit = min(max(limit * 20, limit + 1), 5000) if tags else limit + 1
    rows = list((await session.execute(statement.limit(scan_limit))).scalars().all())
    matched = [
        row
        for row in rows
        if not tags or any(tag in (row.tags or []) for tag in tags)
    ]
    selected = matched[:limit]
    has_more = len(matched) > limit or (bool(tags) and len(rows) == scan_limit)
    next_cursor = (
        _encode_alert_cursor(selected[-1])
        if selected
        else start_cursor
    )
    lines = [
        json.dumps(
            _alert_for_handoff(row),
            ensure_ascii=False,
            separators=(",", ":"),
            default=str,
        )
        for row in selected
    ]
    return lines, next_cursor, has_more


async def _pull_raw_records(
    session: AsyncSession,
    *,
    start_cursor: str | None,
    limit: int,
    filters: dict[str, Any],
) -> tuple[list[str], str | None, bool]:
    statement = select(RawEvent).order_by(RawEvent.received_at, RawEvent.raw_id)
    if start_cursor:
        timestamp, raw_id = _decode_event_cursor(start_cursor)
        statement = statement.where(
            or_(
                RawEvent.received_at > timestamp,
                and_(
                    RawEvent.received_at == timestamp,
                    RawEvent.raw_id > raw_id,
                ),
            )
        )
    source_types = _filter_values(filters, "source_types") or _filter_values(filters, "sources")
    if source_types:
        statement = statement.where(RawEvent.source_type.in_(source_types))
    rows = list((await session.execute(statement.limit(limit + 1))).scalars().all())
    selected = rows[:limit]
    has_more = len(rows) > limit
    next_cursor = (
        _encode_cursor(selected[-1].received_at, selected[-1].raw_id)
        if selected
        else start_cursor
    )
    lines = [
        json.dumps(
            _raw_for_handoff(row),
            ensure_ascii=False,
            separators=(",", ":"),
            default=str,
        )
        for row in selected
    ]
    return lines, next_cursor, has_more


async def acknowledge_subscription_cursor_service(
    session: AsyncSession,
    subscription_id: uuid.UUID,
    cursor: str,
    *,
    principal: Principal | None = None,
    context: RequestContext | None = None,
    expected_channel: str = HandoffChannel.PULL_NDJSON,
) -> HandoffSubscription:
    result = await session.execute(
        select(HandoffSubscription)
        .where(HandoffSubscription.id == subscription_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    subscription = result.scalars().first()
    if subscription is None:
        raise NotFoundError("الاشتراك غير موجود")
    if not subscription.is_active:
        raise ConflictError("الاشتراك معطّل")
    if subscription.channel != expected_channel:
        raise ConflictError(f"قناة الاشتراك ليست {expected_channel}")
    resource = getattr(subscription, "resource", HandoffResource.EVENTS.value)
    if resource == HandoffResource.ALERTS.value:
        timestamp, item_id, updated_cursor = _decode_alert_cursor(cursor)
        cursor_column = AlertState.updated_at if updated_cursor else AlertState.first_seen
        cursor_exists = await session.execute(
            select(AlertState.alert_id).where(
                AlertState.alert_id == item_id,
                cursor_column == timestamp,
            )
        )
    else:
        timestamp, item_id = _decode_event_cursor(cursor)
        if resource == HandoffResource.RAW_EVENTS.value:
            cursor_exists = await session.execute(
                select(RawEvent.raw_id).where(
                    RawEvent.raw_id == item_id,
                    RawEvent.received_at == timestamp,
                )
            )
        else:
            cursor_exists = await session.execute(
                select(NormalizedEvent.event_id).where(
                    NormalizedEvent.event_id == item_id,
                    NormalizedEvent.event_timestamp == timestamp,
                )
            )
    if cursor_exists.scalar_one_or_none() is None:
        raise NotFoundError("المؤشر لا يطابق سجلاً محفوظاً")
    if subscription.cursor:
        if resource == HandoffResource.ALERTS.value:
            current_timestamp, current_id, _ = _decode_alert_cursor(subscription.cursor)
        else:
            current_timestamp, current_id = _decode_event_cursor(subscription.cursor)
        if (timestamp, item_id) < (current_timestamp, current_id):
            raise ValidationFailedError("لا يمكن إرجاع مؤشر التسليم إلى الخلف")

    previous_cursor = subscription.cursor
    now = datetime.now(UTC)
    subscription.cursor = cursor
    subscription.cursor_updated_at = now
    subscription.last_delivery_at = now
    subscription.last_attempt_at = now
    subscription.last_status = HandoffDeliveryStatus.DELIVERED
    subscription.consecutive_failures = 0
    subscription.last_error = None
    await record_audit(
        session,
        action=AuditAction.HANDOFF_DELIVER,
        resource_type="handoff_subscription",
        resource_id=subscription.id,
        actor=cast(ActorLike, principal) if principal is not None else None,
        actor_type=ActorType.SYSTEM if principal is None else None,
        before={"cursor": previous_cursor},
        after={"cursor": cursor},
        context=context,
    )
    await session.commit()
    return subscription


async def claim_webhook_delivery_service(
    session: AsyncSession,
    subscription_id: uuid.UUID,
    expected_cursor: str | None,
    *,
    retry_base_seconds: float,
    retry_max_seconds: float,
) -> HandoffSubscription | None:
    """Atomically claims one due batch, preventing duplicate workers from racing."""
    result = await session.execute(
        select(HandoffSubscription)
        .where(HandoffSubscription.id == subscription_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    subscription = result.scalars().first()
    if (
        subscription is None
        or not subscription.is_active
        or subscription.channel != HandoffChannel.WEBHOOK
        or subscription.cursor != expected_cursor
    ):
        await session.rollback()
        return None

    now = datetime.now(UTC)
    if (
        subscription.last_status in {
            HandoffDeliveryStatus.PENDING,
            HandoffDeliveryStatus.FAILED,
        }
        and subscription.last_attempt_at is not None
    ):
        exponent = max(subscription.consecutive_failures, 1) - 1
        delay = min(retry_base_seconds * (2**exponent), retry_max_seconds)
        if now < subscription.last_attempt_at + timedelta(seconds=delay):
            await session.rollback()
            return None

    subscription.last_attempt_at = now
    subscription.last_status = HandoffDeliveryStatus.PENDING
    await session.commit()
    return subscription


async def release_empty_webhook_claim_service(
    session: AsyncSession,
    subscription_id: uuid.UUID,
    claimed_at: datetime,
) -> None:
    """Releases a claim when the normalized-event query found no matching events."""
    result = await session.execute(
        select(HandoffSubscription)
        .where(HandoffSubscription.id == subscription_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    subscription = result.scalars().first()
    if (
        subscription is not None
        and subscription.is_active
        and subscription.last_status == HandoffDeliveryStatus.PENDING
        and subscription.last_attempt_at == claimed_at
    ):
        subscription.last_attempt_at = None
        await session.commit()
        return
    await session.rollback()


async def record_webhook_failure_service(
    session: AsyncSession,
    subscription_id: uuid.UUID,
    error_code: str,
    *,
    max_consecutive_failures: int,
) -> HandoffSubscription | None:
    """Persists a sanitized failure and opens the subscription circuit if needed."""
    result = await session.execute(
        select(HandoffSubscription)
        .where(HandoffSubscription.id == subscription_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    subscription = result.scalars().first()
    if subscription is None or not subscription.is_active:
        await session.rollback()
        return None

    now = datetime.now(UTC)
    subscription.failures += 1
    subscription.consecutive_failures += 1
    subscription.last_attempt_at = now
    subscription.last_status = HandoffDeliveryStatus.FAILED
    subscription.last_error = error_code[:256]
    if subscription.consecutive_failures >= max_consecutive_failures:
        subscription.is_active = False
        subscription.disabled_at = now
        subscription.disabled_reason = "consecutive_delivery_failures"
        subscription.last_status = HandoffDeliveryStatus.DISABLED
    await session.commit()
    return subscription
