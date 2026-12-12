"""مسارات التسليم الآلي — Phase 11."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.responses import Response

from app.core.constants import HandoffResource, Permission
from app.core.context import RequestContextDep
from app.core.dependencies import Principal, require_permission
from app.db.dependency import get_db_session
from app.db.models.handoff import HandoffSubscription
from app.modules.handoff.service import (
    HANDOFF_CONTRACT_VERSION,
    acknowledge_subscription_cursor_service,
    create_subscription_service,
    deactivate_subscription_service,
    deliver_historical_replay_service,
    get_subscription_by_id_service,
    list_subscriptions_service,
    pull_subscription_events_service,
    replay_historical_events_service,
    update_subscription_service,
)

router = APIRouter(prefix="/handoff", tags=["التسليم"])
_read_handoff = require_permission(Permission.HANDOFF_READ)
_ack_handoff = require_permission(Permission.HANDOFF_ACK)

SessionDep = Annotated[AsyncSession, Depends(get_db_session)]
ReadHandoffDep = Annotated[Principal, Depends(_read_handoff)]
AckHandoffDep = Annotated[Principal, Depends(_ack_handoff)]
AdminHandoffDep = Annotated[Principal, Depends(require_permission("handoff:admin"))]


# ─── schemas ──────────────────────────────────────────────────────

class CreateSubscriptionPayload(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    name: str
    consumer: str = Field(pattern="^(project_1|project_2|project_3)$")
    channel: str
    filters: dict[str, Any]
    format: str = "core"
    resource: str = Field(
        default=HandoffResource.EVENTS.value,
        pattern="^(events|alerts|raw_events)$",
    )
    target_url: str | None = Field(default=None, max_length=512)
    secret_ref: str | None = Field(default=None, max_length=128)


class UpdateSubscriptionPayload(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    name: str | None = None
    filters: dict[str, Any] | None = None
    format: str | None = None
    resource: str | None = Field(
        default=None,
        pattern="^(events|alerts|raw_events)$",
    )
    target_url: str | None = Field(default=None, max_length=512)
    secret_ref: str | None = Field(default=None, max_length=128)
    is_active: bool | None = None


class SubscriptionCursorPayload(BaseModel):
    cursor: str = Field(min_length=1, max_length=255)


class HandoffReplayPayload(BaseModel):
    time_from: datetime
    time_to: datetime
    consumer: str = Field(pattern="^(project_1|project_2|project_3)$")
    resource: str = Field(
        default=HandoffResource.EVENTS.value,
        pattern="^(events|alerts|raw_events)$",
    )
    format: str = Field(default="full", pattern="^(core|full|p2|p3)$")
    limit: int = Field(default=500, ge=1, le=500)
    offset: int = Field(default=0, ge=0)


class HandoffDeliverPayload(HandoffReplayPayload):
    """طلب ترحيل حقيقي: نسخة احتياطية + تحقق اتصال + تسليم فعلي."""

    create_backup: bool = True
    deliver: bool = True


# ─── subscriptions ─────────────────────────────────────────────────

@router.get("/subscriptions", name="list_subscriptions")
async def list_subscriptions(
    session: SessionDep,
    _authorize: ReadHandoffDep,
    include_inactive: bool = Query(False),
) -> list[dict[str, Any]]:
    """يسترجع الاشتراكات النشطة، أو جميعها عند طلب include_inactive."""
    subs = await list_subscriptions_service(
        session,
        include_inactive=include_inactive,
    )
    return [_sub_to_dict(s) for s in subs]


@router.get("/subscriptions/{subscription_id}", name="subscription_detail")
async def get_subscription(
    subscription_id: UUID,
    session: SessionDep,
    _authorize: ReadHandoffDep,
) -> dict[str, Any]:
    """يسترجع اشتراكاً واحداً."""
    sub = await get_subscription_by_id_service(session, subscription_id)
    if not sub:
        raise HTTPException(status_code=404, detail="الاشتراك غير موجود")
    return _sub_to_dict(sub)


@router.get(
    "/subscriptions/{subscription_id}/records.ndjson",
    name="pull_subscription_records",
    response_class=Response,
)
@router.get(
    "/subscriptions/{subscription_id}/events.ndjson",
    name="pull_subscription_events",
    response_class=Response,
)
async def pull_subscription_events(
    subscription_id: UUID,
    session: SessionDep,
    _authorize: ReadHandoffDep,
    cursor: str | None = Query(None, max_length=255),
    limit: int = Query(200, ge=1, le=500),
    format: str | None = Query(
        None,
        pattern="^(core|full|p2|p3)$",
        description="تجاوز صيغة الاشتراك لهذه الدفعة: core | full | p2 | p3",
    ),
) -> Response:
    """يسحب البيانات حسب مورد الاشتراك (events / alerts / raw_events) بصيغة NDJSON.

    لا يقدّم المؤشر قبل إقرار المستهلك. المسار العام هو `records.ndjson`،
    و`events.ndjson` يبقى متوافقاً مع المستهلكين الحاليين.
    """
    lines, next_cursor, has_more = await pull_subscription_events_service(
        session,
        subscription_id,
        cursor=cursor,
        limit=limit,
        format_override=format,
    )
    return Response(
        content="".join(f"{line}\n" for line in lines),
        media_type="application/x-ndjson",
        headers={
            "Cache-Control": "no-store",
            "X-SOC-Contract-Version": HANDOFF_CONTRACT_VERSION,
            "X-Event-Count": str(len(lines)),
            "X-Has-More": str(has_more).lower(),
            "X-Next-Cursor": next_cursor or "",
        },
    )


@router.post(
    "/subscriptions/{subscription_id}/cursor",
    name="acknowledge_subscription_cursor",
)
async def acknowledge_subscription_cursor(
    subscription_id: UUID,
    payload: SubscriptionCursorPayload,
    context: RequestContextDep,
    session: SessionDep,
    principal: AckHandoffDep,
) -> dict[str, Any]:
    """يحفظ المؤشر بعد أن يؤكد المستهلك حفظ دفعة NDJSON بنجاح."""
    sub = await acknowledge_subscription_cursor_service(
        session,
        subscription_id,
        payload.cursor,
        principal=principal,
        context=context,
    )
    return {"id": str(sub.id), "cursor": sub.cursor, "last_status": sub.last_status}


@router.post("/subscriptions", name="create_subscription")
async def create_subscription(
    payload: CreateSubscriptionPayload,
    session: SessionDep,
    _ctx: AdminHandoffDep,
) -> dict[str, Any]:
    """ينشئ اشتراكاً جديداً."""
    sub = await create_subscription_service(
        session,
        name=payload.name,
        consumer=payload.consumer,
        channel=payload.channel,
        filters=payload.filters,
        format=payload.format,
        resource=payload.resource,
        target_url=payload.target_url,
        secret_ref=payload.secret_ref,
        created_by=_ctx.user_id,
    )
    return _sub_to_dict(sub)


@router.post("/replay", name="replay_historical_events")
async def replay_historical_events(
    payload: HandoffReplayPayload,
    session: SessionDep,
    _ctx: ReadHandoffDep,
) -> dict[str, Any]:
    """Returns a bounded, read-only historical replay for Project 2 or 3."""
    items, total = await replay_historical_events_service(
        session,
        time_from=payload.time_from,
        time_to=payload.time_to,
        consumer=payload.consumer,
        resource=payload.resource,
        format=payload.format,
        limit=payload.limit,
        offset=payload.offset,
    )
    return {
        "items": items,
        "total": total,
        "offset": payload.offset,
        "limit": payload.limit,
        "has_next": payload.offset + len(items) < total,
    }


@router.post("/replay/deliver", name="deliver_historical_replay")
async def deliver_historical_replay(
    payload: HandoffDeliverPayload,
    session: SessionDep,
    _ctx: AdminHandoffDep,
) -> dict[str, Any]:
    """ترحيل صادق: نسخة NDJSON محلية + فحص TCP حقيقي + تسليم موقّع عند الإمكان.

    لا يُعيد ``delivered`` إلا بعد استجابة مستقبل ناجحة. غياب الاتصال أو
    الإعداد يعطي ``backup_only``/``not_connected`` صراحةً.
    """
    return await deliver_historical_replay_service(
        session,
        time_from=payload.time_from,
        time_to=payload.time_to,
        consumer=payload.consumer,
        resource=payload.resource,
        format=payload.format,
        limit=payload.limit,
        offset=payload.offset,
        create_backup=payload.create_backup,
        deliver=payload.deliver,
    )


@router.patch("/subscriptions/{subscription_id}", name="update_subscription")
async def update_subscription(
    subscription_id: UUID,
    payload: UpdateSubscriptionPayload,
    session: SessionDep,
    _ctx: AdminHandoffDep,
) -> dict[str, Any]:
    """يُحدّث اشتراكاً."""
    sub = await update_subscription_service(
        session,
        subscription_id,
        name=payload.name,
        filters=payload.filters,
        format=payload.format,
        resource=payload.resource,
        target_url=payload.target_url,
        secret_ref=payload.secret_ref,
        is_active=payload.is_active,
    )
    if not sub:
        raise HTTPException(status_code=404, detail="الاشتراك غير موجود")
    return _sub_to_dict(sub)


@router.delete("/subscriptions/{subscription_id}", name="deactivate_subscription")
async def deactivate_subscription(
    subscription_id: UUID,
    session: SessionDep,
    _ctx: AdminHandoffDep,
) -> dict[str, str]:
    """يُعطّل اشتراكاً."""
    ok = await deactivate_subscription_service(session, subscription_id)
    if not ok:
        raise HTTPException(status_code=404, detail="الاشتراك غير موجود")
    return {"status": "deactivated"}


# ─── helpers ───────────────────────────────────────────────────────

def _sub_to_dict(s: HandoffSubscription) -> dict[str, Any]:
    return {
        "id": str(s.id),
        "name": s.name,
        "consumer": s.consumer,
        "resource": s.resource,
        "channel": s.channel,
        "format": s.format,
        "filters": s.filters,
        "cursor": s.cursor,
        "target_url": s.target_url,
        "secret_ref": s.secret_ref,
        "is_active": s.is_active,
        "last_status": s.last_status,
        "last_delivery_at": (
            s.last_delivery_at.isoformat() if s.last_delivery_at else None
        ),
        "last_attempt_at": s.last_attempt_at.isoformat() if s.last_attempt_at else None,
        "failures": s.failures,
        "consecutive_failures": s.consecutive_failures,
        "last_error": s.last_error,
        "disabled_at": s.disabled_at.isoformat() if s.disabled_at else None,
        "disabled_reason": s.disabled_reason,
        "created_by": str(s.created_by) if s.created_by else None,
        "created_at": s.created_at.isoformat() if s.created_at else None,
    }
