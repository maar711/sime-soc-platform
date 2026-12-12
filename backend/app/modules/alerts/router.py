"""مسارات التنبيهات الأوّلية — Phase 6 / UC-04."""

from __future__ import annotations

import asyncio
import json
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import Principal, require_permission
from app.db.dependency import get_db_session
from app.db.session import get_session_factory
from app.modules.alerts.service import (
    acknowledge_alert_service,
    assign_alert_service,
    close_alert_service,
    create_alert_note_service,
    get_alert_detail_service,
    get_alert_queue_service,
    get_rule_fp_rate_service,
    list_alert_notes_service,
    mark_false_positive_service,
    stats_alerts_service,
    update_alert_status_service,
)
from app.modules.handoff.service import queue_alert_handoff_service

router = APIRouter(prefix="/alerts", tags=["التنبيهات"])


# ─── schemas ──────────────────────────────────────────────────────

class AcknowledgePayload(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    comment: str | None = None


class AssignPayload(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    assignee_id: UUID


class ClosePayload(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    reason: str
    comment: str | None = None
    fp_label: str | None = None


class FalsePositivePayload(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    reason: str
    confidence: str = "medium"
    comment: str | None = None


class StatusPayload(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    status: str


class NotePayload(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    body: str


# ─── queue ─────────────────────────────────────────────────────────

@router.get("", name="alert_queue")
async def list_alerts(
    status: str | None = Query(None, description="فلترة بالحالة"),
    severity: str | None = Query(None, description="فلترة بالخطورة"),
    assignee_id: str | None = Query(None, description="فلترة بالمحلل"),
    rule_id: str | None = Query(None, description="فلترة بالقاعدة"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    session: AsyncSession = Depends(get_db_session),
    _authorize: None = Depends(require_permission("alerts:read")),
) -> dict[str, Any]:
    """يسترجع طابور التنبيهات المفتوحة."""
    return await get_alert_queue_service(
        session, status, severity, assignee_id, rule_id, page, page_size
    )


@router.get("/stats", name="alert_stats")
async def get_stats(
    session: AsyncSession = Depends(get_db_session),
    _authorize: None = Depends(require_permission("alerts:read")),
) -> dict[str, Any]:
    """إحصائيات سريعة للتنبيهات."""
    return await stats_alerts_service(session)


@router.get("/stream", name="alerts_stream")
async def alerts_stream(
    _authorize: None = Depends(require_permission("alerts:read")),
) -> StreamingResponse:
    """بث حيّ للتنبيهات المفتوحة — SSE كل 5 ثوانٍ."""
    async def event_stream():
        while True:
            async with get_session_factory()() as session:
                queue = await get_alert_queue_service(session, page=1, page_size=15)
                stats = await stats_alerts_service(session)
            payload = {
                "alerts": queue["items"],
                "total": queue["total"],
                "stats": stats,
            }
            yield "event: alerts_update\ndata: " + json.dumps(payload, ensure_ascii=False, default=str) + "\n\n"
            await asyncio.sleep(5)

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.get("/rules/{rule_id}/fp-rate", name="rule_fp_rate")
async def rule_fp_rate(
    rule_id: str,
    days: int = Query(30, ge=1, le=365),
    session: AsyncSession = Depends(get_db_session),
    _ctx: Principal = Depends(require_permission("alerts:read")),
) -> dict[str, Any]:
    """معدّل الإيجابيات الكاذبة لقاعدة داخل نافذة زمنية."""
    return await get_rule_fp_rate_service(session, rule_id, days=days)


@router.get("/{alert_id}", name="alert_detail")
async def get_alert(
    alert_id: str,
    session: AsyncSession = Depends(get_db_session),
    _authorize: None = Depends(require_permission("alerts:read")),
) -> dict[str, Any]:
    """يسترجع تفاصيل تنبيه واحد."""
    alert = await get_alert_detail_service(session, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="التنبيه غير موجود")
    return _alert_to_dict(alert)


# ─── lifecycle actions ──────────────────────────────────────────────

@router.post("/{alert_id}/acknowledge", name="acknowledge_alert")
async def acknowledge(
    alert_id: str,
    payload: AcknowledgePayload,
    session: AsyncSession = Depends(get_db_session),
    _ctx: Principal = Depends(require_permission("alerts:write")),
) -> dict[str, Any]:
    """يُقرّ المحلل التنبيه."""
    alert = await acknowledge_alert_service(
        session, alert_id, _ctx.user_id, payload.comment
    )
    if not alert:
        raise HTTPException(status_code=404, detail="التنبيه غير موجود")
    return _alert_to_dict(alert)


@router.post("/{alert_id}/assign", name="assign_alert")
async def assign(
    alert_id: str,
    payload: AssignPayload,
    session: AsyncSession = Depends(get_db_session),
    _ctx: Principal = Depends(require_permission("alerts:write")),
) -> dict[str, Any]:
    """يُسند التنبيه إلى محلل."""
    alert = await assign_alert_service(
        session, alert_id, payload.assignee_id, _ctx.user_id
    )
    if not alert:
        raise HTTPException(status_code=404, detail="التنبيه غير موجود")
    return _alert_to_dict(alert)


@router.post("/{alert_id}/close", name="close_alert")
async def close(
    alert_id: str,
    payload: ClosePayload,
    session: AsyncSession = Depends(get_db_session),
    _ctx: Principal = Depends(require_permission("alerts:write")),
) -> dict[str, Any]:
    """يُغلق التنبيه."""
    alert = await close_alert_service(
        session, alert_id, _ctx.user_id, payload.reason, payload.comment, payload.fp_label
    )
    if not alert:
        raise HTTPException(status_code=404, detail="التنبيه غير موجود")
    return _alert_to_dict(alert)


@router.post("/{alert_id}/false-positive", name="mark_false_positive")
async def mark_false_positive(
    alert_id: str,
    payload: FalsePositivePayload,
    session: AsyncSession = Depends(get_db_session),
    _ctx: Principal = Depends(require_permission("alerts:write")),
) -> dict[str, Any]:
    """يوسم التنبيه كإيجابية كاذبة ويُسجّل سمات FP منظّمة."""
    result = await mark_false_positive_service(
        session,
        alert_id,
        _ctx.user_id,
        reason=payload.reason,
        confidence=payload.confidence,
        comment=payload.comment,
    )
    if result is None:
        raise HTTPException(status_code=404, detail="التنبيه غير موجود")
    alert, feedback = result
    data = _alert_to_dict(alert)
    data["fp_feedback_id"] = feedback.id
    data["fp_label"] = feedback.label
    data["fp_confidence"] = feedback.confidence
    return data


@router.patch("/{alert_id}/status", name="update_alert_status")
async def update_status(
    alert_id: str,
    payload: StatusPayload,
    session: AsyncSession = Depends(get_db_session),
    _ctx: Principal = Depends(require_permission("alerts:write")),
) -> dict[str, Any]:
    """يُحدّث حالة التنبيه."""
    alert = await update_alert_status_service(session, alert_id, payload.status, _ctx.user_id)
    if not alert:
        raise HTTPException(status_code=404, detail="التنبيه غير موجود")
    return _alert_to_dict(alert)


@router.post("/{alert_id}/relay", name="relay_alert")
async def relay_alert(
    alert_id: str,
    session: AsyncSession = Depends(get_db_session),
    _ctx: Principal = Depends(require_permission("alerts:write")),
) -> dict[str, Any]:
    """يُجهّز التنبيه وقراره الحالي للترحيل إلى بقية المنصات.

    لا يشترط اتصالاً لحظياً: يحدّث ``updated_at`` فيدخل الترحيل التدفق
    المعتمد على المؤشر، ويعيد المحاولة تلقائياً عند توفر الاتصال.
    """
    result = await queue_alert_handoff_service(session, alert_id)
    if result is None:
        raise HTTPException(status_code=404, detail="التنبيه غير موجود")
    return result


# ─── notes ─────────────────────────────────────────────────────────

@router.get("/{alert_id}/notes", name="alert_notes")
async def get_notes(
    alert_id: str,
    session: AsyncSession = Depends(get_db_session),
    _authorize: None = Depends(require_permission("alerts:read")),
) -> list[dict[str, Any]]:
    """يسترجع تعليقات تنبيه."""
    notes = await list_alert_notes_service(session, alert_id)
    return [_note_to_dict(n) for n in notes]


@router.post("/{alert_id}/notes", name="add_alert_note")
async def add_note(
    alert_id: str,
    payload: NotePayload,
    session: AsyncSession = Depends(get_db_session),
    _ctx: Principal = Depends(require_permission("alerts:write")),
) -> dict[str, Any]:
    """يُضيف تعليقاً على تنبيه."""
    note = await create_alert_note_service(session, alert_id, _ctx.user_id, payload.body)
    return _note_to_dict(note)


# ─── helpers ────────────────────────────────────────────────────────

def _alert_to_dict(a) -> dict[str, Any]:
    return {
        "alert_id": a.alert_id,
        "event_id": a.event_id,
        "rule_id": a.rule_id,
        "rule_level": a.rule_level,
        "title": a.title,
        "description": a.description,
        "severity": a.severity,
        "severity_score": a.severity_score,
        "risk_score": a.risk_score,
        "confidence": a.confidence,
        "status": a.status,
        "dedup_key": a.dedup_key,
        "occurrence_count": a.occurrence_count,
        "first_seen": a.first_seen.isoformat() if a.first_seen else None,
        "last_seen": a.last_seen.isoformat() if a.last_seen else None,
        "asset_id": str(a.asset_id) if a.asset_id else None,
        "assignee_id": str(a.assignee_id) if a.assignee_id else None,
        "sla_due_at": a.sla_due_at.isoformat() if a.sla_due_at else None,
        "sla_breached": a.sla_breached,
        "tags": a.tags or [],
        "closed_at": a.closed_at.isoformat() if a.closed_at else None,
        "close_reason": a.close_reason,
    }


def _note_to_dict(n) -> dict[str, Any]:
    return {
        "id": n.id,
        "alert_id": n.alert_id,
        "user_id": str(n.user_id),
        "body": n.body,
        "created_at": n.created_at.isoformat() if n.created_at else None,
    }
