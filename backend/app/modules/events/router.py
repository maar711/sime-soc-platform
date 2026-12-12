"""مسارات الأحداث — Phase 16 / UC-05.

كل القراءة تمر عبر PostgreSQL (مخزن SIME الأساسي).
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict

from app.core.constants import Permission
from app.core.dependencies import AsyncSessionDep, require_permission
from app.modules.events.service import (
    get_by_severity_service,
    get_by_source_service,
    get_event_detail_service,
    get_failed_auth_service,
    get_raw_event_service,
    get_recent_service,
    get_volume_over_time_service,
    search_events_service,
)

router = APIRouter(prefix="/events", tags=["الأحداث"])


class EventSearchPayload(BaseModel):
    """بحث منظم بحقول بيضاء — لا Query DSL خام."""

    model_config = ConfigDict(str_strip_whitespace=True)
    time_from: datetime | None = None
    time_to: datetime | None = None
    source: str | None = None
    asset_id: str | None = None
    hostname: str | None = None
    severity: str | None = None
    event_type: str | None = None
    event_category: str | None = None
    username: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    action: str | None = None
    outcome: str | None = None
    quality_status: str | None = None
    search: str | None = None
    page: int = 1
    page_size: int = 50


@router.get("", name="search_events")
async def search_events(
    session: AsyncSessionDep,
    time_from: datetime | None = Query(None, description="بداية النطاق الزمني (ISO 8601)"),
    time_to: datetime | None = Query(None, description="نهاية النطاق الزمني (ISO 8601)"),
    source: str | None = Query(None, description="فلترة بالمصدر"),
    asset_id: str | None = Query(None, description="فلترة بالأصل"),
    hostname: str | None = Query(None, description="فلترة بالمضيف"),
    severity: str | None = Query(None, description="فلترة بالخطورة"),
    event_type: str | None = Query(None, description="فلترة بنوع الحدث"),
    event_category: str | None = Query(None, description="فلترة بفئة الحدث"),
    username: str | None = Query(None, description="فلترة بالمستخدم"),
    source_ip: str | None = Query(None, description="فلترة بـ IP المصدر"),
    destination_ip: str | None = Query(None, description="فلترة بـ IP الوجهة"),
    action: str | None = Query(None, description="فلترة بالفعل"),
    outcome: str | None = Query(None, description="فلترة بالنتيجة"),
    quality_status: str | None = Query(None, description="فلترة بحالة الجودة"),
    search: str | None = Query(None, description="بحث نصّي في الرسالة"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=500),
    _authorize: None = Depends(require_permission("events:read")),
) -> dict[str, Any]:
    """يبحث في الأحداث المسلسلة مع فلاتر."""
    result = await search_events_service(
        session,
        time_from=time_from,
        time_to=time_to,
        source=source,
        asset_id=asset_id,
        hostname=hostname,
        severity=severity,
        event_type=event_type,
        event_category=event_category,
        username=username,
        source_ip=source_ip,
        destination_ip=destination_ip,
        action=action,
        outcome=outcome,
        quality_status=quality_status,
        search=search,
        page=page,
        page_size=page_size,
    )
    return result.to_dict()


@router.post("/search", name="search_events_post")
async def search_events_post(
    payload: EventSearchPayload,
    session: AsyncSessionDep,
    _authorize: None = Depends(require_permission("events:read")),
) -> dict[str, Any]:
    """بحث منظم بحقول بيضاء — بديل آمن لـ Query DSL الخام."""
    result = await search_events_service(
        session,
        time_from=payload.time_from,
        time_to=payload.time_to,
        source=payload.source,
        asset_id=payload.asset_id,
        hostname=payload.hostname,
        severity=payload.severity,
        event_type=payload.event_type,
        event_category=payload.event_category,
        username=payload.username,
        source_ip=payload.source_ip,
        destination_ip=payload.destination_ip,
        action=payload.action,
        outcome=payload.outcome,
        quality_status=payload.quality_status,
        search=payload.search,
        page=max(1, payload.page),
        page_size=max(1, min(payload.page_size, 500)),
    )
    return result.to_dict()


@router.get("/{event_id}", name="event_detail")
async def get_event_detail(
    event_id: str,
    session: AsyncSessionDep,
    _authorize: None = Depends(require_permission("events:read")),
) -> dict[str, Any]:
    """يسترجع تفاصيل حدث واحد."""
    event = await get_event_detail_service(session, event_id)
    if not event:
        raise HTTPException(status_code=404, detail="الحدث غير موجود")
    return event.to_dict()


@router.get("/raw/{raw_id}", name="raw_event_detail")
async def get_raw_event(
    raw_id: str,
    session: AsyncSessionDep,
    _authorize: None = Depends(require_permission(Permission.EVENTS_READ)),
) -> dict[str, Any]:
    """يسترجع السجل الخام الأصلي (قبل التطبيع) — للتدقيق وإعادة المعالجة."""
    raw = await get_raw_event_service(session, raw_id)
    if not raw:
        raise HTTPException(status_code=404, detail="السجل الخام غير موجود")
    return raw


@router.get("/aggregations/volume-over-time", name="event_volume_over_time")
async def get_volume_over_time(
    session: AsyncSessionDep,
    time_from: datetime = Query(..., description="بداية النطاق"),
    time_to: datetime = Query(..., description="نهاية النطاق"),
    interval: str = Query("1h", description="فترة التجميع: 1h, 15m, 1d"),
    _authorize: None = Depends(require_permission("events:read")),
) -> list[dict[str, Any]]:
    """يُعيد حجم الأحداث عبر الزمن (histogram)."""
    return await get_volume_over_time_service(session, time_from, time_to, interval)


@router.get("/aggregations/by-severity", name="events_by_severity")
async def get_events_by_severity(
    session: AsyncSessionDep,
    time_from: datetime | None = Query(None),
    time_to: datetime | None = Query(None),
    _authorize: None = Depends(require_permission("events:read")),
) -> list[dict[str, Any]]:
    """يُعيد عدد الأحداث حسب الخطورة."""
    return await get_by_severity_service(session, time_from, time_to)


@router.get("/aggregations/by-source", name="events_by_source")
async def get_events_by_source(
    session: AsyncSessionDep,
    time_from: datetime | None = Query(None),
    time_to: datetime | None = Query(None),
    _authorize: None = Depends(require_permission("events:read")),
) -> list[dict[str, Any]]:
    """يُعيد عدد الأحداث حسب المصدر."""
    return await get_by_source_service(session, time_from, time_to)


@router.get("/special/failed-auth", name="failed_auth_events")
async def get_failed_auth_events(
    session: AsyncSessionDep,
    time_from: datetime | None = Query(None),
    time_to: datetime | None = Query(None),
    limit: int = Query(20, ge=1, le=100),
    _authorize: None = Depends(require_permission("events:read")),
) -> list[dict[str, Any]]:
    """يُعيد أحداث فشل المصادقة الأخيرة."""
    return await get_failed_auth_service(session, time_from, time_to, limit)


@router.get("/recent", name="recent_events")
async def get_recent_events(
    session: AsyncSessionDep,
    limit: int = Query(20, ge=1, le=100),
    _authorize: None = Depends(require_permission("events:read")),
) -> list[dict[str, Any]]:
    """يُعيد آخر الأحداث."""
    events = await get_recent_service(session, limit)
    return [e.to_dict() for e in events]
