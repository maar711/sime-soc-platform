"""مسارات لوحة المراقبة — Phase 15."""
from __future__ import annotations

import asyncio
from datetime import datetime

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import require_permission
from app.db.dependency import get_db_session
from app.db.session import get_session_factory
from app.modules.dashboard.live import sse_payload
from app.modules.dashboard.service import get_dashboard_service

router = APIRouter(prefix="/dashboard", tags=["لوحة المراقبة"])


@router.get("/stream", name="dashboard_stream")
async def dashboard_stream(
    _authorize: None = Depends(require_permission("dashboard:read")),
    time_from: datetime | None = Query(None),
    time_to: datetime | None = Query(None),
    interval: str = Query("1h"),
) -> StreamingResponse:
    """Server-Sent Events stream for live dashboard updates."""
    async def event_stream():
        while True:
            async with get_session_factory()() as session:
                data = await get_dashboard_service(
                    session,
                    time_from=time_from,
                    time_to=time_to,
                    interval=interval,
                )
            yield sse_payload(data)
            await asyncio.sleep(5)

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.get("", name="dashboard")
async def get_dashboard(
    session: AsyncSession = Depends(get_db_session),
    _authorize: None = Depends(require_permission("dashboard:read")),
    time_from: datetime | None = Query(None, description="بداية النطاق الزمني (ISO 8601)"),
    time_to: datetime | None = Query(None, description="نهاية النطاق الزمني (ISO 8601)"),
    interval: str = Query("1h", description="فترة التجميع للحجم: 1h, 15m, 1d"),
) -> dict:
    """لوحة المراقبة الكاملة — Phase 15.

    تُعيد:
    - event_volume: حجم الأحداث عبر الزمن
    - events_by_severity: الأحداث حسب الخطورة
    - events_by_source: الأحداث حسب المصدر
    - asset_status: حالة الأصول
    - log_source_health: صحة مصادر السجلات
    - alert_summary: ملخص التنبيهات
    - recent_alerts: آخر التنبيهات
    - recent_events: آخر الأحداث
    - failed_auth_events: أحداث فشل المصادقة
    - data_quality: حالة جودة البيانات
    - es_available: هل Elasticsearch متاح
    """
    return await get_dashboard_service(
        session,
        time_from=time_from,
        time_to=time_to,
        interval=interval,
    )


@router.get("/events/volume", name="event_volume")
async def get_event_volume(
    session: AsyncSession = Depends(get_db_session),
    _authorize: None = Depends(require_permission("dashboard:read")),
    time_from: datetime = Query(..., description="بداية النطاق"),
    time_to: datetime = Query(..., description="نهاية النطاق"),
    interval: str = Query("1h", description="فترة التجميع"),
) -> list[dict]:
    """حجم الأحداث عبر الزمن — PostgreSQL."""
    from app.modules.events.repository import get_event_volume_over_time
    data = await get_event_volume_over_time(session, time_from, time_to, interval)
    return [{"timestamp": b["timestamp"], "count": b["count"]} for b in data]


@router.get("/events/by-severity", name="events_by_severity")
async def get_severity_breakdown(
    session: AsyncSession = Depends(get_db_session),
    _authorize: None = Depends(require_permission("dashboard:read")),
    time_from: datetime | None = Query(None),
    time_to: datetime | None = Query(None),
) -> list[dict]:
    """الأحداث حسب الخطورة — PostgreSQL."""
    from app.modules.events.repository import get_events_by_severity
    return await get_events_by_severity(session, time_from, time_to)


@router.get("/events/by-source", name="events_by_source")
async def get_source_breakdown(
    session: AsyncSession = Depends(get_db_session),
    _authorize: None = Depends(require_permission("dashboard:read")),
    time_from: datetime | None = Query(None),
    time_to: datetime | None = Query(None),
) -> list[dict]:
    """الأحداث حسب المصدر — PostgreSQL."""
    from app.modules.events.repository import get_events_by_source
    return await get_events_by_source(session, time_from, time_to)


@router.get("/alerts/summary", name="alert_summary")
async def get_alert_summary(
    session: AsyncSession = Depends(get_db_session),
    _authorize: None = Depends(require_permission("dashboard:read")),
) -> dict:
    """ملخص التنبيهات."""
    from app.modules.dashboard.service import get_alert_summary
    summary = await get_alert_summary(session)
    return summary.to_dict()


@router.get("/assets/status", name="asset_status")
async def get_asset_status(
    session: AsyncSession = Depends(get_db_session),
    _authorize: None = Depends(require_permission("dashboard:read")),
) -> dict:
    """حالة الأصول."""
    from app.modules.dashboard.service import get_asset_status_summary
    summary = await get_asset_status_summary(session)
    return summary.to_dict()


@router.get("/sources/health", name="source_health")
async def get_source_health(
    session: AsyncSession = Depends(get_db_session),
    _authorize: None = Depends(require_permission("dashboard:read")),
) -> dict:
    """صحة مصادر السجلات."""
    from app.modules.dashboard.service import get_log_source_health_summary
    summary = await get_log_source_health_summary(session)
    return summary.to_dict()


@router.get("/quality", name="data_quality")
async def get_quality(
    session: AsyncSession = Depends(get_db_session),
    _authorize: None = Depends(require_permission("dashboard:read")),
) -> dict:
    """حالة جودة البيانات (DLQ)."""
    from app.modules.dashboard.service import get_data_quality_summary
    summary = await get_data_quality_summary(session)
    return summary.to_dict()
