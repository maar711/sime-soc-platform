"""خدمة الأحداث — Phase 16 / UC-05.

كل القراءة تمر عبر PostgreSQL (مخزن SIME الأساسي) — الجلسة تُمرَّر
من مسار الـ API عبر `session: AsyncSessionDep`.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.events.repository import (
    get_event_by_id,
    get_event_volume_over_time,
    get_events_by_severity,
    get_events_by_source,
    get_failed_auth_events,
    get_recent_events,
    search_events,
)
from app.modules.events.schemas import EventItem, EventListResponse


def _parse_event(raw: dict[str, Any]) -> EventItem:
    """يُحوّل حدثاً من المخزن الموحّد (payload في normalized_events) إلى EventItem."""
    ts = raw.get("@timestamp") or raw.get("event_timestamp")
    if isinstance(ts, str):
        ts = datetime.fromisoformat(ts.replace("Z", "+00:00"))

    # المصدر: من الحقول المفهرسة أولاً، ثم من payload
    payload = raw.get("_source") if isinstance(raw.get("_source"), dict) else raw
    source_name = (raw.get("source") or {}).get("name") if isinstance(raw.get("source"), dict) else None
    severity = raw.get("severity")
    if severity is None and isinstance(payload, dict):
        severity = (payload.get("event") or {}).get("severity_label") or (payload.get("event") or {}).get("severity")
    if severity is None:
        severity = "informational"

    return EventItem(
        event_id=raw.get("event_id") or raw.get("id") or raw.get("_id", ""),
        timestamp=ts,
        source=source_name
        or (payload.get("source") or {}).get("name")
        or (payload.get("event") or {}).get("source")
        or raw.get("source_type", ""),
        source_type=raw.get("source_type") or (payload.get("collector") or {}).get("source_type"),
        asset_id=raw.get("asset_id") or (payload.get("soc") or {}).get("asset_id"),
        hostname=raw.get("hostname")
        or (payload.get("host") or {}).get("hostname")
        or (payload.get("host") or {}).get("name"),
        event_type=raw.get("event_action")
        or (payload.get("event") or {}).get("action")
        or (payload.get("event") or {}).get("type", ""),
        event_category=raw.get("event_category")
        or ((payload.get("event") or {}).get("category") or [None])[0],
        action=raw.get("event_action") or (payload.get("event") or {}).get("action"),
        severity=str(severity) if severity is not None else "informational",
        outcome=raw.get("event_outcome") or (payload.get("event") or {}).get("outcome"),
        username=raw.get("username") or (payload.get("user") or {}).get("name"),
        source_ip=raw.get("source_ip") or (payload.get("source") or {}).get("ip"),
        destination_ip=raw.get("destination_ip") or (payload.get("destination") or {}).get("ip"),
        destination_port=(payload.get("destination") or {}).get("port"),
        message=raw.get("raw_message") or payload.get("message") or (payload.get("log") or {}).get("original"),
        quality_status=raw.get("quality_status") or (payload.get("pipeline") or {}).get("validation_status"),
        raw_event=payload,
        log_source_id=(payload.get("soc") or {}).get("log_source_id"),
        parser=raw.get("parser_name") or (payload.get("pipeline") or {}).get("parser"),
    )


async def search_events_service(
    session: AsyncSession,
    time_from: datetime | None = None,
    time_to: datetime | None = None,
    source: str | None = None,
    asset_id: str | None = None,
    hostname: str | None = None,
    severity: str | None = None,
    event_type: str | None = None,
    event_category: str | None = None,
    username: str | None = None,
    source_ip: str | None = None,
    destination_ip: str | None = None,
    action: str | None = None,
    outcome: str | None = None,
    quality_status: str | None = None,
    search: str | None = None,
    page: int = 1,
    page_size: int = 50,
) -> EventListResponse:
    """خدمة البحث عن الأحداث — عبر PostgreSQL."""
    params = {
        "time_from": time_from,
        "time_to": time_to,
        "source": source,
        "asset_id": asset_id,
        "hostname": hostname,
        "severity": severity,
        "event_type": event_type,
        "event_category": event_category,
        "username": username,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "action": action,
        "outcome": outcome,
        "quality_status": quality_status,
        "search": search,
    }
    raw_events, total = await search_events(session, params, page=page, page_size=page_size)
    items = [_parse_event(e) for e in raw_events]
    return EventListResponse(items=items, total=total, page=page, page_size=page_size)


async def get_event_detail_service(session: AsyncSession, event_id: str) -> EventItem | None:
    """يسترجع تفاصيل حدث واحد."""
    raw = await get_event_by_id(session, event_id)
    if not raw:
        return None
    return _parse_event(raw)


async def get_raw_event_service(session: AsyncSession, raw_id: str) -> dict[str, Any] | None:
    """يسترجع السجل الخام الأصلي."""
    from app.modules.events.repository import get_raw_event_by_id
    return await get_raw_event_by_id(session, raw_id)


async def get_volume_over_time_service(
    session: AsyncSession,
    time_from: datetime,
    time_to: datetime,
    interval: str = "1h",
) -> list[dict[str, Any]]:
    return await get_event_volume_over_time(session, time_from, time_to, interval)


async def get_by_severity_service(
    session: AsyncSession,
    time_from: datetime | None = None,
    time_to: datetime | None = None,
) -> list[dict[str, Any]]:
    return await get_events_by_severity(session, time_from, time_to)


async def get_by_source_service(
    session: AsyncSession,
    time_from: datetime | None = None,
    time_to: datetime | None = None,
) -> list[dict[str, Any]]:
    return await get_events_by_source(session, time_from, time_to)


async def get_failed_auth_service(
    session: AsyncSession,
    time_from: datetime | None = None,
    time_to: datetime | None = None,
    limit: int = 20,
) -> list[dict[str, Any]]:
    return await get_failed_auth_events(session, time_from, time_to, limit)


async def get_recent_service(session: AsyncSession, limit: int = 20) -> list[EventItem]:
    raw_list = await get_recent_events(session, limit)
    return [_parse_event(e) for e in raw_list]
