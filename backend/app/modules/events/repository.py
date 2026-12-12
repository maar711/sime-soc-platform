"""الوصول إلى الأحداث عبر PostgreSQL — مخزن SIME الأساسي (بديل Elasticsearch).

━━━ المسؤولية ━━━

هذه الطبقة تستبدل قراءة Elasticsearch بالكامل: كل بحث وتفصيل وتجميع
للأحداث يُنفَّذ عبر SQL على جدولي `normalized_events` و`raw_events` في
PostgreSQL المحلية. لا يوجد أي مسار قراءة يمر عبر Elasticsearch.

━━━ الدوال ━━━

- search_events          بحث مفلتر + ترقيم
- get_event_by_id        تفصيل حدث واحد (الحدث الكامل payload)
- get_event_volume_over_time   حجم الأحداث عبر الزمن (histogram)
- get_events_by_severity       عدد الأحداث حسب الخطورة
- get_events_by_source         عدد الأحداث حسب المصدر
- get_failed_auth_events       أحداث فشل المصادقة
- get_recent_events            آخر الأحداث
- get_raw_event_by_id          تفصيل السجل الخام (قبل التطبيع)

كل دالة تستقبل `session: AsyncSession` — الجلسة تُمرَّر من مسار الـ API.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import get_logger

logger = get_logger(__name__)


def _as_utc(dt: datetime | None) -> datetime | None:
    """يضمن أن الزمن UTC — يمنع أخطاء المنطقة الزمنية."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


# ═══════════════════════════════════════════════════════════════════
# البحث والتفصيل
# ═══════════════════════════════════════════════════════════════════

async def search_events(
    session: AsyncSession,
    params: dict[str, Any],
    *,
    page: int = 1,
    page_size: int = 50,
) -> tuple[list[dict[str, Any]], int]:
    """يبحث في الأحداث عبر SQL (PostgreSQL) مع ترقيم وتصفية.

    يُعيد (قائمة أحداث payload، العدد الكلي). جميع الفلاتر اختيارية؛
    والبحث النصّي يمر فوق raw_message / payload->>'message' عبر ILIKE.
    """
    where: list[str] = []
    p: dict[str, Any] = {}

    def add(key: str, value: Any) -> str:
        p[key] = value
        return f":{key}"

    time_from = _as_utc(params.get("time_from"))
    time_to = _as_utc(params.get("time_to"))
    if time_from:
        where.append(f"event_timestamp >= {add('tf', time_from)}")
    if time_to:
        where.append(f"event_timestamp <= {add('tt', time_to)}")

    source = params.get("source") or params.get("source_type")
    if source:
        where.append(f"source_type = {add('src', source)}")
    if params.get("asset_id"):
        where.append(f"asset_id = {add('aid', params['asset_id'])}")
    if params.get("hostname"):
        hostname_pattern = "%" + str(params["hostname"]) + "%"
        where.append(f"hostname ILIKE {add('host', hostname_pattern)}")
    severity = params.get("severity")
    if severity is not None:
        # severity قد يأتي رقماً (1-15) أو اسماً (critical/high/...)
        if isinstance(severity, int) or str(severity).isdigit():
            where.append(f"severity = {add('sev', int(severity))}")
        else:
            where.append(f"severity_label = {add('sevl', str(severity))}")
    if params.get("event_type"):
        where.append(f"event_action = {add('et', params['event_type'])}")
    if params.get("event_category"):
        where.append(f"event_category = {add('ec', params['event_category'])}")
    if params.get("action"):
        where.append(f"event_action = {add('act', params['action'])}")
    if params.get("outcome"):
        where.append(f"event_outcome = {add('out', params['outcome'])}")
    if params.get("username"):
        username_pattern = "%" + str(params["username"]) + "%"
        where.append(f"username ILIKE {add('usr', username_pattern)}")
    if params.get("source_ip"):
        where.append(f"source_ip = {add('sip', params['source_ip'])}")
    if params.get("destination_ip"):
        where.append(f"destination_ip = {add('dip', params['destination_ip'])}")
    if params.get("quality_status"):
        where.append(f"quality_status = {add('qs', params['quality_status'])}")
    search = params.get("search")
    if search:
        where.append(
            f"(raw_message ILIKE {add('search', f'%{search}%')} "
            f"OR payload->>'message' ILIKE {add('search2', f'%{search}%')})"
        )

    where_sql = " AND ".join(where)
    from_clause = "FROM normalized_events" + (f" WHERE {where_sql}" if where_sql else "")

    total = (
        await session.execute(text(f"SELECT count(*) {from_clause}"), p)
    ).scalar_one()

    rows = (
        await session.execute(
            text(
                f"SELECT event_id, event_timestamp, source_type, severity, "
                f"quality_status, payload, raw_message, source_ip, hostname, "
                f"username, event_action, event_category, event_outcome "
                f"{from_clause} ORDER BY event_timestamp DESC LIMIT :lim OFFSET :off"
            ),
            {**p, "lim": page_size, "off": (page - 1) * page_size},
        )
    ).all()

    events = []
    for r in rows:
        payload = r.payload if isinstance(r.payload, dict) else {}
        events.append(
            {
                **payload,
                "event_id": r.event_id,
                "@timestamp": r.event_timestamp.isoformat().replace("+00:00", "Z")
                if r.event_timestamp else None,
                "_source": payload,
            }
        )
    return events, int(total)


async def get_event_by_id(session: AsyncSession, event_id: str) -> dict[str, Any] | None:
    """يسترجع حدثاً واحداً كاملاً (payload) عبر event_id."""
    row = (
        await session.execute(
            text(
                "SELECT event_id, event_timestamp, source_type, severity, quality_status, "
                "payload, raw_message FROM normalized_events WHERE event_id = :eid"
            ),
            {"eid": event_id},
        )
    ).first()
    if row is None:
        return None
    payload = row.payload if isinstance(row.payload, dict) else {}
    return {
        **payload,
        "event_id": row.event_id,
        "@timestamp": row.event_timestamp.isoformat().replace("+00:00", "Z")
        if row.event_timestamp else None,
        "_source": payload,
    }


async def get_raw_event_by_id(session: AsyncSession, raw_id: str) -> dict[str, Any] | None:
    """يسترجع السجل الخام الأصلي من raw_events — للتدقيق/إعادة المعالجة."""
    row = (
        await session.execute(
            text(
                "SELECT raw_id, source_type, source_name, source_ip, source_hostname, "
                "raw_payload, payload_format, payload_hash, processing_status, "
                "processing_error, received_at, original_timestamp, normalized_event_id "
                "FROM raw_events WHERE raw_id = :rid"
            ),
            {"rid": raw_id},
        )
    ).first()
    if row is None:
        return None
    return dict(row._mapping)


# ═══════════════════════════════════════════════════════════════════
# التجميعات (اللوحة والبحث)
# ═══════════════════════════════════════════════════════════════════

async def get_event_volume_over_time(
    session: AsyncSession,
    time_from: datetime,
    time_to: datetime,
    interval: str = "1h",
) -> list[dict[str, Any]]:
    """حجم الأحداث عبر الزمن — date_bin / date_trunc على PostgreSQL.

    interval: 1h | 15m | 1d — يُرجم إلى bucket زمني.
    """
    bucket = {
        "1h": timedelta(hours=1),
        "15m": timedelta(minutes=15),
        "1d": timedelta(days=1),
        "1m": timedelta(minutes=1),
        "30m": timedelta(minutes=30),
    }.get(interval, timedelta(hours=1))

    rows = (
        await session.execute(
            text(
                "SELECT date_bin(:bucket, event_timestamp, "
                "TIMESTAMPTZ '2000-01-01 00:00:00+00') AS bucket, count(*) AS cnt "
                "FROM normalized_events "
                "WHERE event_timestamp >= :tf AND event_timestamp <= :tt "
                "GROUP BY bucket ORDER BY bucket"
            ),
            {"bucket": bucket, "tf": _as_utc(time_from), "tt": _as_utc(time_to)},
        )
    ).all()

    return [
        {
            "timestamp": r.bucket.isoformat().replace("+00:00", "Z") if r.bucket else None,
            "count": r.cnt,
        }
        for r in rows
    ]


async def get_events_by_severity(
    session: AsyncSession,
    time_from: datetime | None = None,
    time_to: datetime | None = None,
) -> list[dict[str, Any]]:
    """عدد الأحداث حسب الخطورة (severity_label)."""
    where, p = _time_where(time_from, time_to)
    rows = (
        await session.execute(
            text(
                "SELECT COALESCE(severity_label, 'unknown') AS sev, count(*) AS cnt "
                "FROM normalized_events"
                f"{where} "
                "GROUP BY sev ORDER BY cnt DESC"
            ),
            p,
        )
    ).all()
    return [{"severity": r.sev, "count": r.cnt} for r in rows]


async def get_events_by_source(
    session: AsyncSession,
    time_from: datetime | None = None,
    time_to: datetime | None = None,
) -> list[dict[str, Any]]:
    """عدد الأحداث حسب المصدر (source_type)."""
    where, p = _time_where(time_from, time_to)
    rows = (
        await session.execute(
            text(
                "SELECT COALESCE(source_type, 'unknown') AS src, count(*) AS cnt "
                "FROM normalized_events"
                f"{where} "
                "GROUP BY src ORDER BY cnt DESC"
            ),
            p,
        )
    ).all()
    return [{"source": r.src, "count": r.cnt} for r in rows]


async def get_failed_auth_events(
    session: AsyncSession,
    time_from: datetime | None = None,
    time_to: datetime | None = None,
    limit: int = 20,
) -> list[dict[str, Any]]:
    """أحداث فشل المصادقة — فلاتر على event_action وevent_category."""
    where, p = _time_where(time_from, time_to)
    auth_where = f" AND {where[7:]}" if where else ""
    rows = (
        await session.execute(
            text(
                "SELECT event_id, event_timestamp, source_type, severity, "
                "event_action, event_category, username, source_ip, source_name, "
                "payload, raw_message "
                "FROM normalized_events "
                "WHERE (event_action ILIKE '%auth%fail%' "
                "       OR event_category ILIKE '%auth%' "
                "       OR raw_message ILIKE '%Failed password%' "
                "       OR raw_message ILIKE '%authentication failure%')"
                f"{auth_where} "
                "ORDER BY event_timestamp DESC LIMIT :lim"
            ),
            {**p, "lim": limit},
        )
    ).all()

    events = []
    for r in rows:
        payload = r.payload if isinstance(r.payload, dict) else {}
        events.append(
            {
                "event": {
                    "action": r.event_action,
                    "category": r.event_category,
                    "severity": r.severity,
                },
                "source": {"ip": r.source_ip},
                "user": {"name": r.username},
                "host": {"name": r.source_name},
                "message": r.raw_message or payload.get("message"),
                "@timestamp": r.event_timestamp.isoformat().replace("+00:00", "Z")
                if r.event_timestamp else None,
                "timestamp": r.event_timestamp.isoformat().replace("+00:00", "Z")
                if r.event_timestamp else None,
                "_id": r.event_id,
            }
        )
    return events


async def get_recent_events(session: AsyncSession, limit: int = 20) -> list[dict[str, Any]]:
    """آخر الأحداث — أحدث N عبر event_timestamp."""
    rows = (
        await session.execute(
            text(
                "SELECT event_id, event_timestamp, source_type, severity, "
                "quality_status, payload, raw_message, source_ip, source_name, "
                "hostname, event_action, event_category "
                "FROM normalized_events ORDER BY event_timestamp DESC LIMIT :lim"
            ),
            {"lim": limit},
        )
    ).all()

    events = []
    for r in rows:
        payload = r.payload if isinstance(r.payload, dict) else {}
        events.append(
            {
                **payload,
                "event_id": r.event_id,
                "@timestamp": r.event_timestamp.isoformat().replace("+00:00", "Z")
                if r.event_timestamp else None,
                "_source": payload,
            }
        )
    return events


def _time_where(
    time_from: datetime | None, time_to: datetime | None
) -> tuple[str, dict[str, Any]]:
    """يبني جملة WHERE زمنية آمنة — يُعيد (where_sql, params)."""
    clauses: list[str] = []
    p: dict[str, Any] = {}
    if time_from:
        clauses.append("event_timestamp >= :tf")
        p["tf"] = _as_utc(time_from)
    if time_to:
        clauses.append("event_timestamp <= :tt")
        p["tt"] = _as_utc(time_to)
    if not clauses:
        return "", p
    return " WHERE " + " AND ".join(clauses), p
