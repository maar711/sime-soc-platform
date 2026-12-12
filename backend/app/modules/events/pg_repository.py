"""مستودع الأحداث المركزية في PostgreSQL — مخزن SIME الأساسي.

━━━ المسؤولية ━━━

كتابة الحدث الموحّد (normalized-event.v1) إلى جدول `normalized_events` في
PostgreSQL، وقراءته للعرض والبحث. هذا المستودع هو **المخزن المستقل الوحيد**
الذي تعتمد عليه لوحة SIME والبحث والتصدير — بلا اعتماد على Elasticsearch.

━━━ الاستخدام ━━━

يُستدعى من خط الأنابيب بعد التطبيع (service.py) عبر `persist_event_to_db`.
عند فشل الكتابة (مثلاً انقطاع مؤقت) يرفع استثناء صريحاً — لا يُسقِط الحدث
بصمت، لأن "فقدان حدث أمني" أسوأ من فشل ظاهر يُعالَج.

"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import get_logger
from app.db.models.events import NormalizedEvent

logger = get_logger(__name__)


def _as_utc(dt: datetime | None) -> datetime | None:
    """يمنع الأخطاء الزمنية: وقت بلا منطقة يُعامَل كـ UTC صراحة."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _iso(v: Any) -> str | None:
    if isinstance(v, datetime):
        return _as_utc(v).isoformat().replace("+00:00", "Z")
    if isinstance(v, str):
        return v
    return None


async def persist_event_to_db(
    session: AsyncSession,
    *,
    event: dict[str, Any],
    raw_message: str | None = None,
) -> tuple[str, bool]:
    """يكتب حدثاً موحّداً إلى normalized_events — آمن الإعادة (idempotent).

    يُعيد (event_id, created_bool):
      - event_id: المعرّف المستقر
      - created_bool: True إن أُدرج الصف الآن، False إن كان موجوداً مسبقاً
        (وعندها يُحدَّث — حداثة البيانات أولاً)

    يستخدم ON CONFLICT DO UPDATE: إذا حاول Collector نفسه إرسال حدث مُكرَّر
    (إعادة محاولة بعد انقطاع) لا يُنتج صفّاً مزدوجاً، بل يُحدَّث الحقول —
    فيبقى event_id فريداً كما يعتمد عليه البحث والتنبيه.
    """
    event_id = event.get("event_id") or "missing-event-id"

    event_ts = _parse_event_timestamp(event)
    src = event.get("source", {}) or {}
    dst = event.get("destination", {}) or {}
    host = event.get("host", {}) or {}
    ev = event.get("event", {}) or {}
    pipeline = event.get("pipeline", {}) or {}
    validation_status = pipeline.get("validation_status")
    quality_status = {
        "valid": "complete",
        "partial": "partial",
        "invalid": "unparsed",
    }.get(validation_status, "unparsed")

    values = {
        "event_id": event_id,
        "raw_ref": event.get("raw_ref"),
        "event_timestamp": event_ts,
        "source_type": (event.get("collector", {}) or {}).get("source_type", "unknown"),
        "source_name": src.get("name"),
        "source_ip": src.get("ip"),
        "destination_ip": dst.get("ip"),
        "hostname": host.get("hostname") or host.get("name"),
        "asset_id": (event.get("soc", {}) or {}).get("asset_id"),
        "event_category": _first(ev.get("category")),
        "event_action": ev.get("action"),
        "event_outcome": ev.get("outcome"),
        "severity": int(ev.get("severity", 5)),
        "severity_label": ev.get("severity_label"),
        "username": (event.get("user", {}) or {}).get("name"),
        "rule_id": (event.get("rule", {}) or {}).get("id"),
        "quality_status": quality_status,
        "parser_name": pipeline.get("parser"),
        "dropped_fields": pipeline.get("dropped_fields"),
        "payload": event,
        "raw_message": raw_message or event.get("message"),
        "collectors_ref": event.get("collector"),
    }

    stmt = (
        insert(NormalizedEvent)
        .values(**values)
        .on_conflict_do_update(
            index_elements=["event_id"],
            set_={
                "event_timestamp": values["event_timestamp"],
                "payload": values["payload"],
                "raw_message": values["raw_message"],
                "source_type": values["source_type"],
                "source_ip": values["source_ip"],
                "hostname": values["hostname"],
                "asset_id": values["asset_id"],
                "severity": values["severity"],
                "quality_status": values["quality_status"],
            },
        )
    )

    try:
        result = await session.execute(stmt)
        await session.commit()
        return event_id, bool(result.rowcount and result.rowcount > 0)
    except Exception as exc:  # noqa: BLE001
        await session.rollback()
        logger.error("pg_event_persist_failed", event_id=event_id, error=str(exc))
        raise


def _parse_event_timestamp(event: dict[str, Any]) -> datetime:
    """يستخرج زمن الحدث من @timestamp — يعود لـ now عند غيابه (لا None)."""
    ts_raw = event.get("@timestamp")
    if ts_raw:
        try:
            dt = datetime.fromisoformat(str(ts_raw).replace("Z", "+00:00"))
            return _as_utc(dt)  # type: ignore[return-value]
        except (ValueError, TypeError):
            pass
    return datetime.now(timezone.utc)


def _first(v: Any) -> str | None:
    if isinstance(v, list):
        return v[0] if v else None
    if isinstance(v, str):
        return v
    return None


# ═══════════════════════════════════════════════════════════════════
# القراءة — للبحث واللوحة (PostgreSQL كخزّان أساسي)
# ═══════════════════════════════════════════════════════════════════
async def query_events_pg(
    session: AsyncSession,
    *,
    time_from: datetime | None = None,
    time_to: datetime | None = None,
    source_type: str | None = None,
    severity: int | None = None,
    event_action: str | None = None,
    event_category: str | None = None,
    hostname: str | None = None,
    source_ip: str | None = None,
    username: str | None = None,
    search: str | None = None,
    page: int = 1,
    page_size: int = 50,
) -> tuple[list[dict[str, Any]], int]:
    """يبحث في الأحداث عبر SQL (مخزن SIME الأساسي) مع ترقيم.

    يُعيد (قائمة أحداث payload، العدد الكلي). جميع الفلاتر اختيارية؛
    و`search` نصي فوق raw_message/message عبر ILIKE (بسيط لكن آمن).
    """
    base = select(NormalizedEvent)
    count_base = select(text("count(*)"))
    from_base = "FROM normalized_events WHERE 1=1"
    where: list[str] = []
    params: dict[str, Any] = {}

    def add_param(key: str, value: Any) -> str:
        params[key] = value
        return f":{key}"

    if time_from:
        where.append(f"event_timestamp >= {add_param('tf', _as_utc(time_from))}")
    if time_to:
        where.append(f"event_timestamp <= {add_param('tt', _as_utc(time_to))}")
    if source_type:
        where.append(f"source_type = {add_param('st', source_type)}")
    if severity is not None:
        where.append(f"severity = {add_param('sev', severity)}")
    if event_action:
        where.append(f"event_action = {add_param('act', event_action)}")
    if event_category:
        where.append(f"event_category = {add_param('cat', event_category)}")
    if hostname:
        where.append(f"hostname ILIKE {add_param('host', f'%{hostname}%')}")
    if source_ip:
        where.append(f"source_ip = {add_param('sip', source_ip)}")
    if username:
        where.append(f"username ILIKE {add_param('user', f'%{username}%')}")
    if search:
        where.append(
            f"(raw_message ILIKE {add_param('search', f'%{search}%')} "
            f"OR payload->>'message' ILIKE {add_param('search2', f'%{search}%')})"
        )

    where_sql = " AND ".join(where) if where else ""
    from_clause = f"{from_base} {'AND ' + where_sql if where_sql else ''}"

    total = (
        await session.execute(text(f"SELECT count(*) {from_clause}"), params)
    ).scalar_one()

    rows = (
        await session.execute(
            text(
                f"SELECT id, event_id, event_timestamp, source_type, severity, "
                f"quality_status, payload, raw_message "
                f"{from_clause} ORDER BY event_timestamp DESC LIMIT :lim OFFSET :off"
            ),
            {**params, "lim": page_size, "off": (page - 1) * page_size},
        )
    ).all()

    return [{"payload": r.payload, "raw_message": r.raw_message} for r in rows], int(total)
