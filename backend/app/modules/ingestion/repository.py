"""الوصول إلى Elasticsearch لخط الأنابيب — القراءة من soc-raw-* والكتابة إلى soc-events-*.

جسر محرك الجمع بالمخزن. كل عملية فهرسة هنا تحمل الحدث الموحّد فقط —
المسؤولية على من يستدعيها أن يمرّر المخطط الصحيح.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from app.core.clients import get_elasticsearch
from app.core.config import get_settings
from app.core.logging import get_logger

logger = get_logger(__name__)


def _date_suffix(dt: datetime | None = None) -> str:
    """يلحِق التاريخ اليومي بالفهرس: soc-events-2026.03.22."""
    dt = dt or datetime.now(UTC)
    return dt.strftime("%Y.%m.%d")


def get_events_index(dt: datetime | None = None) -> str:
    """اسم فهرس الأحداث الموحّدة (بقاعدة يومية)."""
    return f"{get_settings().index.events_prefix}-{_date_suffix(dt)}"


def get_raw_index(dt: datetime | None = None) -> str:
    """اسم فهرس السجل الخام اليومي."""
    return f"{get_settings().index.raw_prefix}-{_date_suffix(dt)}"


def get_quarantine_index(dt: datetime | None = None) -> str:
    return f"{get_settings().index.quarantine_prefix}-{_date_suffix(dt)}"


async def index_event(event: dict[str, Any]) -> bool:
    """يكتب حدثاً موحّداً إلى soc-events-*.

    يُعيد True عند النجاح / False عند فشل الاتصال. لا يرمي — خط الأنابيب
    يجب أن يكمل حتى لو تعطّل ES مؤقتاً.
    """
    es = get_elasticsearch()
    if es is None:
        logger.warning("es_not_available", stage="index_event")
        return False

    index = get_events_index()
    doc_id = event.get("event_id")
    try:
        await es.index(index=index, id=doc_id, document=event)
        return True
    except Exception as exc:
        logger.error("event_index_failed", index=index, doc_id=doc_id, error=str(exc))
        return False


async def index_quarantine(record: dict[str, Any]) -> bool:
    """يكتب حدثاً فاسداً إلى soc-quarantine-* (DLQ مادي)."""
    es = get_elasticsearch()
    if es is None:
        return False
    index = get_quarantine_index()
    try:
        await es.index(index=index, document=record)
        return True
    except Exception as exc:
        logger.error("quarantine_index_failed", index=index, error=str(exc))
        return False


async def index_raw(raw: dict[str, Any]) -> bool:
    """يكتب سجلاً خاماً (من /ingest/raw أو إعادة معالجة) إلى soc-raw-*."""
    es = get_elasticsearch()
    if es is None:
        return False
    index = get_raw_index()
    doc_id = raw.get("raw_id")
    try:
        # لا ننتظر refresh لكل سطر: `wait_for` كان يكلّف ~5 ثوانٍ للسطر على
        # عقدة واحدة، فيصير استقبال دفعة من 50 سطراً دقائق. المعالجة تقرأ
        # الغلاف من الذاكرة مباشرة، والبحث يرى السجل بعد refresh الدوري (≤1s).
        await es.index(index=index, id=doc_id, document=raw)
        return True
    except Exception as exc:
        logger.error("raw_index_failed", index=index, doc_id=doc_id, error=str(exc))
        return False


async def mark_raw_processed(
    raw: dict[str, Any],
    *,
    status: str,
    event_id: str,
    parsed: bool | None = None,
) -> bool:
    """يحفظ حالة المعالجة على السجل الخام لمنع إعادة معالجته دورياً."""
    es = get_elasticsearch()
    raw_id = raw.get("raw_id")
    received_at = raw.get("received_at")
    if es is None or not raw_id or not received_at:
        logger.error("raw_processing_state_missing", raw_id=raw_id)
        return False

    try:
        received = datetime.fromisoformat(str(received_at).replace("Z", "+00:00"))
        if received.tzinfo is None:
            received = received.replace(tzinfo=UTC)
        received = received.astimezone(UTC)
    except ValueError:
        logger.error("raw_processing_timestamp_invalid", raw_id=raw_id)
        return False

    processing = {
        "status": status,
        "processed_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "event_id": event_id,
    }
    update_fields: dict[str, Any] = {"processing": processing}
    if parsed is not None:
        update_fields["parsed"] = parsed
    try:
        index = get_raw_index(received)
        response = await es.search(
            index=index,
            body={
                "query": {"term": {"raw_id": raw_id}},
                "size": 100,
                "_source": False,
            },
        )
        hits = response.get("hits", {}).get("hits", [])
        if not hits:
            logger.error("raw_processing_document_missing", index=index, raw_id=raw_id)
            return False

        for hit in hits:
            await es.update(
                index=index,
                id=hit["_id"],
                doc=update_fields,
            )
        return True
    except Exception as exc:
        logger.error("raw_processing_state_failed", raw_id=raw_id, error=str(exc))
        return False


async def fetch_unprocessed_raw(
    last_processed: str | None = None,
    limit: int = 200,
) -> list[dict[str, Any]]:
    """يقرأ سجلات خام لم تُعالَج بعد من soc-raw-*.

    يُطبق على الأحدث أولاً (بالترتيب الزمني النازل) ويعيد حتى `limit`.
    يستخدم scroll بسيطًا عبر الترحيل.
    """
    es = get_elasticsearch()
    if es is None:
        return []

    search_body: dict[str, Any] = {
        "query": {
            "bool": {
                "must_not": [{"exists": {"field": "processing.processed_at"}}],
            }
        },
        "sort": [{"received_at": {"order": "asc"}}],
        "size": limit,
        "track_total_hits": False,
    }
    if last_processed:
        search_body["search_after"] = [last_processed]

    try:
        resp = await es.search(index=get_raw_index_pattern(), body=search_body)
        hits = resp.get("hits", {}).get("hits", [])
        return [h["_source"] for h in hits]
    except Exception as exc:
        logger.error("raw_fetch_failed", error=str(exc))
        return []


def get_raw_index_pattern() -> str:
    """نمط فهرس خام لكل الأيام: soc-raw-*."""
    return f"{get_settings().index.raw_prefix}-*"


# ═══════════════════════════════════════════════════════════════════
# فهرس التنبيهات — soc-alerts-*
# ═══════════════════════════════════════════════════════════════════

def get_alerts_index(dt: datetime | None = None) -> str:
    """اسم فهرس التنبيهات (بقاعدة يومية)."""
    return f"{get_settings().index.alerts_prefix}-{_date_suffix(dt)}"


async def index_alert(alert: dict[str, Any]) -> bool:
    """يكتب مستند تنبيه أوّلي إلى soc-alerts-*."""
    es = get_elasticsearch()
    if es is None:
        return False
    index = get_alerts_index()
    doc_id = alert.get("alert_id")
    try:
        await es.index(index=index, id=doc_id, document=alert)
        return True
    except Exception as exc:
        logger.error("alert_index_failed", index=index, doc_id=doc_id, error=str(exc))
        return False


async def update_alert_document(alert_id: str, fields: dict[str, Any]) -> bool:
    """تحديث جزئي لمستند تنبيه في soc-alerts-* (زيادة العداد، آخر رصد...)."""
    es = get_elasticsearch()
    if es is None:
        return False
    index = get_alerts_index()
    try:
        await es.update(index=index, id=alert_id, doc=fields)
        return True
    except Exception as exc:
        logger.debug("alert_update_ignored", alert_id=alert_id, error=str(exc))
        return False
