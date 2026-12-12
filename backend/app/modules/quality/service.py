"""إدارة جودة البيانات — Phase 4.

━━━ DLQ (Dead Letter Queue) ━━━

السجلات التي فشلت في المعالجة تُوضع هنا. المحلل يراجعها ويُعيد معالجتها
أو يتجاهلها. الهدف: لا يُفقَد شيء، كل فشل له سبب موثّق.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import and_, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import DlqRecord
from app.db.models.events import RawEvent
from app.modules.ingestion.service import process_raw_document


async def list_dlq_records_service(
    session: AsyncSession,
    validation_status: str | None = None,
    source_type: str | None = None,
    resolved: bool | None = None,
    page: int = 1,
    page_size: int = 50,
) -> dict[str, Any]:
    """يسترجع سجلات DLQ مع التصنيف."""
    filters = []
    if validation_status:
        filters.append(DlqRecord.validation_status == validation_status)
    if source_type:
        filters.append(DlqRecord.source_type == source_type)
    if resolved is not None:
        filters.append(DlqRecord.resolved == resolved)

    base_q = select(DlqRecord)
    if filters:
        base_q = base_q.where(and_(*filters))

    total_q = select(func.count()).select_from(DlqRecord)
    if filters:
        total_q = total_q.where(and_(*filters))
    total = (await session.execute(total_q)).scalar_one()

    query = (
        base_q
        .order_by(DlqRecord.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    rows = (await session.execute(query)).scalars().all()

    return {
        "items": [_dlq_to_dict(r) for r in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


async def get_dlq_record_by_id_service(
    session: AsyncSession,
    record_id: UUID,
) -> DlqRecord | None:
    """يسترجع سجل DLQ واحد."""
    q = select(DlqRecord).where(DlqRecord.id == record_id)
    return (await session.execute(q)).scalars().first()


async def count_dlq_records_service(session: AsyncSession) -> int:
    """عدد السجلات في DLQ."""
    q = select(func.count()).select_from(DlqRecord)
    return (await session.execute(q)).scalar_one()


async def reprocess_dlq_record_service(
    session: AsyncSession,
    record_id: UUID,
    user_id: UUID,
) -> DlqRecord | None:
    """يعيد معالجة سجل DLQ — يُعيده للطابور."""
    record = await get_dlq_record_by_id_service(session, record_id)
    if not record:
        return None
    raw = None
    if record.raw_ref:
        raw_row = await session.execute(
            select(RawEvent).where(RawEvent.raw_id == record.raw_ref)
        )
        raw_row = raw_row.scalar_one_or_none()
        if raw_row is not None:
            raw = {
                "raw_id": raw_row.raw_id,
                "source_id": raw_row.source_id,
                "collector_id": raw_row.collector_id or "unknown",
                "collector_type": (
                    raw_row.collector_type
                    if raw_row.collector_type in {
                        "wazuh_agent",
                        "syslog_ng",
                        "filebeat",
                        "winlogbeat",
                        "api_push",
                        "manual",
                    }
                    else "manual"
                ),
                "source_type": raw_row.source_type,
                "source_name": raw_row.source_name,
                "source_ip": raw_row.source_ip,
                "source_hostname": raw_row.source_hostname,
                "collected_at": raw_row.original_timestamp.isoformat() if raw_row.original_timestamp else None,
                "received_at": raw_row.received_at.isoformat(),
                "original": raw_row.raw_payload,
                "original_format": raw_row.payload_format,
                "sha256": raw_row.payload_hash,
                "parsed": False,
                "processing": {"status": "pending"},
            }
    record.resolved = False
    record.resolved_at = None
    record.resolved_by = None
    record.retry_count = (record.retry_count or 0) + 1
    record.last_retry_at = datetime.now(UTC)
    if raw is not None:
        outcome = await process_raw_document(raw, session=session)
        if outcome.get("status") in {"valid", "normalized"}:
            record.resolved = True
            record.resolved_at = datetime.now(UTC)
            record.resolved_by = user_id
            record.last_error = None
        else:
            record.last_error = str(outcome.get("reason") or outcome.get("status") or "reprocessing_failed")
    else:
        record.last_error = "raw_ref_not_found"
    await session.commit()
    return record


async def delete_dlq_record_service(
    session: AsyncSession,
    record_id: UUID,
) -> dict[str, Any] | None:
    """يحذف سجلاً من DLQ نهائياً — للسجلات المرفوضة التي لم تعد مطلوبة.

    الحذف هنا يخصّ **حالة المعالجة** في PostgreSQL فقط. السجل الخام الأصلي
    يبقى في ``raw_events`` بحالة ``quarantined`` كسجل تدقيق، ولا يُعاد
    إدخاله إلى خط الأنابيب تلقائياً. عند الحاجة إلى إعادة المعالجة استخدم
    ``reprocess`` بدل الحذف.
    """
    record = await get_dlq_record_by_id_service(session, record_id)
    if record is None:
        return None

    snapshot = {
        "id": str(record.id),
        "event_id": record.event_id,
        "source_type": record.source_type,
        "reason": record.reason,
        "resolved": record.resolved,
    }
    await session.delete(record)
    await session.commit()
    return {**snapshot, "deleted": True}


async def stats_dlq_service(session: AsyncSession) -> dict[str, Any]:
    """إحصائيات DLQ."""
    total_q = select(func.count()).select_from(DlqRecord)
    total = (await session.execute(total_q)).scalar_one()

    pending_q = select(func.count()).select_from(DlqRecord).where(
        DlqRecord.resolved.is_(False)
    )
    pending = (await session.execute(pending_q)).scalar_one()

    status_q = (
        select(DlqRecord.validation_status, func.count())
        .group_by(DlqRecord.validation_status)
    )
    by_validation_status = {r[0]: r[1] for r in (await session.execute(status_q)).all()}

    source_q = (
        select(DlqRecord.source_type, func.count())
        .group_by(DlqRecord.source_type)
        .order_by(func.count().desc())
        .limit(10)
    )
    top_sources = {r[0]: r[1] for r in (await session.execute(source_q)).all()}

    return {
        "total": total,
        "pending": pending,
        "by_validation_status": by_validation_status,
        "top_sources": top_sources,
    }


def _dlq_to_dict(r: DlqRecord) -> dict[str, Any]:
    return {
        "id": str(r.id),
        "event_id": r.event_id,
        "source_type": r.source_type,
        "validation_status": r.validation_status,
        "reason": r.reason,
        "message": r.message,
        "payload": r.payload,
        "schema_errors": r.schema_errors,
        "retry_count": r.retry_count,
        "last_retry_at": r.last_retry_at.isoformat() if r.last_retry_at else None,
        "last_error": r.last_error,
        "resolved": r.resolved,
        "resolved_at": r.resolved_at.isoformat() if r.resolved_at else None,
        "resolved_by": str(r.resolved_by) if r.resolved_by else None,
        "created_at": r.created_at.isoformat() if r.created_at else None,
    }


# ─── سلامة السجل الخام — المهمة 44 ────────────────────────────────
async def integrity_check_service(
    session: AsyncSession,
    source_type: str,
    *,
    limit: int = 500,
) -> dict[str, Any]:
    """يعيد حساب SHA-256 لسجلات خام ويقارنه بالبصمة المخزنة."""
    import hashlib

    rows = list(
        (
            await session.execute(
                select(RawEvent)
                .where(RawEvent.source_type == source_type)
                .order_by(RawEvent.received_at.desc())
                .limit(max(1, min(limit, 5000)))
            )
        )
        .scalars()
        .all()
    )
    valid = 0
    missing = 0
    invalid: list[dict[str, Any]] = []
    for row in rows:
        if not row.payload_hash:
            missing += 1
            continue
        digest = hashlib.sha256(row.raw_payload.encode("utf-8")).hexdigest()
        if digest == row.payload_hash:
            valid += 1
        else:
            invalid.append(
                {
                    "raw_id": row.raw_id,
                    "stored_hash": row.payload_hash,
                    "computed_hash": digest,
                }
            )
    return {
        "source_type": source_type,
        "checked": len(rows),
        "valid": valid,
        "invalid": len(invalid),
        "missing_hash": missing,
        "invalid_samples": invalid[:20],
        "chain_complete": not invalid and not missing,
    }
