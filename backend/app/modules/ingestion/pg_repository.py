"""PostgreSQL persistence for raw intake and quarantined records."""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.constants import CollectorHealth
from app.core.logging import get_logger
from app.db.models.events import RawEvent
from app.db.models.quality import DlqRecord
from app.db.models.sources import LogSource

logger = get_logger(__name__)


def _utc_datetime(value: Any, *, fallback: datetime | None = None) -> datetime:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            parsed = fallback or datetime.now(UTC)
    else:
        parsed = fallback or datetime.now(UTC)

    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


async def persist_raw_event_to_db(session: AsyncSession, raw: dict[str, Any]) -> None:
    """Durably records the original line before parsing or normalization."""
    raw_id = str(raw["raw_id"])
    original = str(raw.get("original", ""))
    received_at = _utc_datetime(raw.get("received_at"))
    collected_at = _utc_datetime(raw.get("collected_at"), fallback=received_at)
    payload_hash = raw.get("sha256") or hashlib.sha256(original.encode("utf-8")).hexdigest()

    statement = (
        insert(RawEvent)
        .values(
            raw_id=raw_id,
            source_id=raw.get("source_id"),
            collector_id=raw.get("collector_id"),
            collector_type=raw.get("collector_type"),
            source_type=raw.get("source_type") or "unknown",
            source_name=raw.get("source_name"),
            source_ip=raw.get("source_ip"),
            source_hostname=raw.get("source_hostname"),
            original_timestamp=collected_at,
            received_at=received_at,
            raw_payload=original,
            payload_format=raw.get("original_format") or "plain",
            payload_hash=payload_hash,
            processing_status="received",
        )
        .on_conflict_do_nothing(index_elements=["raw_id"])
    )

    try:
        result = await session.execute(statement)
        if not result.rowcount:
            existing = (
                await session.execute(select(RawEvent).where(RawEvent.raw_id == raw_id))
            ).scalar_one_or_none()
            if existing is None or existing.raw_payload != original:
                raise ValueError(f"raw_id collision with different content: {raw_id}")
        source_id = raw.get("source_id")
        if source_id:
            try:
                source_uuid = uuid.UUID(str(source_id))
            except ValueError:
                logger.warning("raw_source_id_invalid", raw_id=raw_id)
            else:
                source_result = await session.execute(
                    update(LogSource)
                    .where(LogSource.id == source_uuid, LogSource.deleted_at.is_(None))
                    .values(
                        last_seen=received_at,
                        last_event_at=received_at,
                        health_status=CollectorHealth.ACTIVE,
                    )
                )
                if not source_result.rowcount:
                    logger.warning(
                        "raw_source_record_missing",
                        raw_id=raw_id,
                        source_id=str(source_id),
                    )
        await session.commit()
    except Exception as exc:
        await session.rollback()
        logger.error("pg_raw_persist_failed", raw_id=raw_id, error=str(exc))
        raise


async def fetch_unprocessed_raw_from_db(
    session: AsyncSession,
    *,
    limit: int,
) -> list[dict[str, Any]]:
    """Reads durable raw rows that have not completed the pipeline.

    ``failed`` rows are deliberately excluded here: they already exhausted
    automatic processing and are visible for diagnosis/replay. Including them
    made a single poison row reappear at the head of every batch and starve all
    newer rows.
    """
    result = await session.execute(
        select(RawEvent)
        .where(RawEvent.processing_status.in_(("received", "parsed")))
        .order_by(RawEvent.id)
        .limit(limit)
    )
    rows = result.scalars().all()
    return [
        {
            "raw_id": row.raw_id,
            "source_id": row.source_id,
            "collector_id": row.collector_id or "unknown",
            "collector_type": row.collector_type or "manual",
            "source_type": row.source_type,
            "source_name": row.source_name,
            "source_ip": row.source_ip,
            "source_hostname": row.source_hostname,
            "collected_at": row.original_timestamp.isoformat() if row.original_timestamp else None,
            "received_at": row.received_at.isoformat(),
            "original": row.raw_payload,
            "original_format": row.payload_format,
            "sha256": row.payload_hash,
            "parsed": False,
            "processing": {"status": "pending"},
        }
        for row in rows
    ]


async def mark_raw_processed_in_db(
    session: AsyncSession,
    *,
    raw_id: str,
    status: str,
    event_id: str | None = None,
    processing_error: str | None = None,
) -> bool:
    values: dict[str, Any] = {
        "processing_status": status,
        "processing_error": processing_error,
    }
    if event_id is not None:
        values["normalized_event_id"] = event_id
    result = await session.execute(
        update(RawEvent)
        .where(RawEvent.raw_id == raw_id)
        .values(**values)
    )
    if not result.rowcount:
        await session.rollback()
        logger.error("pg_raw_processing_state_missing", raw_id=raw_id)
        return False
    await session.commit()
    return True


async def persist_quarantine_to_db(
    session: AsyncSession,
    *,
    raw: dict[str, Any],
    event_id: str,
    event: dict[str, Any] | None,
    reason: str,
    errors: list[dict[str, Any]],
) -> None:
    statement = (
        insert(DlqRecord)
        .values(
            id=uuid.uuid4(),
            event_id=event_id,
            raw_ref=raw.get("raw_id"),
            reason=reason,
            message=f"{reason}: {len(errors)} validation error(s)" if errors else reason,
            validation_status="invalid",
            source_type=raw.get("source_type"),
            payload=event,
            schema_errors=errors,
        )
        .on_conflict_do_update(
            index_elements=["event_id"],
            set_={
                "raw_ref": raw.get("raw_id"),
                "reason": reason,
                "message": (
                    f"{reason}: {len(errors)} validation error(s)" if errors else reason
                ),
                "validation_status": "invalid",
                "source_type": raw.get("source_type"),
                "payload": event,
                "schema_errors": errors,
            },
        )
    )
    try:
        await session.execute(statement)
        await session.commit()
    except Exception as exc:
        await session.rollback()
        logger.error("pg_quarantine_persist_failed", event_id=event_id, error=str(exc))
        raise
