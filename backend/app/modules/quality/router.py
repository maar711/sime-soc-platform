"""مسارات جودة البيانات — Phase 4."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import Principal, require_permission
from app.db.dependency import get_db_session
from app.modules.quality.service import (
    count_dlq_records_service,
    delete_dlq_record_service,
    get_dlq_record_by_id_service,
    integrity_check_service,
    list_dlq_records_service,
    reprocess_dlq_record_service,
    stats_dlq_service,
)

router = APIRouter(prefix="/quality", tags=["جودة البيانات"])


# ─── DLQ routes ───────────────────────────────────────────────────

@router.get("/integrity/{source_type}", name="raw_integrity")
async def raw_integrity(
    source_type: str,
    limit: int = Query(500, ge=1, le=5000),
    session: AsyncSession = Depends(get_db_session),
    _authorize: None = Depends(require_permission("quality:read")),
) -> dict[str, Any]:
    """يتحقق من بصمات SHA-256 للسجلات الخام لعائلة مصدر."""
    return await integrity_check_service(session, source_type, limit=limit)


@router.get("/dlq", name="dlq_list")
async def list_dlq(
    validation_status: str | None = Query(None, description="حالة التحقق"),
    source_type: str | None = Query(None, description="نوع المصدر"),
    resolved: bool | None = Query(None, description="تم الحل"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    session: AsyncSession = Depends(get_db_session),
    _authorize: None = Depends(require_permission("quality:read")),
) -> dict[str, Any]:
    """يسترجع سجلات DLQ."""
    return await list_dlq_records_service(
        session, validation_status, source_type, resolved, page, page_size
    )


@router.get("/dlq/stats", name="dlq_stats")
async def get_dlq_stats(
    session: AsyncSession = Depends(get_db_session),
    _authorize: None = Depends(require_permission("quality:read")),
) -> dict[str, Any]:
    """إحصائيات DLQ."""
    return await stats_dlq_service(session)


@router.get("/dlq/count", name="dlq_count")
async def get_dlq_count(
    session: AsyncSession = Depends(get_db_session),
    _authorize: None = Depends(require_permission("quality:read")),
) -> dict[str, int]:
    """عدد السجلات في DLQ."""
    return {"count": await count_dlq_records_service(session)}


@router.get("/dlq/{record_id}", name="dlq_detail")
async def get_dlq_record(
    record_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    _authorize: None = Depends(require_permission("quality:read")),
) -> dict[str, Any]:
    """يسترجع سجل DLQ واحد."""
    record = await get_dlq_record_by_id_service(session, record_id)
    if not record:
        raise HTTPException(status_code=404, detail="السجل غير موجود")
    return {
        "id": str(record.id),
        "event_id": record.event_id,
        "source_type": record.source_type,
        "validation_status": record.validation_status,
        "reason": record.reason,
        "message": record.message,
        "payload": record.payload,
        "schema_errors": record.schema_errors,
        "retry_count": record.retry_count,
        "last_retry_at": record.last_retry_at.isoformat() if record.last_retry_at else None,
        "last_error": record.last_error,
        "resolved": record.resolved,
        "resolved_at": record.resolved_at.isoformat() if record.resolved_at else None,
        "resolved_by": str(record.resolved_by) if record.resolved_by else None,
        "created_at": record.created_at.isoformat() if record.created_at else None,
    }


@router.delete("/dlq/{record_id}", name="delete_dlq_record")
async def delete_dlq_record(
    record_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    _ctx: Principal = Depends(require_permission("quality:reprocess")),
) -> dict[str, Any]:
    """يحذف سجلاً مرفوضاً من DLQ نهائياً — لا يُعاد إلى خط الأنابيب."""
    result = await delete_dlq_record_service(session, record_id)
    if not result:
        raise HTTPException(status_code=404, detail="السجل غير موجود")
    return result


@router.post("/dlq/{record_id}/reprocess", name="reprocess_dlq_record")
async def reprocess(
    record_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    _ctx: Principal = Depends(require_permission("quality:reprocess")),
) -> dict[str, Any]:
    """يعيد معالجة سجل DLQ — يُعيده للطابور."""
    record = await reprocess_dlq_record_service(session, record_id, _ctx.user_id)
    if not record:
        raise HTTPException(status_code=404, detail="السجل غير موجود")
    return {
        "id": str(record.id),
        "resolved": record.resolved,
        "retry_count": record.retry_count,
        "last_retry_at": record.last_retry_at.isoformat() if record.last_retry_at else None,
    }
