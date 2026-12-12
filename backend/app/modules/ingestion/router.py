"""التجميع — مسارات إدخال السجلات الخام إلى خط المعالجة.

المسارات:
    POST /ingest/raw           — إدخال سطر خام من مصدر محدد (العرض/الاختبار)
    POST /ingest/raw/batch     — دفعة من عيّنات السجلات المرجعية (إعادة المعالجة)
    POST /ingest/pipeline/run  — تشغيل دورة معالجة يدوية (transition السجل الخام → حدث موحّد → تنبيه)

مسار التوليد الاصطناعي:
    POST /ingest/generate-synthetic — مولّد بيانات اختبارية (test data) صراحةً،
    لا يُستخدم للإنتاج ولا يُمرَّر كأحداث حقيقية نحو اللوحة.
"""

from __future__ import annotations

from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.constants import CollectorType, OriginalFormat, Permission
from app.core.dependencies import require_permission
from app.db.dependency import get_db_session
from app.modules.ingestion.service import (
    ingest_raw_lines,
    run_pipeline_once,
)

router = APIRouter(prefix="/ingest", tags=["جمع السجلات"])
_ingest_permission = require_permission(Permission.EVENTS_WRITE)

# اعتماديات في `Annotated` لا كقيم افتراضية: FastAPI يقرأها بنفسه،
# والمدقّق `B008` لا يعتبر استدعاء `Depends` وقت التعريف خطأً.
SessionDep = Annotated[AsyncSession, Depends(get_db_session)]
IngestAuthorized = Annotated[None, Depends(_ingest_permission)]

# عائلات المصادر المدعومة — database ليست عائلة جمع نشطة
_SOURCE_TYPES = {
    "windows", "linux", "network_device", "firewall",
    "web_server", "application", "dns", "dhcp", "vpn",
}


class RawLinePayload(BaseModel):
    """سطر خام واحد مع سياق جمعه."""

    model_config = ConfigDict(str_strip_whitespace=True)

    source_type: str = Field(..., description="عائلة المصدر: windows, linux, network_device, firewall, web_server, application, dns, dhcp, vpn")
    # سقف السطر يمنع جسم طلب ضخم من إنهاك المُحلِّل — سجلات حقيقية أطول من
    # 16 KiB نادرة، ومن يرسلها أقرب إلى إغراق الخدمة من إرسال سجل.
    line: str = Field(..., min_length=1, max_length=16_384, description="السطر الخام حرفياً")
    collector_id: str = Field(default="api_push", min_length=1, max_length=128)
    collector_type: CollectorType = CollectorType.API_PUSH
    source_name: str | None = Field(default=None, max_length=255)
    source_ip: str | None = Field(default=None, max_length=64)
    source_hostname: str | None = Field(default=None, max_length=255)
    source_id: UUID | None = None
    original_format: OriginalFormat = OriginalFormat.PLAIN


class BatchIngestPayload(BaseModel):
    """دفعة من الأسطر لنفس المصدر — تُعالَج كوحدة."""

    model_config = ConfigDict(str_strip_whitespace=True)

    source_type: str = Field(..., max_length=64)
    lines: list[Annotated[str, Field(min_length=1, max_length=16_384)]] = Field(
        ..., min_length=1, max_length=2000
    )
    collector_id: str = Field(default="fixture_injector", min_length=1, max_length=128)
    collector_type: CollectorType = CollectorType.MANUAL
    source_name: str | None = Field(default=None, max_length=255)
    source_ip: str | None = Field(default=None, max_length=64)
    source_hostname: str | None = Field(default=None, max_length=255)
    source_id: UUID | None = None
    original_format: OriginalFormat = OriginalFormat.PLAIN


class PipelineRunResult(BaseModel):
    scanned: int
    valid: int
    invalid: int
    skipped: int
    failed: int = 0
    alerts: int = 0


@router.post("/raw")
async def ingest_raw(
    payload: RawLinePayload,
    session: SessionDep,
    _authorize: IngestAuthorized,
) -> dict[str, Any]:
    """يستقبل سطراً خاماً واحداً، يكتبه في soc-raw-* ثم يمرّره خط المعالجة.

    النتيجة تُبيّن المصير: خام مكتوب؟ حدث موحّد مكتوب؟ تنبيه وُلّد؟ أم حُجِر؟
    """
    if payload.source_type not in _SOURCE_TYPES:
        raise HTTPException(
            status_code=422,
            detail=(
                f"source_type غير مدعوم: {payload.source_type}. "
                f"المدعوم: {', '.join(sorted(_SOURCE_TYPES))}"
            ),
        )

    results = await ingest_raw_lines(
        [payload.line],
        source_type=payload.source_type,
        session=session,
        collector_id=payload.collector_id,
        collector_type=str(payload.collector_type),
        source_name=payload.source_name,
        source_ip=payload.source_ip,
        source_hostname=payload.source_hostname,
        source_id=str(payload.source_id) if payload.source_id else None,
        original_format=str(payload.original_format),
    )

    return {
        "source_type": payload.source_type,
        "raw_written": results["raw_written"],
        "event_written": results["event_written"],
        "quarantined": results["quarantined"],
        "accepted": results["accepted"],
        "alerts": results["alerts"],
        "failed": results["failed"],
        "invalid_details": results["invalid"],
    }


@router.post("/raw/batch")
async def ingest_batch(
    payload: BatchIngestPayload,
    session: SessionDep,
    _authorize: IngestAuthorized,
) -> dict[str, Any]:
    """يدخل دفعة أسطر (مثل عيّنة كاملة من ملف مرجعي) لنفس المصدر."""
    if payload.source_type not in _SOURCE_TYPES:
        raise HTTPException(status_code=422, detail=f"source_type غير مدعوم: {payload.source_type}")

    results = await ingest_raw_lines(
        payload.lines,
        source_type=payload.source_type,
        session=session,
        collector_id=payload.collector_id,
        collector_type=str(payload.collector_type),
        source_name=payload.source_name,
        source_ip=payload.source_ip,
        source_hostname=payload.source_hostname,
        source_id=str(payload.source_id) if payload.source_id else None,
        original_format=str(payload.original_format),
    )

    return {
        "source_type": payload.source_type,
        "total_lines": len(payload.lines),
        "raw_written": results["raw_written"],
        "event_written": results["event_written"],
        "quarantined": results["quarantined"],
        "accepted": results["accepted"],
        "alerts": results["alerts"],
        "failed": results["failed"],
        "invalid_details": results["invalid"],
    }


@router.post(
    "/pipeline/run",
    response_model=PipelineRunResult,
)
async def run_pipeline(
    session: SessionDep,
    _authorize: IngestAuthorized,
) -> dict[str, Any]:
    """يشغّل دورة معالجة يدوية الآن — يقرأ أحدث soc-raw-* ويعالج ما لم يُعالَج.

    مفيد لإثبات خط الأنابيب فور إدخال عيّنة، قبل حلقة الزمن الخلفية.
    """
    stats = await run_pipeline_once(limit=500, session=session)
    return stats
