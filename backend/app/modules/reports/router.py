"""مسارات API وحدة التقارير — /api/v1/reports/*

نقطة واحدة تُصدّر كل التقارير: ملخص، تفصيلي مفهرس، مخرجات المنصتين 2 و 3،
ونسخ احتياطية — بصيغ JSON و CSV و PDF و PowerPoint و Excel و NDJSON و ZIP.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.constants import Permission
from app.core.dependencies import require_permission
from app.db.dependency import get_db_session
from app.db.session import get_read_session
from app.modules.reports.pdf_renderer import render_report_pdf
from app.modules.reports.pptx_renderer import render_report_pptx
from app.modules.reports.service import (
    FORMATS,
    GRANULARITIES,
    REPORT_TYPES,
    backup_archive_service,
    export_alerts_service,
    export_events_service,
    full_backup_service,
    generate_report_data_service,
    generate_summary_report_service,
    list_saved_backups_service,
    record_schema_service,
    render_report_csv,
    render_report_json,
    report_catalog_service,
    save_backup_service,
)
from app.modules.reports.xlsx_renderer import render_report_xlsx

router = APIRouter(prefix="/reports", tags=["📊 التقارير والتصدير"])
_read_reports = require_permission(Permission.EVENTS_EXPORT)


def _parse_datetime(value: str | None, default: datetime) -> datetime:
    if not value:
        return default
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="صيغة التاريخ غير صالحة — استخدم ISO 8601") from exc


def _range(
    time_from: str | None,
    time_to: str | None,
    *,
    default_hours: int = 24,
) -> tuple[datetime, datetime]:
    now = datetime.now(UTC)
    start = _parse_datetime(time_from, now - timedelta(hours=default_hours))
    end = _parse_datetime(time_to, now)
    if start > end:
        raise HTTPException(status_code=400, detail="بداية النطاق يجب أن تسبق نهايته")
    return start, end


def _validate(report_type: str, granularity: str, output_format: str) -> None:
    if report_type not in REPORT_TYPES:
        raise HTTPException(status_code=400, detail="نوع التقرير غير مدعوم")
    if granularity not in GRANULARITIES:
        raise HTTPException(status_code=400, detail="مستوى التفصيل غير مدعوم")
    if output_format not in REPORT_TYPES[report_type]["formats"]:
        raise HTTPException(status_code=400, detail="الصيغة غير مدعومة لهذا التقرير")


def _file_response(
    content: bytes | str,
    *,
    filename: str,
    media_type: str,
    extra_headers: dict[str, str] | None = None,
    inline: bool = False,
) -> Response:
    body = content.encode("utf-8") if isinstance(content, str) else content
    disposition = "inline" if inline else "attachment"
    headers = {
        "Content-Disposition": f'{disposition}; filename="{filename}"',
        "Cache-Control": "no-store",
        "Content-Length": str(len(body)),
    }
    if extra_headers:
        headers.update(extra_headers)
    return Response(content=body, media_type=media_type, headers=headers)


def _filename(report_type: str, granularity: str, extension: str) -> str:
    stamp = datetime.now(UTC).strftime("%Y%m%d")
    return f"sime-{report_type}-{granularity}-{stamp}.{extension}"


def _render_report_bytes(data: dict[str, Any], output_format: str) -> tuple[bytes | str, str]:
    media = FORMATS[output_format]["media"]
    if output_format == "json":
        return render_report_json(data), media
    if output_format == "csv":
        return render_report_csv(data), media
    if output_format == "pdf":
        return render_report_pdf(data), media
    if output_format == "pptx":
        return render_report_pptx(data), media
    if output_format == "xlsx":
        return render_report_xlsx(data), media
    raise HTTPException(status_code=400, detail="الصيغة غير مدعومة لهذه النقطة")


async def _build_and_render(
    session: AsyncSession,
    *,
    report_type: str,
    time_from: datetime,
    time_to: datetime,
    granularity: str,
    top_n: int,
    detail_limit: int,
    source_types: list[str] | None,
    output_format: str,
) -> tuple[dict[str, Any], bytes | str, str]:
    data = await generate_report_data_service(
        session,
        report_type=report_type,
        time_from=time_from,
        time_to=time_to,
        granularity=granularity,
        top_n=top_n,
        detail_limit=detail_limit,
        source_types=source_types,
    )
    content, media = _render_report_bytes(data, output_format)
    return data, content, media


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  الفهرس والكتالوج
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@router.get(
    "/catalog",
    summary="كتالوج التقارير والصيغ",
    description="يعرض أنواع التقارير المتاحة، الصيغ، مستويات التفصيل، ونموذج السجل الموحّد.",
)
async def get_catalog(
    _: Annotated[Any, Depends(_read_reports)],
) -> dict[str, Any]:
    return report_catalog_service()


@router.get(
    "/record-schema",
    summary="مخطط نموذج السجل الموحّد",
    description="عقد الحقول الموحّدة للأحداث، مع امتدادي P2 و P3.",
)
async def get_record_schema(
    _: Annotated[Any, Depends(_read_reports)],
) -> dict[str, Any]:
    return record_schema_service()


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  تقارير JSON
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@router.get(
    "/summary",
    summary="تقرير ملخص (JSON)",
    description="ملخص تنفيذي مع التوزيعات والتحليل الزمني وأبرز الأحداث والتنبيهات.",
)
async def get_summary_report(
    _: Annotated[Any, Depends(_read_reports)],
    session: Annotated[AsyncSession, Depends(get_read_session)],
    time_from: Annotated[str | None, Query(description="بداية النطاق الزمني (ISO 8601)")] = None,
    time_to: Annotated[str | None, Query(description="نهاية النطاق الزمني (ISO 8601)")] = None,
    top_n: Annotated[int, Query(ge=1, le=50, description="عدد الأحداث البارزة")] = 10,
    granularity: Annotated[str, Query(pattern="^(hour|day|week|month)$")] = "day",
    source_types: Annotated[list[str] | None, Query(description="تصفية حسب المصادر")] = None,
) -> Response:
    start, end = _range(time_from, time_to, default_hours=24 * 30)
    report = await generate_summary_report_service(
        session,
        time_from=start,
        time_to=end,
        top_n=top_n,
        granularity=granularity,
        source_types=source_types or None,
    )
    return _file_response(
        json.dumps(report, ensure_ascii=False, indent=2, default=str),
        filename=_filename("summary", granularity, "json"),
        media_type="application/json; charset=utf-8",
        extra_headers={
            "X-Export-Id": report.get("export_id", ""),
            "X-Event-Count": str(report.get("analysis", {}).get("totals", {}).get("events", 0)),
            "X-Alert-Count": str(report.get("analysis", {}).get("totals", {}).get("alerts", 0)),
        },
    )


@router.get(
    "/detailed",
    summary="تقرير تفصيلي مفهرس (JSON)",
    description="ملخص + تفصيل ساعي/يومي/أسبوعي/شهري + سجلات وتنبيهات ضمن النطاق.",
)
async def get_detailed_report(
    _: Annotated[Any, Depends(_read_reports)],
    session: Annotated[AsyncSession, Depends(get_read_session)],
    time_from: Annotated[str | None, Query(description="بداية النطاق الزمني (ISO 8601)")] = None,
    time_to: Annotated[str | None, Query(description="نهاية النطاق الزمني (ISO 8601)")] = None,
    granularity: Annotated[str, Query(pattern="^(hour|day|week|month)$")] = "day",
    top_n: Annotated[int, Query(ge=1, le=50)] = 10,
    detail_limit: Annotated[int, Query(ge=1, le=5000)] = 500,
    source_types: Annotated[list[str] | None, Query(description="تصفية حسب المصادر")] = None,
) -> Response:
    start, end = _range(time_from, time_to, default_hours=24 * 30)
    data, content, media = await _build_and_render(
        session,
        report_type="detailed",
        time_from=start,
        time_to=end,
        granularity=granularity,
        top_n=top_n,
        detail_limit=detail_limit,
        source_types=source_types or None,
        output_format="json",
    )
    return _file_response(
        content,
        filename=_filename("detailed", granularity, "json"),
        media_type=media,
        extra_headers={
            "X-Export-Id": data.get("export_id", ""),
            "X-Event-Count": str(data.get("analysis", {}).get("totals", {}).get("events", 0)),
            "X-Alert-Count": str(data.get("analysis", {}).get("totals", {}).get("alerts", 0)),
        },
    )


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  التنزيل الموحّد — PDF / PowerPoint / Excel / JSON / CSV
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@router.get(
    "/download",
    summary="تنزيل تقرير بصيغة محددة",
    description=(
        "ينزّل تقريراً واحداً بصيغة `pdf` أو `pptx` أو `xlsx` أو `json` أو `csv`.\n\n"
        "نوع التقرير: `summary` أو `detailed` أو `p2` أو `p3`."
    ),
)
async def download_report(
    _: Annotated[Any, Depends(_read_reports)],
    session: Annotated[AsyncSession, Depends(get_read_session)],
    report_type: Annotated[str, Query(pattern="^(summary|detailed|p2|p3)$")] = "detailed",
    output_format: Annotated[str, Query(alias="format", pattern="^(pdf|pptx|xlsx|json|csv)$")] = "pdf",
    granularity: Annotated[str, Query(pattern="^(hour|day|week|month)$")] = "day",
    time_from: Annotated[str | None, Query(description="بداية النطاق الزمني (ISO 8601)")] = None,
    time_to: Annotated[str | None, Query(description="نهاية النطاق الزمني (ISO 8601)")] = None,
    top_n: Annotated[int, Query(ge=1, le=50)] = 10,
    detail_limit: Annotated[int, Query(ge=1, le=5000)] = 500,
    source_types: Annotated[list[str] | None, Query(description="تصفية حسب المصادر")] = None,
    inline: Annotated[bool, Query(description="فتح PDF داخل المتصفح بدل تنزيله")] = False,
) -> Response:
    _validate(report_type, granularity, output_format)
    start, end = _range(time_from, time_to, default_hours=24 * 30)
    data, content, media = await _build_and_render(
        session,
        report_type=report_type,
        time_from=start,
        time_to=end,
        granularity=granularity,
        top_n=top_n,
        detail_limit=detail_limit,
        source_types=source_types or None,
        output_format=output_format,
    )
    return _file_response(
        content,
        filename=_filename(report_type, granularity, FORMATS[output_format]["extension"]),
        media_type=media,
        inline=inline and output_format == "pdf",
        extra_headers={
            "X-Export-Id": data.get("export_id", ""),
            "X-Report-Type": report_type,
        },
    )


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  تصدير الأحداث والتنبيهات الخام
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@router.get(
    "/events/export",
    summary="تصدير الأحداث الموحّدة",
    description="الصيغ: `json` · `ndjson` · `csv`. تنسيق الحدث: `full` · `core` · `p2` · `p3`.",
)
async def export_events(
    _: Annotated[Any, Depends(_read_reports)],
    session: Annotated[AsyncSession, Depends(get_read_session)],
    time_from: Annotated[str | None, Query(description="بداية النطاق الزمني (ISO 8601)")] = None,
    time_to: Annotated[str | None, Query(description="نهاية النطاق الزمني (ISO 8601)")] = None,
    output_format: Annotated[str, Query(alias="format", pattern="^(json|ndjson|csv)$")] = "ndjson",
    event_format: Annotated[str, Query(pattern="^(full|core|p2|p3)$")] = "full",
    source_types: Annotated[list[str] | None, Query(description="تصفية حسب المصادر")] = None,
) -> Response:
    start, end = _range(time_from, time_to)
    content, content_type, count = await export_events_service(
        session,
        time_from=start,
        time_to=end,
        output_format=output_format,
        event_format=event_format,
        source_types=source_types or None,
    )
    extension = "json" if output_format == "json" else "csv" if output_format == "csv" else "ndjson"
    return _file_response(
        content,
        filename=f"soc-events-{start.strftime('%Y%m%d')}-{end.strftime('%Y%m%d')}.{extension}",
        media_type=content_type,
        extra_headers={"X-Record-Count": str(count), "X-Event-Format": event_format},
    )


@router.get(
    "/alerts/export",
    summary="تصدير التنبيهات",
    description="يُصدّر التنبيهات ضمن نطاق زمني. الصيغ: `json` · `ndjson` · `csv`.",
)
async def export_alerts(
    _: Annotated[Any, Depends(_read_reports)],
    session: Annotated[AsyncSession, Depends(get_read_session)],
    time_from: Annotated[str | None, Query(description="بداية النطاق الزمني (ISO 8601)")] = None,
    time_to: Annotated[str | None, Query(description="نهاية النطاق الزمني (ISO 8601)")] = None,
    output_format: Annotated[str, Query(alias="format", pattern="^(json|ndjson|csv)$")] = "ndjson",
) -> Response:
    start, end = _range(time_from, time_to)
    content, content_type, count = await export_alerts_service(
        session,
        time_from=start,
        time_to=end,
        output_format=output_format,
    )
    extension = "json" if output_format == "json" else "csv" if output_format == "csv" else "ndjson"
    return _file_response(
        content,
        filename=f"soc-alerts-{start.strftime('%Y%m%d')}-{end.strftime('%Y%m%d')}.{extension}",
        media_type=content_type,
        extra_headers={"X-Record-Count": str(count)},
    )


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  النسخ الاحتياطية
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@router.get(
    "/backup",
    summary="نسخة احتياطية شاملة",
    description="NDJSON أو ZIP (أحداث + تنبيهات + manifest). الافتراضي: آخر 30 يوماً.",
)
async def create_backup(
    _: Annotated[Any, Depends(_read_reports)],
    session: Annotated[AsyncSession, Depends(get_read_session)],
    time_from: Annotated[str | None, Query(description="بداية النطاق (ISO 8601)")] = None,
    time_to: Annotated[str | None, Query(description="نهاية النطاق (ISO 8601)")] = None,
    output_format: Annotated[str, Query(alias="format", pattern="^(ndjson|zip)$")] = "zip",
) -> Response:
    start, end = _range(time_from, time_to, default_hours=24 * 30)
    if output_format == "ndjson":
        ndjson_content, filename = await full_backup_service(session, time_from=start, time_to=end)
        return _file_response(
            ndjson_content,
            filename=filename,
            media_type="application/x-ndjson; charset=utf-8",
        )
    archive_content, filename, manifest = await backup_archive_service(
        session,
        time_from=start,
        time_to=end,
    )
    return _file_response(
        archive_content,
        filename=filename,
        media_type="application/zip",
        extra_headers={
            "X-Event-Count": str(manifest.get("event_count", 0)),
            "X-Alert-Count": str(manifest.get("alert_count", 0)),
        },
    )


@router.post(
    "/backup/save",
    summary="حفظ نسخة احتياطية على الخادم",
    description="ينشئ أرشيف ZIP ويحفظه في مجلد backups/ على الخادم، ثم يعيد بياناته الوصفية.",
)
async def save_backup(
    _: Annotated[Any, Depends(_read_reports)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    time_from: Annotated[str | None, Query(description="بداية النطاق (ISO 8601)")] = None,
    time_to: Annotated[str | None, Query(description="نهاية النطاق (ISO 8601)")] = None,
) -> dict[str, Any]:
    start, end = _range(time_from, time_to, default_hours=24 * 30)
    return await save_backup_service(session, time_from=start, time_to=end)


@router.get(
    "/backups",
    summary="قائمة النسخ الاحتياطية المحفوظة",
    description="يعرض ملفات ZIP المحفوظة في مجلد backups/.",
)
async def list_backups(
    _: Annotated[Any, Depends(_read_reports)],
) -> list[dict[str, Any]]:
    return list_saved_backups_service()


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  مخرجات المنصة 2 و 3
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@router.get(
    "/p2/export",
    summary="تقرير/تصدير المنصة 2 — صيد التهديدات",
    description="PDF أو PowerPoint أو Excel أو JSON أو CSV أو NDJSON بصيغة صيد التهديدات (MITRE / CTI).",
)
async def export_for_p2(
    _: Annotated[Any, Depends(_read_reports)],
    session: Annotated[AsyncSession, Depends(get_read_session)],
    time_from: Annotated[str | None, Query(description="بداية النطاق الزمني")] = None,
    time_to: Annotated[str | None, Query(description="نهاية النطاق الزمني")] = None,
    output_format: Annotated[str, Query(alias="format", pattern="^(pdf|pptx|xlsx|json|csv|ndjson)$")] = "ndjson",
    granularity: Annotated[str, Query(pattern="^(hour|day|week|month)$")] = "day",
    detail_limit: Annotated[int, Query(ge=1, le=5000)] = 500,
    source_types: Annotated[list[str] | None, Query(description="تصفية حسب المصادر")] = None,
) -> Response:
    start, end = _range(time_from, time_to, default_hours=24 * 30)
    if output_format == "ndjson":
        ndjson_content, content_type, count = await export_events_service(
            session,
            time_from=start,
            time_to=end,
            output_format="ndjson",
            event_format="p2",
            source_types=source_types or None,
        )
        return _file_response(
            ndjson_content,
            filename=f"sime-p2-threat-hunting-{start.strftime('%Y%m%d')}.ndjson",
            media_type=content_type,
            extra_headers={"X-Record-Count": str(count), "X-Target-Platform": "p2-threat-hunting"},
        )
    _validate("p2", granularity, output_format)
    data, content, media = await _build_and_render(
        session,
        report_type="p2",
        time_from=start,
        time_to=end,
        granularity=granularity,
        top_n=10,
        detail_limit=detail_limit,
        source_types=source_types or None,
        output_format=output_format,
    )
    return _file_response(
        content,
        filename=_filename("p2", granularity, FORMATS[output_format]["extension"]),
        media_type=media,
        extra_headers={"X-Export-Id": data.get("export_id", ""), "X-Target-Platform": "p2-threat-hunting"},
    )


@router.get(
    "/p3/export",
    summary="تقرير/تصدير المنصة 3 — التحليل الجنائي",
    description="PDF أو PowerPoint أو Excel أو JSON أو CSV أو NDJSON بصيغة التحليل الجنائي (DFIR).",
)
async def export_for_p3(
    _: Annotated[Any, Depends(_read_reports)],
    session: Annotated[AsyncSession, Depends(get_read_session)],
    time_from: Annotated[str | None, Query(description="بداية النطاق الزمني")] = None,
    time_to: Annotated[str | None, Query(description="نهاية النطاق الزمني")] = None,
    output_format: Annotated[str, Query(alias="format", pattern="^(pdf|pptx|xlsx|json|csv|ndjson)$")] = "ndjson",
    granularity: Annotated[str, Query(pattern="^(hour|day|week|month)$")] = "hour",
    detail_limit: Annotated[int, Query(ge=1, le=5000)] = 500,
    source_types: Annotated[list[str] | None, Query(description="تصفية حسب المصادر")] = None,
) -> Response:
    start, end = _range(time_from, time_to, default_hours=24 * 30)
    if output_format == "ndjson":
        ndjson_content, content_type, count = await export_events_service(
            session,
            time_from=start,
            time_to=end,
            output_format="ndjson",
            event_format="p3",
            source_types=source_types or None,
        )
        return _file_response(
            ndjson_content,
            filename=f"sime-p3-forensics-{start.strftime('%Y%m%d')}.ndjson",
            media_type=content_type,
            extra_headers={"X-Record-Count": str(count), "X-Target-Platform": "p3-forensics"},
        )
    _validate("p3", granularity, output_format)
    data, content, media = await _build_and_render(
        session,
        report_type="p3",
        time_from=start,
        time_to=end,
        granularity=granularity,
        top_n=10,
        detail_limit=detail_limit,
        source_types=source_types or None,
        output_format=output_format,
    )
    return _file_response(
        content,
        filename=_filename("p3", granularity, FORMATS[output_format]["extension"]),
        media_type=media,
        extra_headers={"X-Export-Id": data.get("export_id", ""), "X-Target-Platform": "p3-forensics"},
    )
