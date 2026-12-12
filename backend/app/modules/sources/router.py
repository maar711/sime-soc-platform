"""نقاط نهاية إدارة مصادر السجلات — UC-03.

━━━ RBAC ━━━

`sources:write` — إنشاء/تعديل/حذف/تفعيل/تعطيل/اختبار الاتصال
`sources:read` — عرض فقط

━━━ Workflow UC-03 ━━━

Administrator
  → selects Asset
  → selects collection type
  → enters endpoint/protocol/port
  → validates configuration
  → performs connectivity test
  → if successful, status=verified → can activate
  → if failed, status=failed → show diagnostics
  → unverified source CANNOT be activated
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from app.core.constants import CollectorHealth, CollectorType, Permission
from app.core.context import RequestContextDep
from app.core.dependencies import AsyncSessionDep, CurrentPrincipal, require_permission
from app.core.pagination import PageParams
from app.db.models.sources import Collector
from app.modules.sources import service
from app.modules.sources.profiles import all_profiles
from app.modules.sources.schemas import (
    CollectorListResponse,
    CollectorOut,
    ConnectivityTestResult,
    LogSourceConnectivityTest,
    LogSourceCreate,
    LogSourceDetailOut,
    LogSourceListResponse,
    LogSourceOut,
    LogSourceUpdate,
    QuickSourceCreate,
    SourceDiscoveryRequest,
    SourceDiscoveryResult,
)

router = APIRouter(prefix="/sources", tags=["Log Sources"])

_read = require_permission(Permission.SOURCES_READ)
_write = require_permission(Permission.SOURCES_WRITE)


# ═══════════════════════════════════════════════════════════════════
# CRUD
# ═══════════════════════════════════════════════════════════════════
@router.get(
    "",
    response_model=LogSourceListResponse,
    summary="قائمة مصادر السجلات",
    description="مرشّحات: نوع المصدر، الحالة، التمكين، الأصل، نوع المُجمِّع، بحث نصّي.",
    dependencies=[Depends(_read)],
)
async def list_log_sources(
    session: AsyncSessionDep,
    params: Annotated[PageParams, Depends()],
    search: Annotated[
        str | None, Query(max_length=128, description="بحث بالاسم أو endpoint")
    ] = None,
    source_type: Annotated[str | None, Query(description="نوع المصدر")] = None,
    status_filter: Annotated[
        str | None, Query(description="حالة المصدر", alias="status")
    ] = None,
    enabled: Annotated[bool | None, Query(description="مفعّل / معطَّل")] = None,
    asset_id: Annotated[uuid.UUID | None, Query(description="الأصل المرتبط")] = None,
    collector_type: Annotated[
        str | None, Query(description="نوع المُجمِّع")
    ] = None,
) -> LogSourceListResponse:
    return await service.list_log_sources(
        session,
        search=search,
        source_type=source_type,
        status=status_filter,
        enabled=enabled,
        asset_id=asset_id,
        collector_type=collector_type,
        page=params.page,
        page_size=params.page_size,
    )


@router.get(
    "/collectors",
    response_model=CollectorListResponse,
    name="list_collectors",
    summary="المُجمِّعات والشبكة المكتشفة لكل وكيل",
    description=(
        "يعيد وكلاء SIME المسجّلين مع آخر نبضة وملخّص الشبكة الذي يرسله الوكيل "
        "(نوع الواجهة: wifi/ethernet/vpn/virtual، ونطاق CIDR، والبوابة)."
    ),
    dependencies=[Depends(_read)],
)
async def list_collectors(session: AsyncSessionDep) -> CollectorListResponse:
    rows = (
        await session.execute(
            select(Collector)
            .where(Collector.deleted_at.is_(None))
            .order_by(Collector.last_heartbeat.desc().nullslast())
        )
    ).scalars().all()
    items = [CollectorOut.model_validate(row) for row in rows]
    return CollectorListResponse(items=items, total=len(items))


@router.get("/port-profiles", name="source_port_profiles")
async def source_port_profiles(
    _authorize: None = Depends(_read),
) -> dict[str, object]:
    """المنافذ والبروتوكولات المعتادة لكل عائلة مصدر."""
    return {"profiles": all_profiles()}


@router.post(
    "/discover",
    response_model=SourceDiscoveryResult,
    name="discover_source_ports",
    dependencies=[Depends(_write)],
)
async def discover_source_ports(
    payload: SourceDiscoveryRequest,
) -> SourceDiscoveryResult:
    """يختبر كل المنافذ المعتادة للعائلة ويعيد المنفذ الموصى به."""
    return await service.discover_source_ports_service(payload)


@router.post(
    "/quick",
    response_model=LogSourceOut,
    status_code=status.HTTP_201_CREATED,
    name="quick_create_source",
    dependencies=[Depends(_write)],
)
async def quick_create_source(
    payload: QuickSourceCreate,
    principal: CurrentPrincipal,
    session: AsyncSessionDep,
    context: RequestContextDep,
) -> LogSourceOut:
    """إضافة سريعة: host/الجهاز فقط — الأصل والمنافذ تُشتق تلقائياً."""
    return await service.quick_create_source(
        session,
        principal=principal,
        payload=payload,
        context=context,
    )


@router.post(
    "",
    response_model=LogSourceOut,
    status_code=status.HTTP_201_CREATED,
    summary="إنشاء مصدر سجل",
    description=(
        "ينشئ مصدر سجل مرتبط بأصل موجود.\n\n"
        "**قاعدة التمكين:** المصدر يبدأ بحالة `unverified` و`enabled=false`. "
        "يجب اجتياز اختبار الاتصال قبل التفعيل.\n\n"
        "**الربط بالأصل:** `asset_id` إجباري — الأصل يجب أن يكون موجوداً."
    ),
    responses={
        404: {"description": "الأصل غير موجود"},
        409: {"description": "اسم مكرر للأصل ذاته"},
        422: {"description": "فشل التحقق"},
    },
    dependencies=[Depends(_write)],
)
async def create_log_source(
    payload: LogSourceCreate,
    principal: CurrentPrincipal,
    session: AsyncSessionDep,
    context: RequestContextDep,
) -> LogSourceOut:
    return await service.create_log_source(
        session, principal=principal, payload=payload, context=context
    )


@router.get(
    "/{log_source_id}",
    response_model=LogSourceDetailOut,
    summary="تفاصيل مصدر سجل",
    responses={404: {"description": "المصدر غير موجود"}},
    dependencies=[Depends(_read)],
)
async def get_log_source(
    log_source_id: uuid.UUID,
    session: AsyncSessionDep,
) -> LogSourceDetailOut:
    return await service.get_log_source(session, log_source_id)


@router.patch(
    "/{log_source_id}",
    response_model=LogSourceOut,
    summary="تعديل إعدادات مصدر سجل",
    description=(
        "تعديل الإعدادات. **قاعدة التمكين:** "
        "لا يمكن تفعيل مصدر لم يجتز اختبار الاتصال.\n\n"
        "**تغيير الإعدادات:** عند تغيير protocol/endpoint/port/collector_type "
        "يتحول الحالة إلى `unverified` ويُلغى التفعيل تلقائياً."
    ),
    responses={
        404: {"description": "المصدر غير موجود"},
        422: {"description": "لا يمكن التفعيل — لم يُختبر بعد"},
    },
    dependencies=[Depends(_write)],
)
async def update_log_source(
    log_source_id: uuid.UUID,
    payload: LogSourceUpdate,
    principal: CurrentPrincipal,
    session: AsyncSessionDep,
    context: RequestContextDep,
) -> LogSourceOut:
    return await service.update_log_source(
        session,
        principal=principal,
        log_source_id=log_source_id,
        payload=payload,
        context=context,
    )


@router.delete(
    "/{log_source_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="حذف مصدر سجل (ناعم)",
    description="الحذف ناعم — الصفّ يبقى للتدقيق.",
    responses={404: {"description": "المصدر غير موجود"}},
    dependencies=[Depends(_write)],
)
async def delete_log_source(
    log_source_id: uuid.UUID,
    principal: CurrentPrincipal,
    session: AsyncSessionDep,
    context: RequestContextDep,
) -> None:
    await service.delete_log_source(
        session, principal=principal, log_source_id=log_source_id, context=context
    )


# ═══════════════════════════════════════════════════════════════════
# التفعيل والتعطيل
# ═══════════════════════════════════════════════════════════════════
@router.post(
    "/{log_source_id}/enable",
    response_model=LogSourceOut,
    summary="تفعيل مصدر سجل",
    description=(
        "**قاعدة التمكين:** لا يمكن التفعيل إلا إذا `status = verified`.\n\n"
        "مصادر لم تُختبر (unverified) أو فاشلة (failed) لا يمكن تفعيلها."
    ),
    responses={
        404: {"description": "المصدر غير موجود"},
        422: {"description": "لا يمكن التفعيل — لم يُختبر أو فاشل"},
    },
    dependencies=[Depends(_write)],
)
async def enable_log_source(
    log_source_id: uuid.UUID,
    principal: CurrentPrincipal,
    session: AsyncSessionDep,
    context: RequestContextDep,
) -> LogSourceOut:
    return await service.enable_log_source(
        session, principal=principal, log_source_id=log_source_id, context=context
    )


@router.post(
    "/{log_source_id}/disable",
    response_model=LogSourceOut,
    summary="تعطيل مصدر سجل",
    dependencies=[Depends(_write)],
)
async def disable_log_source(
    log_source_id: uuid.UUID,
    principal: CurrentPrincipal,
    session: AsyncSessionDep,
    context: RequestContextDep,
) -> LogSourceOut:
    return await service.disable_log_source(
        session, principal=principal, log_source_id=log_source_id, context=context
    )


# ═══════════════════════════════════════════════════════════════════
# اختبار الاتصال — UC-03 Core Workflow
# ═══════════════════════════════════════════════════════════════════
@router.post(
    "/{log_source_id}/test-connectivity",
    response_model=ConnectivityTestResult,
    summary="اختبار الاتصال على مصدر موجود",
    description=(
        "ينفّذ اختبار الاتصال على الإعدادات المُخزَّنة للمصدر.\n\n"
        "**النتيجة تُحدّث حالة المصدر:**\n"
        "- نجاح → `status=verified`, `configuration_status=validated`\n"
        "- فشل → `status=failed`, `configuration_status=invalid`\n\n"
        "**قاعدة التفعيل:** لا يمكن تفعيل مصدر لم يجتز الاختبار."
    ),
    responses={404: {"description": "المصدر غير موجود"}},
    dependencies=[Depends(_write)],
)
async def test_connectivity_on_source(
    log_source_id: uuid.UUID,
    principal: CurrentPrincipal,
    session: AsyncSessionDep,
    context: RequestContextDep,
) -> ConnectivityTestResult:
    return await service.test_connectivity(
        session,
        principal=principal,
        log_source_id=log_source_id,
        context=context,
    )


@router.post(
    "/test-connectivity",
    response_model=ConnectivityTestResult,
    summary="اختبار اتصال على إعدادات مقترَحة",
    description=(
        "يُجري اختبار الاتصال على إعدادات **لم تُحفظ بعد**.\n\n"
        "مفيد للتحقق قبل إنشاء المصدر أو قبل تعديل الإعدادات.\n\n"
        "**لا يُحدّث حالة المصدر** — للعرض فقط."
    ),
    dependencies=[Depends(_write)],
)
async def test_connectivity_proposed(
    payload: LogSourceConnectivityTest,
    principal: CurrentPrincipal,
    session: AsyncSessionDep,
    context: RequestContextDep,
) -> ConnectivityTestResult:
    return await service.test_connectivity(
        session,
        principal=principal,
        payload=payload,
        context=context,
    )


class CollectorHeartbeatPayload(BaseModel):
    collector_id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=128)
    type: str
    host: str | None = Field(default=None, max_length=255)
    version: str | None = Field(default=None, max_length=32)
    expected_interval_sec: int = Field(default=300, ge=1)


@router.post("/heartbeat/{collector_id}", name="collector_heartbeat")
async def collector_heartbeat(
    collector_id: str,
    payload: CollectorHeartbeatPayload,
    session: AsyncSessionDep,
    _authorize: None = Depends(require_permission(Permission.SOURCES_WRITE)),
) -> dict[str, str]:
    if payload.collector_id != collector_id:
        raise ValueError("collector_id in path and body must match")
    valid_types = {str(item.value) for item in CollectorType}
    if payload.type not in valid_types:
        raise ValueError("unknown collector type")
    now = datetime.now(UTC)
    statement = (
        insert(Collector)
        .values(
            collector_id=collector_id,
            name=payload.name,
            type=payload.type,
            host=payload.host,
            version=payload.version,
            expected_interval_sec=payload.expected_interval_sec,
            last_heartbeat=now,
            status=CollectorHealth.ACTIVE,
            is_active=True,
        )
        .on_conflict_do_update(
            index_elements=["collector_id"],
            set_={
                "name": payload.name,
                "type": payload.type,
                "host": payload.host,
                "version": payload.version,
                "expected_interval_sec": payload.expected_interval_sec,
                "last_heartbeat": now,
                "status": CollectorHealth.ACTIVE,
                "is_active": True,
            },
        )
    )
    await session.execute(statement)
    await session.commit()
    return {"collector_id": collector_id, "status": CollectorHealth.ACTIVE.value}
