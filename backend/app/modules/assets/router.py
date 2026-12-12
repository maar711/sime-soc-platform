"""مسارات الأصول."""
from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import Principal, require_permission
from app.db.dependency import get_db_session
from app.modules.assets.schemas import (
    AssetCreate,
    AssetImportRequest,
    AssetImportResult,
    AssetListItem,
    AssetListResponse,
    AssetRiskResponse,
    AssetTimelineResponse,
    AssetUpdate,
)
from app.modules.assets.service import (
    create_asset_service,
    delete_asset_service,
    get_asset_item_service,
    get_asset_risk_service,
    get_asset_timeline_service,
    import_assets_service,
    list_assets_service,
    update_asset_service,
)

router = APIRouter(prefix="/assets", tags=["الأصول"])


@router.get("", response_model=AssetListResponse)
async def list_assets(
    session: AsyncSession = Depends(get_db_session),
    _authorize: None = Depends(require_permission("assets:read")),
    search: str | None = Query(None, description="بحث بالاسم"),
    asset_type: str | None = Query(None, description="فلترة بالنوع"),
    status: str | None = Query(None, description="فلترة بالحالة"),
    environment: str | None = Query(None, description="فلترة بالبيئة"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
) -> AssetListResponse:
    """يسترجع قائمة الأصول النشطة."""
    return await list_assets_service(
        session,
        search=search,
        asset_type=asset_type,
        status=status,
        environment=environment,
        page=page,
        page_size=page_size,
    )


@router.get("/{asset_id}", response_model=AssetListItem)
async def get_asset(
    asset_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    _authorize: None = Depends(require_permission("assets:read")),
) -> AssetListItem:
    """يسترجع أصلاً واحداً."""
    return await get_asset_item_service(session, asset_id)


@router.get("/{asset_id}/timeline", response_model=AssetTimelineResponse)
async def asset_timeline(
    asset_id: UUID,
    limit: int = Query(50, ge=1, le=500),
    session: AsyncSession = Depends(get_db_session),
    _authorize: None = Depends(require_permission("assets:read")),
) -> AssetTimelineResponse:
    """أحداث وتنبيهات الأصل مرتبة زمنياً."""
    return await get_asset_timeline_service(session, asset_id, limit=limit)


@router.get("/{asset_id}/risk", response_model=AssetRiskResponse)
async def asset_risk(
    asset_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    _authorize: None = Depends(require_permission("assets:read")),
) -> AssetRiskResponse:
    """درجة خطر الأصل محسوبة من التنبيهات المفتوحة."""
    return await get_asset_risk_service(session, asset_id)


@router.post("/import", response_model=AssetImportResult)
async def import_assets(
    payload: AssetImportRequest,
    session: AsyncSession = Depends(get_db_session),
    principal: Principal = Depends(require_permission("assets:write")),
) -> AssetImportResult:
    """استيراد أصول من JSON أو CSV مع تقرير لكل صف."""
    return await import_assets_service(session, payload, principal)


@router.post("", response_model=AssetListItem, status_code=201)
async def create_asset(
    payload: AssetCreate,
    session: AsyncSession = Depends(get_db_session),
    principal: Principal = Depends(require_permission("assets:write")),
) -> AssetListItem:
    asset = await create_asset_service(session, payload, principal)
    return await get_asset_item_service(session, asset.id)


@router.patch("/{asset_id}", response_model=AssetListItem)
async def update_asset(
    asset_id: UUID,
    payload: AssetUpdate,
    session: AsyncSession = Depends(get_db_session),
    principal: Principal = Depends(require_permission("assets:write")),
) -> AssetListItem:
    asset = await update_asset_service(session, asset_id, payload, principal)
    return await get_asset_item_service(session, asset.id)


@router.delete("/{asset_id}", status_code=204)
async def delete_asset(
    asset_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    principal: Principal = Depends(require_permission("assets:write")),
) -> None:
    await delete_asset_service(session, asset_id, principal)
