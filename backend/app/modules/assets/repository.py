"""منطق الوصول إلى بيانات الأصول."""
from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.assets import Asset


async def list_assets(
    session: AsyncSession,
    *,
    search: str | None = None,
    asset_type: str | None = None,
    status: str | None = None,
    environment: str | None = None,
    page: int = 1,
    page_size: int = 50,
) -> tuple[list[Asset], int]:
    """ يسترجع قائمة الأصول مع总数."""
    q = select(Asset).where(Asset.deleted_at.is_(None))

    if search:
        q = q.where(Asset.name.ilike(f"%{search}%"))

    if asset_type:
        q = q.where(Asset.asset_type == asset_type)

    if status:
        q = q.where(Asset.status == status)

    if environment:
        q = q.where(Asset.environment == environment)

    #总数
    count_q = select(func.count(Asset.id)).where(Asset.deleted_at.is_(None))
    if search:
        count_q = count_q.where(Asset.name.ilike(f"%{search}%"))
    if asset_type:
        count_q = count_q.where(Asset.asset_type == asset_type)
    if status:
        count_q = count_q.where(Asset.status == status)
    if environment:
        count_q = count_q.where(Asset.environment == environment)
    total = (await session.execute(count_q)).scalar() or 0

    #ترتيب وتصفح
    q = q.order_by(Asset.criticality.desc(), Asset.name)
    q = q.offset((page - 1) * page_size).limit(page_size)

    items = (await session.execute(q)).scalars().all()
    return list(items), total
