"""وصول وحدة مصادر السجلات إلى PostgreSQL — UC-03.

━━━ لا منطق هنا ━━━

كل دالة تُنفّذ استعلاماً أو تُعدّل صفّاً وتُعيده. القرارات —
من يُمنع، ومتى يُفشل، وماذا يُدقَّق — في `service.py`.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Select, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.assets import Asset
from app.db.models.sources import LogSource

_ESCAPE = "\\"


def _like_pattern(term: str) -> str:
    """يُهرّب محارف البدائل في `LIKE` قبل بناء النمط."""
    return term.replace(_ESCAPE, _ESCAPE * 2).replace("%", f"{_ESCAPE}%").replace("_", f"{_ESCAPE}_")


# ═══════════════════════════════════════════════════════════════════
# القراءة
# ═══════════════════════════════════════════════════════════════════
def _apply_filters(
    statement: Select[tuple[LogSource]],
    *,
    search: str | None,
    source_type: str | None,
    status: str | None,
    enabled: bool | None,
    asset_id: uuid.UUID | None,
    collector_type: str | None,
    is_active: bool | None,
) -> Select[tuple[LogSource]]:
    """المرشّحات في موضع واحد — لأن العدّ والجلب يجب أن يتطابقا."""
    statement = statement.where(LogSource.deleted_at.is_(None))

    if search:
        pattern = f"%{_like_pattern(search.strip())}%"
        statement = statement.where(
            or_(
                LogSource.name.ilike(pattern, escape=_ESCAPE),
                LogSource.endpoint.ilike(pattern, escape=_ESCAPE),
            )
        )

    if source_type is not None:
        statement = statement.where(LogSource.source_type == source_type)
    if status is not None:
        statement = statement.where(LogSource.status == status)
    if enabled is not None:
        statement = statement.where(LogSource.enabled == enabled)
    if asset_id is not None:
        statement = statement.where(LogSource.asset_id == asset_id)
    if collector_type is not None:
        statement = statement.where(LogSource.collector_type == collector_type)
    if is_active is not None:
        statement = statement.where(LogSource.is_active == is_active)

    return statement


async def list_log_sources(
    session: AsyncSession,
    *,
    search: str | None = None,
    source_type: str | None = None,
    status: str | None = None,
    enabled: bool | None = None,
    asset_id: uuid.UUID | None = None,
    collector_type: str | None = None,
    is_active: bool | None = None,
    offset: int = 0,
    limit: int = 50,
) -> tuple[list[LogSource], int]:
    """صفحة مصادر + العدد الكلّي المطابق للمرشّحات."""
    filters = {
        "search": search,
        "source_type": source_type,
        "status": status,
        "enabled": enabled,
        "asset_id": asset_id,
        "collector_type": collector_type,
        "is_active": is_active,
    }

    rows = await session.execute(
        _apply_filters(
            select(LogSource)
            .order_by(LogSource.name)
            .offset(offset)
            .limit(limit),
            **filters,
        )
    )

    total = await session.execute(
        _apply_filters(select(func.count()).select_from(LogSource), **filters)
    )
    return list(rows.scalars().unique().all()), int(total.scalar_one())


async def get_log_source(
    session: AsyncSession, log_source_id: uuid.UUID
) -> LogSource | None:
    """مصدر سجل حيّ بمُعرّفه — المحذوف ناعماً **لا** يُطابق."""
    result = await session.execute(
        select(LogSource)
        .where(LogSource.id == log_source_id, LogSource.deleted_at.is_(None))
    )
    return result.scalar_one_or_none()


async def get_asset(
    session: AsyncSession, asset_id: uuid.UUID
) -> Asset | None:
    """الأصل المرتبط — للتحقق من وجوده."""
    result = await session.execute(
        select(Asset).where(Asset.id == asset_id, Asset.deleted_at.is_(None))
    )
    return result.scalar_one_or_none()


async def asset_having_log_sources(
    session: AsyncSession, asset_id: uuid.UUID
) -> list[LogSource]:
    """مصادر مسجّلة لأصل معيّن."""
    result = await session.execute(
        select(LogSource)
        .where(
            LogSource.asset_id == asset_id,
            LogSource.deleted_at.is_(None),
        )
        .order_by(LogSource.name)
    )
    return list(result.scalars().all())


# ═══════════════════════════════════════════════════════════════════
# الكتابة — إضافة الصفّ فقط، والإيداع مسؤولية الخدمة
# ═══════════════════════════════════════════════════════════════════
async def create_log_source(
    session: AsyncSession,
    *,
    name: str,
    source_type: str,
    asset_id: uuid.UUID,
    collector_type: str,
    protocol: str,
    endpoint: str | None,
    port: int | None,
    configuration_status: str,
    status: str,
    enabled: bool,
    environment: str,
    original_format: str,
    expected_interval_sec: int | None,
    tags: list[str],
    notes: str | None,
    created_by: uuid.UUID | None,
) -> LogSource:
    """ينشئ صفّ مصدر سجل جديد — بدون إيداع."""
    source = LogSource(
        name=name,
        source_type=source_type,
        asset_id=asset_id,
        collector_type=collector_type,
        protocol=protocol,
        endpoint=endpoint,
        port=port,
        configuration_status=configuration_status,
        status=status,
        enabled=enabled,
        environment=environment,
        original_format=original_format,
        expected_interval_sec=expected_interval_sec,
        tags=tags,
        notes=notes,
        created_by=created_by,
    )
    session.add(source)
    await session.flush()
    return source


async def update_log_source(
    session: AsyncSession,
    source: LogSource,
    *,
    name: str | None = None,
    source_type: str | None = None,
    collector_type: str | None = None,
    protocol: str | None = None,
    endpoint: str | None = None,
    port: int | None = None,
    status: str | None = None,
    enabled: bool | None = None,
    configuration_status: str | None = None,
    health_status: str | None = None,
    environment: str | None = None,
    original_format: str | None = None,
    expected_interval_sec: int | None = None,
    tags: list[str] | None = None,
    notes: str | None = None,
    updated_by: uuid.UUID | None = None,
) -> LogSource:
    """يُحدّث صفّ مصدر سجل — بدون إيداع."""
    if name is not None:
        source.name = name
    if source_type is not None:
        source.source_type = source_type
    if collector_type is not None:
        source.collector_type = collector_type
    if protocol is not None:
        source.protocol = protocol
    if endpoint is not None:
        source.endpoint = endpoint
    if port is not None:
        source.port = port
    if status is not None:
        source.status = status
    if enabled is not None:
        source.enabled = enabled
    if configuration_status is not None:
        source.configuration_status = configuration_status
    if health_status is not None:
        source.health_status = health_status
    if environment is not None:
        source.environment = environment
    if original_format is not None:
        source.original_format = original_format
    if expected_interval_sec is not None:
        source.expected_interval_sec = expected_interval_sec
    if tags is not None:
        source.tags = tags
    if notes is not None:
        source.notes = notes
    if updated_by is not None:
        source.updated_by = updated_by
    return source


async def soft_delete(
    session: AsyncSession,
    source: LogSource,
    *,
    now: datetime,
    deleted_by: uuid.UUID | None = None,
) -> None:
    """حذف ناعم — الصفّ يبقى للتدقيق."""
    source.deleted_at = now
    source.is_active = False
