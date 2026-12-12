"""Keep log-source health tied to actual events, not to a database flag.

A source is healthy only when something arrived from it. This module updates
``last_event_at`` / ``last_seen`` and the linked collector heartbeat after a
raw record is successfully normalized and stored. It is deliberately
best-effort: a failure to update health must never drop the event.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import get_logger
from app.db.models.assets import Asset, AssetIdentifier
from app.db.models.events import NormalizedEvent
from app.db.models.sources import Collector, LogSource

logger = get_logger(__name__)


def _norm(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lower().rstrip(".")
    return cleaned or None


async def _resolve_source(
    session: AsyncSession, raw: dict[str, Any]
) -> LogSource | None:
    source_id = raw.get("source_id")
    if source_id:
        try:
            source = await session.get(LogSource, UUID(str(source_id)))
        except (ValueError, TypeError):
            source = None
        if source is not None and source.deleted_at is None:
            return source

    candidates = [
        _norm(raw.get("source_hostname")),
        _norm(raw.get("source_ip")),
        _norm(raw.get("source_name")),
    ]
    candidates = [value for value in candidates if value]
    if not candidates:
        return None

    source_type = raw.get("source_type")
    stmt = select(LogSource).where(LogSource.deleted_at.is_(None)).limit(200)
    if source_type:
        stmt = stmt.where(LogSource.source_type == source_type)

    rows = list((await session.execute(stmt)).scalars().all())
    for source in rows:
        endpoints = {_norm(source.endpoint), _norm(source.host)}
        endpoints.discard(None)
        if endpoints & set(candidates):
            return source
    return None


async def record_source_event(
    session: AsyncSession, raw: dict[str, Any]
) -> None:
    """Mark the matching source and collector as having delivered data now."""
    try:
        source = await _resolve_source(session, raw)
        if source is None:
            return

        now = datetime.now(UTC)
        source.last_event_at = now
        source.last_seen = now
        source.health_status = "active"
        source.is_active = True

        # وصول سجل حقيقي أقوى دليل اتصال من فتح منفذ TCP. إذا كان المصدر
        # ما زال unverified/failed (خصوصاً UDP الذي لا يعطي تأكيداً)، نرقّيه
        # إلى verified لأن البيانات نفسها أثبتت أن المسار يعمل.
        if source.status in {"unverified", "failed"}:
            source.status = "verified"
            source.configuration_status = "validated"
            logger.info(
                "log_source_verified_by_real_event",
                source_id=str(source.id),
                source_name=source.name,
            )

        if source.collector_id is not None:
            collector = await session.get(Collector, source.collector_id)
            if collector is not None:
                collector.last_heartbeat = now
                collector.status = "active"

        await session.commit()
        logger.debug(
            "log_source_touched",
            source_id=str(source.id),
            source_name=source.name,
        )
    except Exception as exc:
        await session.rollback()
        logger.warning("log_source_health_update_failed", error=str(exc))


async def backfill_source_health(
    session: AsyncSession,
    *,
    commit: bool = True,
) -> dict[str, int]:
    """Derive source health from already-stored events.

    ``last_event_at`` was previously only written by new ingestions. Sources
    whose events pre-date that feature looked like they had never delivered
    anything. This resolves each source to its asset's hostnames/IPs and the
    configured endpoint, then takes the newest matching event timestamp. It
    never marks a source active because another device in the same family
    produced an event.
    """
    sources = list(
        (
            await session.execute(
                select(LogSource).where(LogSource.deleted_at.is_(None))
            )
        )
        .scalars()
        .all()
    )
    if not sources:
        return {"sources_updated": 0}

    identifier_rows = list(
        (await session.execute(select(AssetIdentifier))).scalars().all()
    )
    assets = {
        asset.id: asset
        for asset in (await session.execute(select(Asset))).scalars().all()
    }
    hosts_by_asset: dict[UUID, set[str]] = {}
    ips_by_asset: dict[UUID, set[str]] = {}
    for row in identifier_rows:
        if row.identifier_type in {"hostname", "fqdn"}:
            key = _norm(row.value)
            if key:
                hosts_by_asset.setdefault(row.asset_id, set()).add(key)
        elif row.identifier_type == "ip":
            ips_by_asset.setdefault(row.asset_id, set()).add(row.value)
    for asset_id, asset in assets.items():
        for value in (asset.name, asset.fqdn):
            key = _norm(value)
            if key:
                hosts_by_asset.setdefault(asset_id, set()).add(key)

    now = datetime.now(UTC)
    updated = 0
    for source in sources:
        conditions: list[Any] = []
        if source.asset_id is not None:
            hosts = hosts_by_asset.get(source.asset_id)
            ips = ips_by_asset.get(source.asset_id)
            if hosts:
                conditions.append(
                    func.lower(func.rtrim(NormalizedEvent.hostname, ".")).in_(
                        sorted(hosts)
                    )
                )
            if ips:
                conditions.append(NormalizedEvent.source_ip.in_(sorted(ips)))
        endpoint = _norm(source.endpoint)
        if endpoint:
            conditions.append(
                func.lower(func.rtrim(NormalizedEvent.hostname, ".")) == endpoint
            )
            conditions.append(NormalizedEvent.source_ip == endpoint)
        if not conditions:
            continue

        latest = await session.scalar(
            select(func.max(NormalizedEvent.event_timestamp)).where(
                or_(*conditions)
            )
        )
        if latest is None:
            continue
        source.last_event_at = latest
        source.last_seen = latest
        source.health_status = (
            "active"
            if now - latest <= timedelta(minutes=30)
            else "silent"
        )
        if not source.enabled:
            source.health_status = "offline"
        if source.collector_id is not None:
            collector = await session.get(Collector, source.collector_id)
            if collector is not None:
                collector.last_heartbeat = latest
                collector.status = "active" if source.health_status == "active" else "silent"
        updated += 1

    if commit:
        await session.commit()
    else:
        await session.flush()
    if updated:
        logger.info("source_health_backfilled", sources=updated)
    return {"sources_updated": updated}
