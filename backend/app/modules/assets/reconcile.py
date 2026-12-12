"""Reconcile the asset inventory with the identifiers events actually use.

The inventory is only useful if an event can be resolved to an asset. The
canonical bridge is ``asset_identifiers``. Older rows were created through
paths that wrote ``assets.name``/``fqdn``/``display_name`` but never wrote the
identifier rows, so the enrichment layer could not link events and the
topology showed every device with zero events (or with the asset type as its
address). This module fills that gap idempotently.

It also revives an asset that an active log source still points at. A source
whose asset is soft-deleted silently stops appearing in the topology; that is
a configuration inconsistency, not a deliberate removal.

Conflicts are never resolved by last-writer-wins: an identifier already owned
by another asset is left untouched and reported. Choosing a winner is a human
decision, not a startup side effect.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urlparse
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.constants import AssetIdentifierType
from app.core.logging import get_logger
from app.db.models import (
    AlertState,
    AssetGroupMember,
    FpFeedback,
    NormalizedEvent,
)
from app.db.models.assets import Asset, AssetIdentifier
from app.db.models.sources import Collector, LogSource

logger = get_logger(__name__)

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


@dataclass
class ReconcileReport:
    revived_assets: int = 0
    identifiers_created: int = 0
    conflicts: list[dict[str, str]] = field(default_factory=list)

    @property
    def total_writes(self) -> int:
        return self.revived_assets + self.identifiers_created

    def as_dict(self) -> dict[str, object]:
        return {
            "revived_assets": self.revived_assets,
            "identifiers_created": self.identifiers_created,
            "conflicts": self.conflicts,
        }


def _as_ip(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def _as_host(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lower().rstrip(".")
    if not cleaned or _as_ip(cleaned):
        return None
    return cleaned


def _ips_in(value: object) -> list[str]:
    if not isinstance(value, str):
        return []
    found: list[str] = []
    for candidate in _IP_RE.findall(value):
        normalized = _as_ip(candidate)
        if normalized:
            found.append(normalized)
    return found


def _endpoint_host(value: object) -> str | None:
    """Extract a host from an endpoint that may be a URL, host:port, or bare host."""
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    if "://" in raw:
        return urlparse(raw).hostname
    if raw.count(":") == 1:
        host, _, port = raw.partition(":")
        if port.isdigit():
            return host
    return raw


async def _link_sources_to_collectors(session: AsyncSession) -> int:
    """Link configured log sources to the collector that delivers them.

    A source row often exists without ``collector_id`` even though a matching
    collector (same endpoint or same device name) is registered. Without the
    link, the collector host is never considered as an asset identifier and
    events from that host stay unregistered.
    """
    sources = list(
        (
            await session.execute(
                select(LogSource).where(
                    LogSource.deleted_at.is_(None),
                    LogSource.collector_id.is_(None),
                )
            )
        )
        .scalars()
        .all()
    )
    if not sources:
        return 0
    collectors = list((await session.execute(select(Collector))).scalars().all())
    if not collectors:
        return 0

    linked = {
        source.collector_id
        for source in (
            await session.execute(
                select(LogSource).where(
                    LogSource.deleted_at.is_(None),
                    LogSource.collector_id.is_not(None),
                )
            )
        )
        .scalars()
        .all()
    }
    linked_count = 0
    for source in sources:
        endpoint = _endpoint_host(source.endpoint)
        match = None
        if endpoint:
            match = next(
                (
                    collector
                    for collector in collectors
                    if (_endpoint_host(collector.host) or "").casefold()
                    == endpoint.casefold()
                ),
                None,
            )
        if match is None:
            source_tokens = set(re.findall(r"[a-z0-9]+", source.name.casefold())) - {
                "collector"
            }
            best: Collector | None = None
            best_overlap = 1
            for collector in collectors:
                if collector.id in linked:
                    continue
                collector_tokens = set(
                    re.findall(r"[a-z0-9]+", collector.name.casefold())
                ) - {"collector"}
                overlap = len(source_tokens & collector_tokens)
                if overlap > best_overlap:
                    best = collector
                    best_overlap = overlap
            match = best
        if match is None:
            continue
        source.collector_id = match.id
        linked.add(match.id)
        linked_count += 1
        logger.info(
            "log_source_linked_to_collector",
            source=source.name,
            collector=match.name,
        )
    if linked_count:
        await session.flush()
    return linked_count


async def revive_assets_referenced_by_active_sources(
    session: AsyncSession,
) -> int:
    """Undo a soft delete that would hide an asset still used by a live source."""
    rows = (
        await session.execute(
            select(Asset)
            .join(LogSource, LogSource.asset_id == Asset.id)
            .where(
                LogSource.deleted_at.is_(None),
                LogSource.enabled.is_(True),
                Asset.deleted_at.is_not(None),
            )
            .distinct()
        )
    ).scalars().all()
    revived = 0
    for asset in rows:
        asset.deleted_at = None
        if asset.status in {"retired", "inactive"}:
            asset.status = "unknown"
        revived += 1
        logger.warning(
            "asset_revived_for_active_source",
            asset_id=str(asset.id),
            asset_name=asset.name,
        )
    return revived


def _claims_for_asset(
    asset: Asset,
    *,
    operational_hosts: list[str],
) -> list[tuple[int, str, str]]:
    """Return ``(priority, identifier_type, value)`` for one asset.

    Lower priority wins when two assets claim the same value. Operational
    claims (a collector host or a log-source endpoint) win because they are an
    explicit configuration link to the device; an IP parsed from a human
    display name is weaker evidence.
    """
    claims: list[tuple[int, str, str]] = []

    def add(priority: int, kind: str, value: str | None) -> None:
        if value is not None:
            claims.append((priority, kind, value))

    for value in _ips_in(asset.name):
        add(2, AssetIdentifierType.IP.value, value)
    for value in _ips_in(asset.fqdn):
        add(2, AssetIdentifierType.IP.value, value)
    for value in _ips_in(asset.display_name):
        add(2, AssetIdentifierType.IP.value, value)

    name = _as_host(asset.name)
    add(1, AssetIdentifierType.HOSTNAME.value, name)

    fqdn = _as_host(asset.fqdn)
    add(1, AssetIdentifierType.FQDN.value, fqdn)
    add(2, AssetIdentifierType.HOSTNAME.value, fqdn)

    for host in operational_hosts:
        ip = _as_ip(host)
        if ip:
            add(0, AssetIdentifierType.IP.value, ip)
        else:
            add(0, AssetIdentifierType.HOSTNAME.value, _as_host(host))

    return claims


async def reconcile_asset_identifiers(
    session: AsyncSession,
    *,
    commit: bool = True,
) -> ReconcileReport:
    """Create missing identifiers so every registered asset is addressable."""
    report = ReconcileReport()
    report.revived_assets = await revive_assets_referenced_by_active_sources(session)
    await _link_sources_to_collectors(session)
    await session.flush()

    assets = list(
        (
            await session.execute(
                select(Asset).where(Asset.deleted_at.is_(None))
            )
        )
        .scalars()
        .all()
    )
    if not assets:
        if commit:
            await session.commit()
        return report

    sources = list(
        (
            await session.execute(
                select(LogSource).where(
                    LogSource.deleted_at.is_(None),
                    LogSource.enabled.is_(True),
                    LogSource.asset_id.is_not(None),
                )
            )
        )
        .scalars()
        .all()
    )
    collectors = {
        collector.id: collector
        for collector in (
            await session.execute(select(Collector))
        ).scalars().all()
    }

    operational_hosts_by_asset: dict[UUID, list[str]] = {}
    for source in sources:
        if source.asset_id is None:
            continue
        hosts: list[str] = []
        if source.collector_id is not None:
            collector = collectors.get(source.collector_id)
            if collector and collector.host:
                hosts.append(collector.host)
        if source.endpoint:
            endpoint_host = _endpoint_host(source.endpoint)
            if endpoint_host:
                hosts.append(endpoint_host)
        if source.host:
            hosts.append(source.host)
        if hosts:
            operational_hosts_by_asset.setdefault(source.asset_id, []).extend(hosts)

    asset_by_id = {asset.id: asset for asset in assets}
    claims: dict[tuple[str, str], list[tuple[int, UUID]]] = {}
    for asset in assets:
        for priority, kind, value in _claims_for_asset(
            asset, operational_hosts=operational_hosts_by_asset.get(asset.id, [])
        ):
            claims.setdefault((kind, value), []).append((priority, asset.id))

    existing_rows = list(
        (await session.execute(select(AssetIdentifier))).scalars().all()
    )
    existing: dict[tuple[str, str], UUID] = {
        (row.identifier_type, row.value): row.asset_id for row in existing_rows
    }
    primary_types: dict[UUID, set[str]] = {}
    for row in existing_rows:
        if row.is_primary:
            primary_types.setdefault(row.asset_id, set()).add(row.identifier_type)

    for (kind, value), candidates in sorted(claims.items()):
        _chosen_priority, chosen_asset_id = min(
            candidates,
            key=lambda item: (item[0], asset_by_id[item[1]].created_at),
        )
        owner = existing.get((kind, value))
        if owner is not None:
            if owner != chosen_asset_id:
                report.conflicts.append(
                    {
                        "identifier_type": kind,
                        "value": value,
                        "kept_by": str(owner),
                        "not_assigned_to": str(chosen_asset_id),
                        "reason": "already owned by another asset",
                    }
                )
            continue

        is_primary = kind not in primary_types.setdefault(chosen_asset_id, set())
        session.add(
            AssetIdentifier(
                asset_id=chosen_asset_id,
                identifier_type=kind,
                value=value,
                is_primary=is_primary,
                source="reconcile",
            )
        )
        existing[(kind, value)] = chosen_asset_id
        if is_primary:
            primary_types[chosen_asset_id].add(kind)
        report.identifiers_created += 1

    if commit:
        await session.commit()
    else:
        await session.flush()

    if report.total_writes or report.conflicts:
        logger.info(
            "asset_identifiers_reconciled",
            revived_assets=report.revived_assets,
            identifiers_created=report.identifiers_created,
            conflicts=len(report.conflicts),
        )
    return report


@dataclass
class MergeReport:
    merged: list[dict[str, str]] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        return {"merged": self.merged, "merged_count": len(self.merged)}


async def _operational_hosts_by_asset(
    session: AsyncSession, assets: list[Asset]
) -> dict[UUID, list[str]]:
    sources = list(
        (
            await session.execute(
                select(LogSource).where(
                    LogSource.deleted_at.is_(None),
                    LogSource.enabled.is_(True),
                    LogSource.asset_id.is_not(None),
                )
            )
        )
        .scalars()
        .all()
    )
    collectors = {
        collector.id: collector
        for collector in (await session.execute(select(Collector))).scalars().all()
    }
    result: dict[UUID, list[str]] = {}
    for source in sources:
        if source.asset_id is None:
            continue
        hosts: list[str] = []
        if source.collector_id is not None:
            collector = collectors.get(source.collector_id)
            if collector and collector.host:
                hosts.append(collector.host)
        endpoint_host = _endpoint_host(source.endpoint)
        if endpoint_host:
            hosts.append(endpoint_host)
        if source.host:
            hosts.append(source.host)
        if hosts:
            result.setdefault(source.asset_id, []).extend(hosts)
    return result


async def merge_duplicate_assets(
    session: AsyncSession,
    *,
    commit: bool = True,
) -> MergeReport:
    """Merge active assets that claim the same IP/hostname.

    Duplicate inventory rows split an event history across two nodes and make
    the map disagree with itself. A group is merged only when its members
    share a concrete IP or hostname claim, never by name similarity. The row
    with the richest inventory metadata (and an explicit IP in its display
    name, and a live source link) becomes canonical; the others are soft
    deleted and all operational references are re-pointed to it.
    """
    report = MergeReport()
    await _link_sources_to_collectors(session)
    assets = list(
        (await session.execute(select(Asset).where(Asset.deleted_at.is_(None))))
        .scalars()
        .all()
    )
    if len(assets) < 2:
        if commit:
            await session.commit()
        return report

    asset_by_id = {asset.id: asset for asset in assets}
    active_ids = set(asset_by_id)
    operational = await _operational_hosts_by_asset(session, assets)

    claims: dict[tuple[str, str], set[UUID]] = {}
    for asset in assets:
        for _, kind, value in _claims_for_asset(
            asset, operational_hosts=operational.get(asset.id, [])
        ):
            claims.setdefault((kind, value), set()).add(asset.id)

    existing = list((await session.execute(select(AssetIdentifier))).scalars().all())
    for row in existing:
        if row.asset_id in active_ids:
            claims.setdefault((row.identifier_type, row.value), set()).add(
                row.asset_id
            )

    parent: dict[UUID, UUID] = {asset.id: asset.id for asset in assets}

    def find(value: UUID) -> UUID:
        while parent[value] != value:
            parent[value] = parent[parent[value]]
            value = parent[value]
        return value

    def union(left: UUID, right: UUID) -> None:
        left_root, right_root = find(left), find(right)
        if left_root != right_root:
            parent[right_root] = left_root

    for group_owners in claims.values():
        visible = [asset_id for asset_id in group_owners if asset_id in active_ids]
        for other in visible[1:]:
            union(visible[0], other)

    groups: dict[UUID, set[UUID]] = {}
    for asset_id in active_ids:
        groups.setdefault(find(asset_id), set()).add(asset_id)

    linked_assets = set(operational)
    primary_types: dict[UUID, set[str]] = {}
    owners: dict[tuple[str, str], UUID] = {
        (row.identifier_type, row.value): row.asset_id
        for row in existing
        if row.asset_id in active_ids
    }
    for row in existing:
        if row.is_primary and row.asset_id in active_ids:
            primary_types.setdefault(row.asset_id, set()).add(row.identifier_type)

    def score(asset: Asset) -> tuple[int, int, float]:
        metadata = sum(
            value is not None
            for value in (
                asset.fqdn,
                asset.display_name,
                asset.subtype,
                asset.site,
                asset.room,
                asset.rack,
                asset.network_zone,
                asset.vlan,
            )
        )
        display_ip = 1 if _ips_in(asset.display_name) else 0
        source_link = 1 if asset.id in linked_assets else 0
        return (
            metadata + 2 * display_ip + 3 * source_link,
            asset.criticality,
            -asset.created_at.timestamp(),
        )

    for group in groups.values():
        if len(group) < 2:
            continue
        canonical_id = max(group, key=lambda asset_id: score(asset_by_id[asset_id]))
        canonical = asset_by_id[canonical_id]
        for duplicate_id in sorted(group - {canonical_id}):
            duplicate = asset_by_id[duplicate_id]
            if duplicate.deleted_at is not None:
                continue

            for identifier in [row for row in existing if row.asset_id == duplicate_id]:
                key = (identifier.identifier_type, identifier.value)
                owner = owners.get(key)
                if owner is None or owner == duplicate_id:
                    identifier.asset_id = canonical_id
                    if identifier.is_primary:
                        if identifier.identifier_type in primary_types.get(
                            canonical_id, set()
                        ):
                            identifier.is_primary = False
                        else:
                            primary_types.setdefault(canonical_id, set()).add(
                                identifier.identifier_type
                            )
                    owners[key] = canonical_id
                else:
                    await session.delete(identifier)

            for kind, alias_value in (
                (AssetIdentifierType.HOSTNAME.value, _as_host(duplicate.name)),
                (AssetIdentifierType.FQDN.value, _as_host(duplicate.fqdn)),
                (AssetIdentifierType.HOSTNAME.value, _as_host(duplicate.fqdn)),
            ):
                if alias_value is None:
                    continue
                key = (kind, alias_value)
                if key in owners:
                    continue
                session.add(
                    AssetIdentifier(
                        asset_id=canonical_id,
                        identifier_type=kind,
                        value=alias_value,
                        is_primary=kind not in primary_types.get(canonical_id, set()),
                        source="merge",
                    )
                )
                owners[key] = canonical_id
                if kind not in primary_types.get(canonical_id, set()):
                    primary_types.setdefault(canonical_id, set()).add(kind)

            await session.execute(
                update(LogSource)
                .where(LogSource.asset_id == duplicate_id)
                .values(asset_id=canonical_id)
            )
            await session.execute(
                update(AlertState)
                .where(AlertState.asset_id == duplicate_id)
                .values(asset_id=canonical_id)
            )
            await session.execute(
                update(FpFeedback)
                .where(FpFeedback.asset_id == duplicate_id)
                .values(asset_id=canonical_id)
            )
            await session.execute(
                update(NormalizedEvent)
                .where(NormalizedEvent.asset_id == str(duplicate_id))
                .values(asset_id=str(canonical_id))
            )
            membership = list(
                (
                    await session.execute(
                        select(AssetGroupMember).where(
                            AssetGroupMember.asset_id == duplicate_id
                        )
                    )
                )
                .scalars()
                .all()
            )
            for member in membership:
                await session.execute(
                    pg_insert(AssetGroupMember)
                    .values(
                        asset_group_id=member.asset_group_id,
                        asset_id=canonical_id,
                    )
                    .on_conflict_do_nothing()
                )
                await session.delete(member)

            duplicate.deleted_at = datetime.now(UTC)
            duplicate.status = "retired"
            report.merged.append(
                {
                    "canonical_id": str(canonical_id),
                    "canonical_name": canonical.name,
                    "merged_id": str(duplicate_id),
                    "merged_name": duplicate.name,
                }
            )

    if commit:
        await session.commit()
    else:
        await session.flush()

    if report.merged:
        logger.warning(
            "duplicate_assets_merged",
            count=len(report.merged),
            pairs=report.merged,
        )
    return report


async def backfill_event_asset_links(
    session: AsyncSession,
    *,
    commit: bool = True,
) -> dict[str, int]:
    """Link already-stored events and alerts to the reconciled inventory.

    New events are linked during enrichment. Events written before the
    identifier backfill have ``asset_id = NULL``; the topology can infer them
    by hostname, but the alert list and per-asset queries cannot. This joins
    them once so every surface reports the same asset.
    """
    from sqlalchemy import func

    rows = list(
        (
            await session.execute(
                select(AssetIdentifier).where(
                    AssetIdentifier.identifier_type.in_(
                        [
                            AssetIdentifierType.HOSTNAME.value,
                            AssetIdentifierType.FQDN.value,
                        ]
                    )
                )
            )
        )
        .scalars()
        .all()
    )
    mapping: dict[str, str] = {}
    for row in rows:
        key = _as_host(row.value)
        if key:
            mapping[key] = str(row.asset_id)

    events_updated = 0
    for hostname, asset_id in mapping.items():
        result = await session.execute(
            update(NormalizedEvent)
            .where(
                NormalizedEvent.asset_id.is_(None),
                func.lower(func.rtrim(NormalizedEvent.hostname, ".")) == hostname,
            )
            .values(asset_id=asset_id)
        )
        events_updated += int(getattr(result, "rowcount", 0) or 0)

    alerts = list(
        (
            await session.execute(
                select(AlertState).where(AlertState.asset_id.is_(None))
            )
        )
        .scalars()
        .all()
    )
    alerts_updated = 0
    for alert in alerts:
        event_asset = await session.scalar(
            select(NormalizedEvent.asset_id).where(
                NormalizedEvent.event_id == alert.event_id
            )
        )
        if not event_asset:
            continue
        try:
            alert.asset_id = UUID(str(event_asset))
        except (ValueError, TypeError):
            continue
        alerts_updated += 1

    if commit:
        await session.commit()
    else:
        await session.flush()
    if events_updated or alerts_updated:
        logger.info(
            "event_asset_links_backfilled",
            events=events_updated,
            alerts=alerts_updated,
        )
    return {"events_updated": events_updated, "alerts_updated": alerts_updated}
