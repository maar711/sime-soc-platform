"""خدمة الأصول."""
from __future__ import annotations

import csv
import io
import ipaddress
import re
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit
from app.core.constants import (
    AlertStatus,
    AssetIdentifierType,
    AuditAction,
    DiscoverySource,
)
from app.core.dependencies import Principal
from app.core.exceptions import ConflictError, NotFoundError, ValidationFailedError
from app.db.models import AlertState, AssetIdentifier, NormalizedEvent
from app.db.models.assets import Asset
from app.modules.assets.repository import list_assets
from app.modules.assets.schemas import (
    AssetCreate,
    AssetImportRequest,
    AssetImportResult,
    AssetListItem,
    AssetListResponse,
    AssetRiskResponse,
    AssetTimelineItem,
    AssetTimelineResponse,
    AssetUpdate,
)

_MAC_RE = re.compile(r"^(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")


def _clean_values(values: list[str] | None) -> list[str]:
    """يزيل الفراغات والتكرار مع الحفاظ على الترتيب."""
    if not values:
        return []
    seen: set[str] = set()
    cleaned: list[str] = []
    for value in values:
        item = str(value).strip()
        if item and item not in seen:
            seen.add(item)
            cleaned.append(item)
    return cleaned


def _normalize_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise ValidationFailedError(f"عنوان IP غير صالح: {value}") from exc


def _normalize_mac(value: str) -> str:
    if not _MAC_RE.match(value):
        raise ValidationFailedError(f"عنوان MAC غير صالح: {value}")
    return value.replace("-", ":").lower()


def _normalize_host(value: str) -> str:
    host = value.strip().lower().rstrip(".")
    if not host:
        raise ValidationFailedError("اسم المضيف لا يمكن أن يكون فارغاً")
    return host


_IDENTIFIER_RULES = {
    AssetIdentifierType.IP.value: (_normalize_ip, "ip_addresses"),
    AssetIdentifierType.MAC.value: (_normalize_mac, "mac_addresses"),
    AssetIdentifierType.HOSTNAME.value: (_normalize_host, "hostnames"),
    AssetIdentifierType.FQDN.value: (_normalize_host, "hostnames"),
}


async def _replace_identifiers(
    session: AsyncSession,
    asset_id: UUID,
    identifier_type: str,
    values: list[str] | None,
    *,
    source: str,
) -> None:
    """يستبدل مُعرّفات نوع واحد للأصل بعد التحقق من تعارضها مع أصل آخر."""
    if values is None:
        return

    normalizer, _ = _IDENTIFIER_RULES[identifier_type]
    normalized = _clean_values([normalizer(value) for value in values])

    if normalized:
        conflicts = list(
            (
                await session.execute(
                    select(AssetIdentifier).where(
                        AssetIdentifier.identifier_type == identifier_type,
                        AssetIdentifier.value.in_(normalized),
                        AssetIdentifier.asset_id != asset_id,
                    )
                )
            )
            .scalars()
            .all()
        )
        if conflicts:
            detail = ", ".join(sorted({row.value for row in conflicts}))
            raise ConflictError(
                f"المُعرّف ({identifier_type}) مسجَّل على أصل آخر: {detail}"
            )

    await session.execute(
        delete(AssetIdentifier).where(
            AssetIdentifier.asset_id == asset_id,
            AssetIdentifier.identifier_type == identifier_type,
        )
    )
    for index, value in enumerate(normalized):
        session.add(
            AssetIdentifier(
                asset_id=asset_id,
                identifier_type=identifier_type,
                value=value,
                is_primary=index == 0,
                source=source,
            )
        )
    await session.flush()


async def sync_asset_identifiers(
    session: AsyncSession,
    asset_id: UUID,
    *,
    ip_addresses: list[str] | None = None,
    mac_addresses: list[str] | None = None,
    hostnames: list[str] | None = None,
    fqdn: str | list[str] | None = None,
    source: str = DiscoverySource.MANUAL.value,
) -> None:
    """يزامن عناوين الأصل (IP/MAC/Hostname/FQDN) مع جدول المُعرّفات.

    القيمة `None` تعني «لا تمسّ هذا النوع»، والقائمة الفارغة تعني «احذف كل
    مُعرّفات هذا النوع». هذا الفرق ضروري حتى يستطيع تحديث جزئي تعديل IP فقط
    دون محو أسماء المضيفين المسجّلة.
    """
    await _replace_identifiers(
        session, asset_id, AssetIdentifierType.IP.value, ip_addresses, source=source
    )
    await _replace_identifiers(
        session, asset_id, AssetIdentifierType.MAC.value, mac_addresses, source=source
    )
    await _replace_identifiers(
        session, asset_id, AssetIdentifierType.HOSTNAME.value, hostnames, source=source
    )
    if fqdn is not None:
        fqdn_values = [fqdn] if isinstance(fqdn, str) else fqdn
        await _replace_identifiers(
            session, asset_id, AssetIdentifierType.FQDN.value, fqdn_values, source=source
        )


def _identifier_groups(
    rows: list[AssetIdentifier],
) -> dict[UUID, dict[str, list[str]]]:
    grouped: dict[UUID, dict[str, list[str]]] = {}
    for row in rows:
        grouped.setdefault(row.asset_id, {}).setdefault(row.identifier_type, []).append(
            row.value
        )
    return grouped


def _asset_item(
    asset: Asset, identifiers: dict[str, list[str]] | None = None
) -> AssetListItem:
    values = identifiers or {}
    return AssetListItem.model_validate(asset).model_copy(
        update={
            "ip_addresses": values.get(AssetIdentifierType.IP.value, []),
            "mac_addresses": values.get(AssetIdentifierType.MAC.value, []),
            "hostnames": values.get(AssetIdentifierType.HOSTNAME.value, []),
        }
    )


async def _items_with_identifiers(
    session: AsyncSession, assets: list[Asset]
) -> list[AssetListItem]:
    if not assets:
        return []
    rows = list(
        (
            await session.execute(
                select(AssetIdentifier).where(
                    AssetIdentifier.asset_id.in_([asset.id for asset in assets])
                )
            )
        )
        .scalars()
        .all()
    )
    grouped = _identifier_groups(rows)
    return [_asset_item(asset, grouped.get(asset.id)) for asset in assets]


async def get_asset_item_service(
    session: AsyncSession, asset_id: UUID
) -> AssetListItem:
    asset = (
        await session.execute(
            select(Asset).where(Asset.id == asset_id, Asset.deleted_at.is_(None))
        )
    ).scalar_one_or_none()
    if asset is None:
        raise NotFoundError("الأصل غير موجود")
    items = await _items_with_identifiers(session, [asset])
    return items[0]



async def list_assets_service(
    session: AsyncSession,
    *,
    search: str | None = None,
    asset_type: str | None = None,
    status: str | None = None,
    environment: str | None = None,
    page: int = 1,
    page_size: int = 50,
) -> AssetListResponse:
    """خدمة جلب قائمة الأصول."""
    items, total = await list_assets(
        session,
        search=search,
        asset_type=asset_type,
        status=status,
        environment=environment,
        page=page,
        page_size=page_size,
    )
    return AssetListResponse(
        items=await _items_with_identifiers(session, items),
        total=total,
    )


async def create_asset_service(
    session: AsyncSession,
    payload: AssetCreate,
    principal: Principal,
) -> Asset:
    existing = await session.execute(
        select(Asset.id).where(
            Asset.name == payload.name,
            Asset.deleted_at.is_(None),
        )
    )
    if existing.scalar_one_or_none() is not None:
        raise ConflictError("يوجد أصل نشط بهذا الاسم")

    asset = Asset(
        name=payload.name,
        display_name=payload.display_name,
        fqdn=payload.fqdn,
        asset_type=payload.asset_type,
        subtype=payload.subtype,
        criticality=payload.criticality,
        exposure=payload.exposure,
        environment=payload.environment,
        status=payload.status,
        discovery_source=DiscoverySource.MANUAL,
        owner_name=payload.owner_name,
        owner_email=payload.owner_email,
        department=payload.department,
        business_unit=payload.business_unit,
        site=payload.site,
        rack=payload.rack,
        room=payload.room,
        network_zone=payload.network_zone,
        vlan=payload.vlan,
        network_segment=payload.network_segment,
        tags=payload.tags,
        created_by=principal.user_id,
        updated_by=principal.user_id,
    )
    session.add(asset)
    await session.flush()
    await sync_asset_identifiers(
        session,
        asset.id,
        ip_addresses=payload.ip_addresses,
        mac_addresses=payload.mac_addresses,
        hostnames=payload.hostnames,
        fqdn=[payload.fqdn] if payload.fqdn else [],
    )
    await record_audit(
        session,
        action=AuditAction.CREATE,
        resource_type="asset",
        resource_id=asset.id,
        actor=principal,
        after={
            "name": asset.name,
            "asset_type": asset.asset_type,
            "status": asset.status,
            "ip_addresses": payload.ip_addresses,
            "hostnames": payload.hostnames,
            "site": asset.site,
            "rack": asset.rack,
            "room": asset.room,
        },
    )
    await session.commit()
    return asset


async def update_asset_service(
    session: AsyncSession,
    asset_id: UUID,
    payload: AssetUpdate,
    principal: Principal,
) -> Asset:
    result = await session.execute(
        select(Asset).where(Asset.id == asset_id, Asset.deleted_at.is_(None))
    )
    asset = result.scalar_one_or_none()
    if asset is None:
        raise NotFoundError("الأصل غير موجود")

    before = {
        "display_name": asset.display_name,
        "fqdn": asset.fqdn,
        "asset_type": asset.asset_type,
        "subtype": asset.subtype,
        "criticality": asset.criticality,
        "status": asset.status,
        "tags": asset.tags,
        "site": asset.site,
        "rack": asset.rack,
        "room": asset.room,
        "network_zone": asset.network_zone,
        "vlan": asset.vlan,
        "network_segment": asset.network_segment,
    }
    data = payload.model_dump(exclude_unset=True)
    ip_addresses = data.pop("ip_addresses", None)
    mac_addresses = data.pop("mac_addresses", None)
    hostnames = data.pop("hostnames", None)
    for field, value in data.items():
        setattr(asset, field, value)
    asset.updated_by = principal.user_id
    await session.flush()
    await sync_asset_identifiers(
        session,
        asset.id,
        ip_addresses=ip_addresses,
        mac_addresses=mac_addresses,
        hostnames=hostnames,
        fqdn=(
            ([data["fqdn"]] if data["fqdn"] else [])
            if "fqdn" in data
            else None
        ),
    )
    await record_audit(
        session,
        action=AuditAction.UPDATE,
        resource_type="asset",
        resource_id=asset.id,
        actor=principal,
        before=before,
        after=payload.model_dump(exclude_unset=True),
    )
    await session.commit()
    return asset


async def delete_asset_service(
    session: AsyncSession,
    asset_id: UUID,
    principal: Principal,
) -> bool:
    result = await session.execute(
        select(Asset).where(Asset.id == asset_id, Asset.deleted_at.is_(None))
    )
    asset = result.scalar_one_or_none()
    if asset is None:
        raise NotFoundError("الأصل غير موجود")
    asset.deleted_at = datetime.now(UTC)
    asset.deleted_by = principal.user_id
    await record_audit(
        session,
        action=AuditAction.DELETE,
        resource_type="asset",
        resource_id=asset.id,
        actor=principal,
        before={"name": asset.name},
        after={"deleted": True},
    )
    await session.commit()
    return True


# ─── Timeline + Risk + Import — المهام 63/67/68 ────────────────────
async def get_asset_timeline_service(
    session: AsyncSession,
    asset_id: UUID,
    *,
    limit: int = 50,
) -> AssetTimelineResponse:
    """أحداث وتنبيهات الأصل مرتبة زمنياً."""
    asset = (
        await session.execute(
            select(Asset).where(Asset.id == asset_id, Asset.deleted_at.is_(None))
        )
    ).scalar_one_or_none()
    if asset is None:
        raise NotFoundError("الأصل غير موجود")

    events = list(
        (
            await session.execute(
                select(NormalizedEvent)
                .where(NormalizedEvent.asset_id == str(asset_id))
                .order_by(NormalizedEvent.event_timestamp.desc())
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )
    alerts = list(
        (
            await session.execute(
                select(AlertState)
                .where(AlertState.asset_id == asset_id)
                .order_by(AlertState.first_seen.desc())
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )
    items: list[AssetTimelineItem] = []
    for event in events:
        payload = event.payload or {}
        items.append(
            AssetTimelineItem(
                kind="event",
                item_id=event.event_id,
                timestamp=event.event_timestamp,
                title=event.event_action or event.event_category or event.source_type,
                severity=event.severity_label or str(event.severity),
                summary=(payload.get("message") or event.raw_message or "")[:300],
            )
        )
    for alert in alerts:
        items.append(
            AssetTimelineItem(
                kind="alert",
                item_id=alert.alert_id,
                timestamp=alert.first_seen,
                title=alert.title,
                severity=alert.severity,
                summary=alert.description,
            )
        )
    items.sort(key=lambda item: item.timestamp, reverse=True)
    selected = items[:limit]
    return AssetTimelineResponse(asset_id=asset_id, items=selected, total=len(items))


async def get_asset_risk_service(
    session: AsyncSession,
    asset_id: UUID,
) -> AssetRiskResponse:
    """درجة خطر الأصل محسوبة من التنبيهات المفتوحة."""
    asset = (
        await session.execute(
            select(Asset).where(Asset.id == asset_id, Asset.deleted_at.is_(None))
        )
    ).scalar_one_or_none()
    if asset is None:
        raise NotFoundError("الأصل غير موجود")

    rows = list(
        (
            await session.execute(
                select(AlertState).where(
                    AlertState.asset_id == asset_id,
                    AlertState.status != AlertStatus.CLOSED.value,
                )
            )
        )
        .scalars()
        .all()
    )
    by_severity: dict[str, int] = {}
    raw_score = 0
    for alert in rows:
        key = str(alert.severity or "unknown").lower()
        by_severity[key] = by_severity.get(key, 0) + 1
        raw_score += int(alert.risk_score or alert.severity_score or 0)
    score = min(100, raw_score)
    if score >= 80:
        level = "critical"
    elif score >= 60:
        level = "high"
    elif score >= 30:
        level = "medium"
    else:
        level = "low"
    return AssetRiskResponse(
        asset_id=asset_id,
        open_alerts=len(rows),
        risk_score=score,
        level=level,
        by_severity=by_severity,
    )


def _parse_import_items(payload: AssetImportRequest) -> list[dict[str, Any]]:
    if payload.items:
        return [item.model_dump() for item in payload.items]
    if not payload.content:
        return []
    if payload.format.lower() != "csv":
        raise NotFoundError("صيغة الاستيراد غير مدعومة — استخدم json أو csv")
    reader = csv.DictReader(io.StringIO(payload.content))
    rows: list[dict[str, Any]] = []
    for row in reader:
        cleaned = {key: (value.strip() if isinstance(value, str) else value) for key, value in row.items()}
        if cleaned.get("criticality"):
            try:
                cleaned["criticality"] = int(cleaned["criticality"])
            except (TypeError, ValueError):
                cleaned["criticality"] = 3
        if cleaned.get("tags"):
            cleaned["tags"] = [tag.strip() for tag in str(cleaned["tags"]).replace(";", ",").split(",") if tag.strip()]
        for key in ("ip_addresses", "mac_addresses", "hostnames"):
            if cleaned.get(key):
                cleaned[key] = [
                    item.strip()
                    for item in str(cleaned[key]).replace(";", ",").split(",")
                    if item.strip()
                ]
        rows.append(cleaned)
    return rows


async def import_assets_service(
    session: AsyncSession,
    payload: AssetImportRequest,
    principal: Principal,
) -> AssetImportResult:
    """استيراد أصول من JSON أو CSV مع تقرير أخطاء لكل صف."""
    rows = _parse_import_items(payload)
    created = 0
    duplicates = 0
    failed = 0
    errors: list[dict[str, Any]] = []

    for index, row in enumerate(rows, start=1):
        try:
            item = AssetCreate.model_validate(row)
        except Exception as exc:
            failed += 1
            errors.append({"row": index, "status": "failed", "error": str(exc)[:300]})
            continue

        existing = (
            await session.execute(
                select(Asset.id).where(Asset.name == item.name, Asset.deleted_at.is_(None))
            )
        ).scalar_one_or_none()
        if existing is not None:
            duplicates += 1
            errors.append({"row": index, "status": "duplicate", "name": item.name})
            continue

        if payload.dry_run:
            created += 1
            continue

        try:
            await create_asset_service(session, item, principal)
            created += 1
        except ConflictError:
            duplicates += 1
            errors.append({"row": index, "status": "duplicate", "name": item.name})
        except Exception as exc:
            failed += 1
            errors.append({"row": index, "status": "failed", "name": item.name, "error": str(exc)[:300]})

    return AssetImportResult(
        total=len(rows),
        created=created,
        duplicates=duplicates,
        failed=failed,
        dry_run=payload.dry_run,
        errors=errors,
    )
