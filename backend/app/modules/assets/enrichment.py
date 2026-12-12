"""إثراء الحدث الموحّد بهوية الأصل — IP/hostname ← asset_id.

الغرض: ألّا يُعرض «جهاز» في الخريطة أو يُربط تنبيه بأصل إلا إذا كان ذلك
الجهاز مسجّلاً فعلاً في مخزون الأصول. المصدر الوحيد للحقيقة هو
`asset_identifiers`، لا حقول السجل الخام.

ترتيب الأولوية مقصود: اسم المضيف (الجهاز الذي أنتج السجل) قبل عنوان IP
المصدر. في سجلات الجدار الناري وSSH يكون `source.ip` غالباً عنوان الطرف
الآخر، لا عنوان الجهاز المُبلِّغ؛ الاعتماد عليه أولاً كان ينسب الحدث إلى
الجهاز الخطأ.
"""

from __future__ import annotations

import ipaddress
from typing import Any
from uuid import UUID

from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.constants import AssetIdentifierType
from app.core.logging import get_logger
from app.db.models.assets import Asset, AssetIdentifier

logger = get_logger(__name__)


def _host_value(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lower().rstrip(".")
    return cleaned or None


def _ip_value(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def asset_candidates(event: dict[str, Any]) -> list[tuple[int, str, str]]:
    """يعيد مرشّحات (أولوية، نوع المُعرّف، القيمة) من الأكثر موثوقية للأقل.

    الأولوية الأصغر تُفحص أولاً:
      0 اسم المضيف كما بلّغ عنه الجهاز نفسه
      1 الاسم المؤهّل (FQDN)
      2 عنوان IP الخاص بالوكيل/الجهاز المُبلِّغ

    ⚠️ لا نستخدم `source.ip` لتحديد هوية الأصل. في سجلات الجدار وSSH
    وVPN يكون `source.ip` عنوان الطرف الآخر (المهاجم/العميل)، لا عنوان
    الجهاز الذي أنتج السجل. استخدامه كان ينسب الحدث إلى أصل خاطئ — وهو
    بالضبط الخطأ الذي يجعل خريطة الأجهزة ومعلومات كل IP غير صحيحة.
    """
    host = event.get("host") or {}
    agent = event.get("agent") or {}

    hostname_values = [
        _host_value(host.get("hostname")),
        _host_value(host.get("name")),
        _host_value(agent.get("name")),
    ]
    device_ips = [_ip_value(agent.get("ip"))]
    host_ip = host.get("ip")
    if isinstance(host_ip, list):
        device_ips.extend(_ip_value(item) for item in host_ip)
    else:
        device_ips.append(_ip_value(host_ip))

    candidates: list[tuple[int, str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(priority: int, identifier_type: str, value: str | None) -> None:
        if value is None:
            return
        key = (identifier_type, value)
        if key in seen:
            return
        seen.add(key)
        candidates.append((priority, identifier_type, value))

    for value in hostname_values:
        add(0, AssetIdentifierType.HOSTNAME.value, value)
        if value and "." in value:
            add(1, AssetIdentifierType.FQDN.value, value)
    for value in device_ips:
        add(2, AssetIdentifierType.IP.value, value)

    return candidates


async def _resolve_by_asset_name(
    session: AsyncSession, candidates: list[tuple[int, str, str]]
) -> Asset | None:
    """احتياطي: اسم الأصل أو FQDN المسجّل في صف الأصل نفسه.

    الأصول القديمة قد تحمل `fqdn` قبل أن تُسجَّل لها مُعرّفات صريحة. تجاهل
    هذه الحقول كان يجعل جهازاً معروفاً في المخزون «غير معروف» في الخريطة.
    """
    names = [
        value
        for _, identifier_type, value in candidates
        if identifier_type
        in {AssetIdentifierType.HOSTNAME.value, AssetIdentifierType.FQDN.value}
    ]
    if not names:
        return None
    rows = list(
        (
            await session.execute(
                select(Asset).where(
                    Asset.deleted_at.is_(None),
                    or_(
                        func.lower(Asset.name).in_(names),
                        func.lower(Asset.fqdn).in_(names),
                    ),
                )
            )
        )
        .scalars()
        .all()
    )
    if not rows:
        return None
    rows.sort(key=lambda asset: 0 if asset.name.lower() in names else 1)
    return rows[0]


async def resolve_asset_for_event(
    session: AsyncSession, event: dict[str, Any]
) -> Asset | None:
    """يبحث عن الأصل المطابق للحدث عبر مُعرّفاته المسجّلة أو اسمه/FQDN."""
    candidates = asset_candidates(event)
    if not candidates:
        return None

    priorities = {(identifier_type, value): priority for priority, identifier_type, value in candidates}
    conditions = [
        and_(
            AssetIdentifier.identifier_type == identifier_type,
            AssetIdentifier.value == value,
        )
        for _, identifier_type, value in candidates
    ]
    rows = (
        await session.execute(
            select(AssetIdentifier, Asset)
            .join(Asset, Asset.id == AssetIdentifier.asset_id)
            .where(or_(*conditions), Asset.deleted_at.is_(None))
        )
    ).all()
    if not rows:
        return await _resolve_by_asset_name(session, candidates)

    best = min(
        rows,
        key=lambda row: priorities.get(
            (row[0].identifier_type, row[0].value), len(candidates) + 1
        ),
    )
    return best[1]


def enrich_event_with_asset(event: dict[str, Any], asset: Asset) -> dict[str, Any]:
    """يكتب هوية الأصل في `soc.*` ويسجّل مرحلتي الإثراء في خط الأنابيب."""
    soc = event.setdefault("soc", {})
    soc.update(
        {
            "asset_id": str(asset.id),
            "asset_name": asset.name,
            "asset_type": asset.asset_type,
            "asset_criticality": asset.criticality,
            "asset_environment": asset.environment,
        }
    )
    if asset.fqdn:
        soc["asset_fqdn"] = asset.fqdn
    location = {
        key: getattr(asset, key)
        for key in ("site", "rack", "room")
        if getattr(asset, key)
    }
    if location:
        soc["asset_location"] = location

    pipeline = event.setdefault("pipeline", {})
    enrichments = pipeline.setdefault("enrichments", [])
    if "asset_lookup" not in enrichments:
        enrichments.append("asset_lookup")
    stages = pipeline.setdefault("stages", [])
    if "enriched" not in stages:
        stages.append("enriched")

    logger.debug(
        "event_asset_resolved",
        event_id=event.get("event_id"),
        asset_id=str(asset.id),
        asset_name=asset.name,
    )
    return event


async def enrich_event_from_db(
    session: AsyncSession, event: dict[str, Any]
) -> Asset | None:
    """اختصار: بحث ثم كتابة الهوية — يعيد الأصل إن وُجد."""
    asset = await resolve_asset_for_event(session, event)
    if asset is not None:
        enrich_event_with_asset(event, asset)
    return asset


def asset_uuid_from_event(event: dict[str, Any]) -> UUID | None:
    """يستخرج `soc.asset_id` كـUUID — يعيد None إذا كان غائباً أو مشوّهاً."""
    raw = (event.get("soc") or {}).get("asset_id")
    if not raw:
        return None
    try:
        return UUID(str(raw))
    except (ValueError, TypeError, AttributeError):
        return None
