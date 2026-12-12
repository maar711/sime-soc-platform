"""خدمة لوحة المراقبة — Phase 15."""
from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.activity import recent_api_requests
from app.core.clients import get_elasticsearch
from app.core.constants import AssetIdentifierType
from app.db.models import (
    AlertState,
    Asset,
    AssetIdentifier,
    AuditLog,
    DlqRecord,
    HandoffSubscription,
    NormalizedEvent,
    RawEvent,
)
from app.modules.dashboard.schemas import (
    AlertSummary,
    AssetStatusSummary,
    DashboardResponse,
    DataQualitySummary,
    LogSourceHealthSummary,
    RecentAlertItem,
    SeverityBucket,
    SourceBucket,
    VolumeDataPoint,
)
from app.modules.events.repository import (
    get_event_volume_over_time,
    get_events_by_severity,
    get_events_by_source,
    get_failed_auth_events,
)
from app.modules.events.service import get_recent_service


async def get_asset_status_summary(session: AsyncSession) -> AssetStatusSummary:
    """إحصائيات حالة الأصول."""
    total = (await session.execute(select(func.count(Asset.id)))).scalar() or 0
    active = (
        await session.execute(
            select(func.count(Asset.id)).where(Asset.status == "active")
        )
    ).scalar() or 0
    inactive = (
        await session.execute(
            select(func.count(Asset.id)).where(Asset.status == "inactive")
        )
    ).scalar() or 0
    unknown = (
        await session.execute(
            select(func.count(Asset.id)).where(Asset.status == "unknown")
        )
    ).scalar() or 0
    return AssetStatusSummary(total=total, active=active, inactive=inactive, unknown=unknown)


async def get_log_source_health_summary(session: AsyncSession) -> LogSourceHealthSummary:
    """إحصائيات حالة مصادر السجلات."""
    # استرجاع جميع المصادر النشطة (باستخدام repository)
    from app.db.models.sources import LogSource

    total = (await session.execute(
        select(func.count(LogSource.id)).where(LogSource.deleted_at.is_(None))
    )).scalar() or 0

    active = (await session.execute(
        select(func.count(LogSource.id)).where(
            LogSource.deleted_at.is_(None),
            LogSource.status == "active",
        )
    )).scalar() or 0

    unverified = (await session.execute(
        select(func.count(LogSource.id)).where(
            LogSource.deleted_at.is_(None),
            LogSource.status == "unverified",
        )
    )).scalar() or 0

    failed = (await session.execute(
        select(func.count(LogSource.id)).where(
            LogSource.deleted_at.is_(None),
            LogSource.status == "failed",
        )
    )).scalar() or 0

    inactive = total - active - unverified - failed
    return LogSourceHealthSummary(
        total=total, active=active, inactive=inactive, unverified=unverified, failed=failed
    )


async def get_alert_summary(session: AsyncSession) -> AlertSummary:
    """إحصائيات التنبيهات."""
    total = (await session.execute(select(func.count(AlertState.alert_id)))).scalar() or 0
    new = (await session.execute(
        select(func.count(AlertState.alert_id)).where(AlertState.status == "new")
    )).scalar() or 0
    acknowledged = (await session.execute(
        select(func.count(AlertState.alert_id)).where(AlertState.status == "acknowledged")
    )).scalar() or 0
    in_progress = (await session.execute(
        select(func.count(AlertState.alert_id)).where(AlertState.status == "in_progress")
    )).scalar() or 0
    closed = (await session.execute(
        select(func.count(AlertState.alert_id)).where(AlertState.status == "closed")
    )).scalar() or 0
    false_positive = (await session.execute(
        select(func.count(AlertState.alert_id)).where(AlertState.status == "false_positive")
    )).scalar() or 0
    return AlertSummary(
        total=total,
        new=new,
        acknowledged=acknowledged,
        in_progress=in_progress,
        closed=closed,
        false_positive=false_positive,
    )


async def get_recent_alerts(session: AsyncSession, limit: int = 10) -> list[RecentAlertItem]:
    """آخر التنبيهات."""
    result = await session.execute(
        select(AlertState)
        .order_by(AlertState.first_seen.desc())
        .limit(limit)
    )
    alerts = result.scalars().all()
    items = []
    for a in alerts:
        asset_name = None
        if a.asset_id:
            asset_result = await session.execute(
                select(Asset.name).where(Asset.id == a.asset_id)
            )
            asset_name = asset_result.scalar_one_or_none()
        items.append(RecentAlertItem(
            alert_id=a.alert_id,
            title=a.title,
            severity=a.severity,
            status=a.status,
            risk_score=a.risk_score,
            first_seen=a.first_seen,
            asset_name=asset_name,
        ))
    return items


async def get_data_quality_summary(session: AsyncSession) -> DataQualitySummary:
    """إحصائيات جودة البيانات (DLQ)."""
    total = (await session.execute(select(func.count(DlqRecord.id)))).scalar() or 0
    pending = (await session.execute(
        select(func.count(DlqRecord.id)).where(DlqRecord.resolved.is_(False))
    )).scalar() or 0
    resolved = total - pending
    return DataQualitySummary(total_dlq=total, pending=pending, resolved=resolved)


async def get_dashboard_service(
    session: AsyncSession,
    time_from: datetime | None = None,
    time_to: datetime | None = None,
    interval: str = "1h",
) -> dict:
    """لوحة المراقبة الكاملة — Phase 15.

    كل تجميعات الأحداث تمر عبر PostgreSQL (مخزن SIME الأساسي).
    """
    # اٝتراضياً: آخر 24 ساعة
    if time_from is None:
        time_from = datetime.utcnow() - timedelta(hours=24)
    if time_to is None:
        time_to = datetime.utcnow()

    es_available = get_elasticsearch() is not None  # اختياري: PG هو المخزن الوحيد دائماً

    # ── PostgreSQL aggregations (مخزن SIME الأساسي) ───────────────
    volume_raw = await get_event_volume_over_time(session, time_from, time_to, interval)
    event_volume = [
        VolumeDataPoint(b["timestamp"], b["count"]) for b in volume_raw
    ]

    severity_raw = await get_events_by_severity(session, time_from, time_to)
    events_by_severity = [
        SeverityBucket(b["severity"], b["count"]) for b in severity_raw
    ]

    source_raw = await get_events_by_source(session, time_from, time_to)
    source_counts = {row["source"]: int(row["count"]) for row in source_raw}
    # كل عائلات المصادر الثماني تظهر دائماً، حتى بصفر — غياب السجلات ليس
    # غياب العائلة، والمحلل يجب أن يرى أن DNS/DHCP/VPN مدعومة وكم وصل منها.
    source_types = list(SOURCE_LABELS)
    source_types.extend(
        source_type for source_type in source_counts if source_type not in SOURCE_LABELS
    )
    events_by_source = [
        SourceBucket(source_type, source_counts.get(source_type, 0))
        for source_type in source_types
    ]

    recent_events_raw = await get_recent_service(session, limit=10)
    recent_events = [_e.to_dict() for _e in recent_events_raw]

    failed_auth_raw = await get_failed_auth_events(session, time_from, time_to, limit=10)
    failed_auth_events = failed_auth_raw

    # ── PostgreSQL (data) ──────────────────────────────────────────
    asset_status = await get_asset_status_summary(session)
    log_source_health = await get_log_source_health_summary(session)
    alert_summary = await get_alert_summary(session)
    recent_alerts = await get_recent_alerts(session)
    data_quality = await get_data_quality_summary(session)

    topology = await get_topology_service(session, time_from, time_to)
    pipeline = await get_pipeline_service(session, time_from, time_to)
    activity = await get_activity_service(session, time_from, time_to)

    response = DashboardResponse(
        event_volume=event_volume,
        events_by_severity=events_by_severity,
        events_by_source=events_by_source,
        asset_status=asset_status,
        log_source_health=log_source_health,
        alert_summary=alert_summary,
        recent_alerts=recent_alerts,
        recent_events=recent_events,
        failed_auth_events=failed_auth_events,
        data_quality=data_quality,
        es_available=es_available,
        topology=topology,
        pipeline=pipeline,
        activity=activity,
    )
    return response.to_dict()

# ───────────────────────────────────────────────────────────────────
# الطوبولوجيا وخط الأنابيب ونشاط الـ API — بيانات حقيقية للرسوم
# ───────────────────────────────────────────────────────────────────
SOURCE_LABELS: dict[str, str] = {
    "windows": "Windows Hosts",
    "linux": "Linux Servers",
    "network_device": "Network Devices",
    "firewall": "Firewall",
    "web_server": "Web Servers",
    "application": "Applications",
    "dns": "DNS Services",
    "dhcp": "DHCP Services",
    "vpn": "VPN Services",
}

_AUDIT_METHODS: dict[str, str] = {
    "create": "POST",
    "update": "PATCH",
    "delete": "DELETE",
    "export": "GET",
    "login": "POST",
    "logout": "POST",
    "acknowledge": "PATCH",
    "assign": "PATCH",
    "close": "PATCH",
    "reprocess": "POST",
    "handoff_deliver": "POST",
    "connectivity_test": "POST",
    "password_change": "PATCH",
    "account_activated": "PATCH",
    "account_deactivated": "PATCH",
}

_ACTIVITY_EXCLUDED_PREFIXES = (
    "/api/v1/dashboard",
    "/api/v1/system/health",
    "/api/v1/auth/refresh",
    "/docs",
    "/openapi.json",
    "/favicon",
    "/assets/",
)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.isoformat()


def _event_where(time_from: datetime, time_to: datetime) -> tuple[Any, Any]:
    return (
        NormalizedEvent.event_timestamp >= time_from,
        NormalizedEvent.event_timestamp <= time_to,
    )


def _host_key(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lower().rstrip(".")
    return cleaned or None


def _device_role(asset: Asset) -> str:
    """وصف عملي للجهاز: router / switch / firewall / server ..."""
    tokens = " ".join(
        filter(
            None,
            (asset.asset_type, asset.subtype, asset.name, asset.display_name),
        )
    ).casefold()
    if asset.asset_type == "network_device":
        if any(token in tokens for token in ("switch", "core-sw", "sw-", "sw_")):
            return "switch"
        if any(token in tokens for token in ("router", "rtr", "gateway", "gw-")):
            return "router"
        return "network_device"
    if asset.asset_type == "firewall":
        return "firewall"
    if "vpn" in tokens:
        return "vpn"
    if "dns" in tokens:
        return "dns"
    if "dhcp" in tokens:
        return "dhcp"
    return asset.asset_type


def _asset_placement(asset: Asset) -> tuple[dict[str, str], str | None]:
    location = {
        key: str(getattr(asset, key))
        for key in ("site", "room", "rack")
        if getattr(asset, key)
    }
    placement = " • ".join(
        location[key] for key in ("site", "room", "rack") if location.get(key)
    )
    return location, placement or None


async def _topology_devices(
    session: AsyncSession,
    *,
    time_from: datetime,
    time_to: datetime,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """عقد الأجهزة من مخزون الأصول المسجَّل + كشف الأجهزة غير المسجّلة.

    الخريطة تعرض كل أصل مسجّل بمعرّفاته وموقعه الفيزيائي، بلا حدّ عددي
    مصطنع. الأحداث القديمة تُنسب باسم المضيف المُبلِّغ فقط — لا بـ
    `source_ip`، لأن عنوان المصدر في سجلات الجدار/VPN/SSH هو الطرف الآخر
    غالباً، واستخدامه ينسب الحدث إلى جهاز خاطئ.

    المضيفون الذين وصلت منهم أحداث ولم يُسجَّلوا كأصول لا يُخفَون: يعودون
    في قائمة `unregistered` ليراها المحلل ويعتمدها، بدل أن تختفي من الخريطة.
    """
    assets = list(
        (
            await session.execute(
                select(Asset)
                .where(Asset.deleted_at.is_(None))
                .order_by(Asset.criticality.desc(), Asset.name)
            )
        )
        .scalars()
        .all()
    )

    asset_ids = [asset.id for asset in assets]
    identifier_rows: list[AssetIdentifier] = []
    if asset_ids:
        identifier_rows = list(
            (
                await session.execute(
                    select(AssetIdentifier).where(
                        AssetIdentifier.asset_id.in_(asset_ids)
                    )
                )
            )
            .scalars()
            .all()
        )

    by_asset: dict[UUID, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    hostname_to_asset: dict[str, UUID] = {}
    for row in identifier_rows:
        by_asset[row.asset_id][row.identifier_type].add(row.value)
        key = _host_key(row.value)
        if (
            key
            and row.identifier_type
            in {
                AssetIdentifierType.HOSTNAME.value,
                AssetIdentifierType.FQDN.value,
            }
        ):
            hostname_to_asset[key] = row.asset_id
    for asset in assets:
        name_key = _host_key(asset.name)
        if name_key:
            hostname_to_asset.setdefault(name_key, asset.id)
        fqdn_key = _host_key(asset.fqdn)
        if fqdn_key:
            hostname_to_asset.setdefault(fqdn_key, asset.id)

    counts: dict[UUID, int] = {asset.id: 0 for asset in assets}
    if asset_ids:
        linked_rows = (
            await session.execute(
                select(NormalizedEvent.asset_id, func.count())
                .where(
                    *_event_where(time_from, time_to),
                    NormalizedEvent.asset_id.in_(
                        [str(asset_id) for asset_id in asset_ids]
                    ),
                )
                .group_by(NormalizedEvent.asset_id)
            )
        ).all()
        for raw_asset_id, count in linked_rows:
            try:
                parsed = UUID(str(raw_asset_id))
            except (ValueError, TypeError, AttributeError):
                continue
            if parsed in counts:
                counts[parsed] += int(count)

    host_rows = (
        await session.execute(
            select(
                NormalizedEvent.hostname,
                NormalizedEvent.source_type,
                NormalizedEvent.source_ip,
                func.count(),
            )
            .where(
                *_event_where(time_from, time_to),
                NormalizedEvent.asset_id.is_(None),
                NormalizedEvent.hostname.is_not(None),
            )
            .group_by(
                NormalizedEvent.hostname,
                NormalizedEvent.source_type,
                NormalizedEvent.source_ip,
            )
        )
    ).all()

    fallback_counts: dict[UUID, int] = defaultdict(int)
    unregistered: dict[str, dict[str, Any]] = {}
    for hostname, source_type, source_ip, count in host_rows:
        key = _host_key(hostname)
        if not key:
            continue
        # أسماء تجميعات/مدير Wazuh ليست أجهزة حقيقية — لا تُعرض في الخريطة.
        if key.endswith(".collector.local") or key == "wazuh.manager":
            continue
        resolved = hostname_to_asset.get(key)
        if resolved is not None:
            fallback_counts[resolved] += int(count)
            continue
        entry = unregistered.setdefault(
            key,
            {
                "hostname": str(hostname).strip(),
                "events": 0,
                "source_types": set(),
                "source_ips": set(),
            },
        )
        entry["events"] += int(count)
        if source_type:
            entry["source_types"].add(str(source_type))
        if source_ip:
            entry["source_ips"].add(str(source_ip))

    for asset_id, count in fallback_counts.items():
        counts[asset_id] = counts.get(asset_id, 0) + count

    devices: list[dict[str, Any]] = []
    for asset in assets:
        identifiers = by_asset.get(asset.id, {})
        addresses = sorted(identifiers.get(AssetIdentifierType.IP.value, set()))
        hostnames = sorted(
            set(identifiers.get(AssetIdentifierType.HOSTNAME.value, set()))
            | ({asset.name.casefold().rstrip(".")} if asset.name else set())
        )
        fqdns = sorted(
            set(identifiers.get(AssetIdentifierType.FQDN.value, set()))
            | ({asset.fqdn} if asset.fqdn else set())
        )
        address = (
            ", ".join(addresses[:3])
            if addresses
            else fqdns[0]
            if fqdns
            else hostnames[0]
            if hostnames
            else asset.asset_type
        )
        location, placement = _asset_placement(asset)
        event_count = counts.get(asset.id, 0)
        if asset.status in {"inactive", "retired"}:
            status = "failed"
        elif asset.status == "maintenance" or event_count == 0:
            status = "silent"
        else:
            status = "active"
        devices.append(
            {
                "id": f"asset-{asset.id}",
                "label": asset.display_name or asset.name,
                "sublabel": address,
                "kind": "device",
                "events": event_count,
                "status": status,
                "meta": {
                    "asset_id": str(asset.id),
                    "asset_type": asset.asset_type,
                    "subtype": asset.subtype,
                    "device_role": _device_role(asset),
                    "criticality": asset.criticality,
                    "environment": asset.environment,
                    "ip_addresses": addresses,
                    "hostnames": hostnames,
                    "fqdns": fqdns,
                    "location": location,
                    "placement": placement,
                    "unregistered": False,
                },
            }
        )

    unregistered_nodes: list[dict[str, Any]] = []
    for key, entry in sorted(
        unregistered.items(), key=lambda item: item[1]["events"], reverse=True
    ):
        source_types = sorted(entry["source_types"])
        source_ips = sorted(entry["source_ips"])
        unregistered_nodes.append(
            {
                "id": f"unregistered-{key.replace('.', '-')[:80]}",
                "label": entry["hostname"],
                "sublabel": "غير مسجّل — " + (source_types[0] if source_types else "مصدر"),
                "kind": "device",
                "events": entry["events"],
                "status": "unknown",
                "meta": {
                    "asset_id": None,
                    "asset_type": "unregistered",
                    "subtype": None,
                    "device_role": source_types[0] if source_types else "unknown",
                    "criticality": None,
                    "environment": None,
                    "ip_addresses": source_ips,
                    "hostnames": [entry["hostname"]],
                    "fqdns": [],
                    "location": {},
                    "placement": None,
                    "unregistered": True,
                    "source_types": source_types,
                },
            }
        )

    return devices, unregistered_nodes


async def get_topology_service(
    session: AsyncSession,
    time_from: datetime,
    time_to: datetime,
) -> dict[str, Any]:
    source_rows = (
        await session.execute(
            select(NormalizedEvent.source_type, func.count().label("cnt"))
            .where(*_event_where(time_from, time_to))
            .group_by(NormalizedEvent.source_type)
        )
    ).all()
    source_counts = {
        str(source_type or "unknown"): int(count) for source_type, count in source_rows
    }
    total_events = sum(source_counts.values())

    nodes: list[dict[str, Any]] = [
        {
            "id": "core",
            "label": "SIME Core",
            "sublabel": "المنصة المركزية",
            "kind": "core",
            "events": total_events,
            "status": "online",
        }
    ]
    edges: list[dict[str, Any]] = []

    source_types = list(SOURCE_LABELS) + [
        source_type for source_type in source_counts if source_type not in SOURCE_LABELS
    ]
    for source_type in source_types:
        count = source_counts.get(source_type, 0)
        nodes.append(
            {
                "id": f"source-{source_type}",
                "label": SOURCE_LABELS.get(source_type, source_type),
                "sublabel": source_type,
                "kind": "source",
                "events": count,
                "status": "active" if count else "silent",
            }
        )
        edges.append(
            {
                "from": f"source-{source_type}",
                "to": "core",
                "events": count,
                "kind": "ingest",
            }
        )

    devices, unregistered = await _topology_devices(
        session, time_from=time_from, time_to=time_to
    )
    nodes.extend(devices)
    nodes.extend(unregistered)
    for device in devices:
        edges.append(
            {
                "from": device["id"],
                "to": "core",
                "events": device["events"],
                "kind": "device",
            }
        )
    for device in unregistered:
        edges.append(
            {
                "from": device["id"],
                "to": "core",
                "events": device["events"],
                "kind": "unregistered",
            }
        )

    index_status = "online" if get_elasticsearch() is not None else "silent"
    nodes.extend(
        [
            {
                "id": "storage",
                "label": "PostgreSQL",
                "sublabel": "المخزن المركزي للأحداث",
                "kind": "storage",
                "events": total_events,
                "status": "online",
            },
            {
                "id": "index",
                "label": "Elasticsearch",
                "sublabel": "فهرس البحث الاختياري",
                "kind": "index",
                "events": total_events,
                "status": index_status,
            },
        ]
    )
    edges.extend(
        [
            {"from": "core", "to": "storage", "events": total_events, "kind": "store"},
            {"from": "core", "to": "index", "events": total_events, "kind": "index"},
        ]
    )

    subscriptions = list(
        (
            await session.execute(
                select(HandoffSubscription).where(
                    HandoffSubscription.deleted_at.is_(None)
                )
            )
        )
        .scalars()
        .all()
    )
    consumer_state: dict[str, dict[str, Any]] = {}
    for subscription in subscriptions:
        state = consumer_state.setdefault(
            subscription.consumer,
            {"active": False, "delivered_at": None},
        )
        if subscription.is_active:
            state["active"] = True
        delivered_at = subscription.last_delivery_at or subscription.cursor_updated_at
        if delivered_at is not None and (
            state["delivered_at"] is None or delivered_at > state["delivered_at"]
        ):
            state["delivered_at"] = delivered_at

    for consumer, label in (
        ("project_2", "Project 2 — Threat Hunting"),
        ("project_3", "Project 3 — Incident Response"),
    ):
        state = consumer_state.get(consumer, {"active": False, "delivered_at": None})
        delivered_at = state["delivered_at"]
        delivery_confirmed = delivered_at is not None
        nodes.append(
            {
                "id": consumer,
                "label": label,
                "sublabel": (
                    "تسليم مؤكد"
                    if delivery_confirmed
                    else "لا تسليم مؤكد"
                ),
                "kind": "project",
                "events": 0,
                "status": (
                    "online"
                    if delivery_confirmed and state["active"]
                    else "silent"
                ),
                "meta": {
                    "delivery_confirmed": delivery_confirmed,
                    "last_delivery_at": (
                        delivered_at.isoformat() if delivery_confirmed else None
                    ),
                },
            }
        )
        edges.append(
            {
                "from": "core",
                "to": consumer,
                "events": 0,
                "kind": "handoff",
            }
        )

    return {
        "nodes": nodes,
        "edges": edges,
        "unregistered": unregistered,
        "total_events": total_events,
        "generated_at": datetime.now(UTC).isoformat(),
    }


async def get_pipeline_service(
    session: AsyncSession,
    time_from: datetime,
    time_to: datetime,
) -> dict[str, Any]:
    raw_total = (
        await session.execute(
            select(func.count(RawEvent.id)).where(
                RawEvent.received_at >= time_from,
                RawEvent.received_at <= time_to,
            )
        )
    ).scalar() or 0
    decoded = (
        await session.execute(
            select(func.count(RawEvent.id)).where(
                RawEvent.received_at >= time_from,
                RawEvent.received_at <= time_to,
                RawEvent.processing_status.in_(("parsed", "normalized")),
            )
        )
    ).scalar() or 0
    hashed = (
        await session.execute(
            select(func.count(RawEvent.id)).where(
                RawEvent.received_at >= time_from,
                RawEvent.received_at <= time_to,
                RawEvent.payload_hash.is_not(None),
            )
        )
    ).scalar() or 0
    normalized_total = (
        await session.execute(
            select(func.count(NormalizedEvent.id)).where(*_event_where(time_from, time_to))
        )
    ).scalar() or 0
    alerts_total = (
        await session.execute(
            select(func.count(AlertState.alert_id)).where(
                AlertState.first_seen >= time_from,
                AlertState.first_seen <= time_to,
            )
        )
    ).scalar() or 0
    dlq_pending = (
        await session.execute(
            select(func.count(DlqRecord.id)).where(DlqRecord.resolved.is_(False))
        )
    ).scalar() or 0
    handoff_active = (
        await session.execute(
            select(func.count(HandoffSubscription.id)).where(
                HandoffSubscription.is_active.is_(True),
                HandoffSubscription.deleted_at.is_(None),
            )
        )
    ).scalar() or 0
    handoff_confirmed = (
        await session.execute(
            select(func.count(HandoffSubscription.id)).where(
                HandoffSubscription.is_active.is_(True),
                HandoffSubscription.deleted_at.is_(None),
                or_(
                    HandoffSubscription.last_delivery_at.is_not(None),
                    HandoffSubscription.cursor_updated_at.is_not(None),
                ),
            )
        )
    ).scalar() or 0
    seconds = max((time_to - time_from).total_seconds(), 1)
    es_online = get_elasticsearch() is not None

    stages = [
        {
            "id": "ingest",
            "label": "جمع السجلات",
            "description": "Syslog / Wazuh / API",
            "count": int(raw_total or normalized_total),
            "status": "flowing" if (raw_total or normalized_total) else "idle",
            "icon": "⇣",
        },
        {
            "id": "decode",
            "label": "فك الترميز",
            "description": "JSON / Syslog / XML",
            "count": int(decoded),
            "status": "flowing" if decoded else "idle",
            "icon": "⌁",
        },
        {
            "id": "normalize",
            "label": "التوحيد ECS",
            "description": "Normalized Event v1",
            "count": int(normalized_total),
            "status": "flowing" if normalized_total else "idle",
            "icon": "◈",
        },
        {
            "id": "hash",
            "label": "بصمة SHA-256",
            "description": "سلامة السجل الخام",
            "count": int(hashed),
            "status": "flowing" if hashed else "idle",
            "icon": "⛓",
        },
        {
            "id": "index",
            "label": "الفهرسة",
            "description": "Elasticsearch اختياري",
            "count": int(normalized_total),
            "status": "online" if es_online else "optional",
            "icon": "⌗",
        },
        {
            "id": "store",
            "label": "التخزين",
            "description": "PostgreSQL — المخزن المركزي",
            "count": int(normalized_total),
            "status": "flowing" if normalized_total else "idle",
            "icon": "⛁",
        },
        {
            "id": "alert",
            "label": "محرك القواعد",
            "description": "التنبيه الأولي",
            "count": int(alerts_total),
            "status": "flowing" if alerts_total else "idle",
            "icon": "⚑",
        },
        {
            "id": "deliver",
            "label": "التسليم P2/P3",
            "description": "NDJSON / Webhook — تسليم مؤكد فقط",
            "count": int(handoff_confirmed),
            "status": "active" if handoff_confirmed else "idle",
            "icon": "⇢",
        },
    ]
    return {
        "stages": stages,
        "events_per_second": round(normalized_total / seconds, 3),
        "dlq_pending": int(dlq_pending),
        "handoff_active": int(handoff_active),
        "handoff_confirmed": int(handoff_confirmed),
        "es_online": es_online,
        "generated_at": datetime.now(UTC).isoformat(),
    }


async def get_activity_service(
    session: AsyncSession,
    time_from: datetime,
    time_to: datetime,
    *,
    limit: int = 30,
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []

    event_rows = list(
        (
            await session.execute(
                select(NormalizedEvent)
                .where(*_event_where(time_from, time_to))
                .order_by(NormalizedEvent.event_timestamp.desc())
                .limit(10)
            )
        )
        .scalars()
        .all()
    )
    for event in event_rows:
        items.append(
            {
                "id": f"event-{event.event_id}",
                "kind": "ingest",
                "method": "POST",
                "target": "/ingest/raw",
                "status": event.quality_status or "accepted",
                "actor": event.source_type or "source",
                "timestamp": _iso(event.event_timestamp),
                "detail": (
                    f"{event.source_type or 'source'} • "
                    f"{event.hostname or event.source_ip or '—'} • "
                    f"{event.severity_label or event.severity}"
                ),
            }
        )

    audit_rows = list(
        (
            await session.execute(
                select(AuditLog)
                .where(AuditLog.created_at >= time_from, AuditLog.created_at <= time_to)
                .order_by(AuditLog.created_at.desc())
                .limit(10)
            )
        )
        .scalars()
        .all()
    )
    for log in audit_rows:
        items.append(
            {
                "id": f"audit-{log.id}",
                "kind": "api",
                "method": _AUDIT_METHODS.get(str(log.action), "POST"),
                "target": f"/{log.resource_type}",
                "status": str(log.action),
                "actor": str(log.actor_type),
                "timestamp": _iso(log.created_at),
                "detail": f"{log.action} • {log.resource_type}",
            }
        )

    alert_rows = list(
        (
            await session.execute(
                select(AlertState)
                .where(
                    AlertState.first_seen >= time_from,
                    AlertState.first_seen <= time_to,
                )
                .order_by(AlertState.first_seen.desc())
                .limit(6)
            )
        )
        .scalars()
        .all()
    )
    for alert in alert_rows:
        items.append(
            {
                "id": f"alert-{alert.alert_id}",
                "kind": "alert",
                "method": "RULE",
                "target": "/alerts",
                "status": alert.severity,
                "actor": "rule-engine",
                "timestamp": _iso(alert.first_seen),
                "detail": alert.title,
            }
        )

    for request in recent_api_requests(limit=60):
        path = str(request.get("path") or "")
        if any(path.startswith(prefix) for prefix in _ACTIVITY_EXCLUDED_PREFIXES):
            continue
        items.append(
            {
                "id": f"req-{request.get('timestamp')}-{request.get('method')}-{path}",
                "kind": "api",
                "method": str(request.get("method") or "GET"),
                "target": path,
                "status": str(request.get("status_code") or ""),
                "actor": str(request.get("client_ip") or "api"),
                "timestamp": request.get("timestamp"),
                "duration_ms": request.get("duration_ms"),
                "detail": (
                    f"{request.get('method')} {path} → {request.get('status_code')} "
                    f"({request.get('duration_ms')}ms)"
                ),
            }
        )

    seen: set[str] = set()
    unique: list[dict[str, Any]] = []
    for item in sorted(items, key=lambda row: str(row.get("timestamp") or ""), reverse=True):
        item_id = str(item.get("id"))
        if item_id in seen:
            continue
        seen.add(item_id)
        unique.append(item)
    return unique[:limit]
