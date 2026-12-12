"""صحة عقد بيانات المشروع 1: SLO، بوابة الجودة، وصحة التسليم.

كل الأرقام مشتقة من الجداول الفعلية لنفس نافذة الزمن. لا محاكاة، ولا
تجميع من المشروعين 2 و3. هذه الوحدة تقيس مخرج P1 فقط.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import (
    AlertState,
    DlqRecord,
    HandoffSubscription,
    NormalizedEvent,
    RawEvent,
)
from app.modules.handoff.service import HANDOFF_CONTRACT_VERSION

_WINDOW_MAX_HOURS = 168
_STALE_AFTER_SECONDS = 86_400


def clamp_window_hours(value: int) -> int:
    return max(1, min(int(value), _WINDOW_MAX_HOURS))


def _window(hours: int) -> tuple[datetime, datetime, int]:
    safe_hours = clamp_window_hours(hours)
    now = datetime.now(UTC)
    return now - timedelta(hours=safe_hours), now, safe_hours


def _percent(numerator: float, denominator: float) -> float:
    return round((numerator / denominator * 100) if denominator else 0.0, 2)


def _gate(
    name: str,
    target: str,
    actual: float,
    *,
    pass_if: bool,
    warn_if: bool,
    detail: str,
) -> dict[str, Any]:
    status = "pass" if pass_if else ("warn" if warn_if else "fail")
    return {
        "name": name,
        "target": target,
        "actual": round(actual, 2),
        "status": status,
        "detail": detail,
    }


def _overall_status(gates: list[dict[str, Any]], has_data: bool) -> str:
    if not has_data:
        return "no_data"
    statuses = {gate["status"] for gate in gates}
    if "fail" in statuses:
        return "fail"
    if "warn" in statuses:
        return "warn"
    return "pass"


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


async def get_quality_gate_service(
    session: AsyncSession,
    window_hours: int = 24,
) -> dict[str, Any]:
    since, now, hours = _window(window_hours)

    raw_total = int(
        (
            await session.execute(
                select(func.count()).select_from(RawEvent).where(RawEvent.received_at >= since)
            )
        ).scalar_one()
        or 0
    )
    normalized_total = int(
        (
            await session.execute(
                select(func.count())
                .select_from(NormalizedEvent)
                .where(NormalizedEvent.created_at >= since)
            )
        ).scalar_one()
        or 0
    )
    dlq_total = int(
        (
            await session.execute(
                select(func.count()).select_from(DlqRecord).where(DlqRecord.created_at >= since)
            )
        ).scalar_one()
        or 0
    )
    quality_rows = (
        await session.execute(
            select(NormalizedEvent.quality_status, func.count())
            .where(NormalizedEvent.created_at >= since)
            .group_by(NormalizedEvent.quality_status)
        )
    ).all()
    quality_counts = {str(row[0]): int(row[1]) for row in quality_rows}
    quality_source_rows = (
        await session.execute(
            select(
                NormalizedEvent.source_type,
                NormalizedEvent.quality_status,
                func.count(),
            )
            .where(NormalizedEvent.created_at >= since)
            .group_by(NormalizedEvent.source_type, NormalizedEvent.quality_status)
        )
    ).all()
    quality_by_source: dict[str, dict[str, int]] = {}
    for source_type, quality_status, count in quality_source_rows:
        bucket = quality_by_source.setdefault(str(source_type), {})
        bucket[str(quality_status)] = int(count)

    raw_sources = {
        str(row[0])
        for row in (
            await session.execute(
                select(RawEvent.source_type).where(RawEvent.received_at >= since).distinct()
            )
        ).all()
        if row[0]
    }
    normalized_sources = {
        str(row[0])
        for row in (
            await session.execute(
                select(NormalizedEvent.source_type)
                .where(NormalizedEvent.created_at >= since)
                .distinct()
            )
        ).all()
        if row[0]
    }
    missing_sources = sorted(raw_sources - normalized_sources)

    processed = normalized_total + dlq_total
    parse_success = _percent(normalized_total, processed)
    dlq_rate = _percent(dlq_total, raw_total)
    complete_events = quality_counts.get("complete", 0) + quality_counts.get("valid", 0)
    valid_rate = _percent(complete_events, normalized_total)
    raw_to_normalized = _percent(normalized_total, raw_total)

    gates = [
        _gate(
            "normalization_success",
            ">= 99%",
            parse_success,
            pass_if=parse_success >= 99,
            warn_if=parse_success >= 95,
            detail=f"{normalized_total} حدثاً موحّداً من {processed} معالَج (موحّد + DLQ)",
        ),
        _gate(
            "dlq_rate",
            "<= 0.5%",
            dlq_rate,
            pass_if=dlq_rate <= 0.5,
            warn_if=dlq_rate <= 2.0,
            detail=f"{dlq_total} سجلاً في DLQ من {raw_total} سجل خام",
        ),
        _gate(
            "valid_event_rate",
            ">= 95%",
            valid_rate,
            pass_if=valid_rate >= 95,
            warn_if=valid_rate >= 90,
            detail=f"{complete_events} حدثاً مكتملاً (complete) من {normalized_total}",
        ),
        _gate(
            "source_coverage",
            "0 مصادر ناقصة",
            float(len(missing_sources)),
            pass_if=not missing_sources,
            warn_if=len(missing_sources) <= 1,
            detail=(
                "كل مصادر P1 وصلت إلى التطبيع"
                if not missing_sources
                else "مصادر خام بلا أحداث موحّدة: " + ", ".join(missing_sources)
            ),
        ),
    ]
    has_data = bool(raw_total or normalized_total or dlq_total)
    if not has_data:
        for gate in gates:
            gate["status"] = "no_data"
    return {
        "window": {
            "hours": hours,
            "from": since.isoformat(),
            "to": now.isoformat(),
        },
        "status": _overall_status(gates, has_data),
        "totals": {
            "raw": raw_total,
            "normalized": normalized_total,
            "dlq": dlq_total,
            "processed": processed,
        },
        "rates": {
            "normalization_success_percent": parse_success,
            "dlq_rate_percent": dlq_rate,
            "valid_event_percent": valid_rate,
            "raw_to_normalized_percent": raw_to_normalized,
        },
        "quality_status": quality_counts,
        "quality_by_source": quality_by_source,
        "sources": {
            "raw": sorted(raw_sources),
            "normalized": sorted(normalized_sources),
            "missing": missing_sources,
        },
        "gates": gates,
        "contract_version": HANDOFF_CONTRACT_VERSION,
        "generated_at": now.isoformat(),
    }


async def get_handoff_health_service(
    session: AsyncSession,
    *,
    include_inactive: bool = False,
) -> dict[str, Any]:
    statement = select(HandoffSubscription).order_by(
        HandoffSubscription.consumer,
        HandoffSubscription.resource,
        HandoffSubscription.name,
    )
    if not include_inactive:
        statement = statement.where(HandoffSubscription.is_active.is_(True))
    subscriptions = list((await session.execute(statement)).scalars().all())
    now = datetime.now(UTC)
    items: list[dict[str, Any]] = []
    for subscription in subscriptions:
        last_activity = subscription.last_delivery_at or subscription.cursor_updated_at
        lag_seconds = max(0, int((now - last_activity).total_seconds())) if last_activity else None
        if not subscription.is_active:
            state = "disabled"
        elif subscription.consecutive_failures > 0:
            state = "failing"
        elif lag_seconds is None:
            state = "pending"
        elif lag_seconds > _STALE_AFTER_SECONDS:
            state = "stale"
        else:
            state = "healthy"
        items.append(
            {
                "id": str(subscription.id),
                "name": subscription.name,
                "consumer": subscription.consumer,
                "resource": subscription.resource,
                "channel": subscription.channel,
                "is_active": subscription.is_active,
                "state": state,
                "last_status": subscription.last_status,
                "last_delivery_at": _iso(subscription.last_delivery_at),
                "last_attempt_at": _iso(subscription.last_attempt_at),
                "cursor_updated_at": _iso(subscription.cursor_updated_at),
                "lag_seconds": lag_seconds,
                "failures": subscription.failures,
                "consecutive_failures": subscription.consecutive_failures,
                "last_error": subscription.last_error,
            }
        )

    counts: dict[str, int] = dict.fromkeys(
        ("healthy", "failing", "stale", "pending", "disabled"), 0
    )
    for item in items:
        counts[item["state"]] = counts.get(item["state"], 0) + 1
    active = sum(1 for item in items if item["is_active"])
    last_delivery = max(
        (
            subscription.last_delivery_at
            for subscription in subscriptions
            if subscription.last_delivery_at
        ),
        default=None,
    )
    return {
        "status": (
            "fail"
            if counts["failing"]
            else "warn"
            if counts["stale"] or counts["pending"]
            else "pass"
        ),
        "contract_version": HANDOFF_CONTRACT_VERSION,
        "summary": {
            "total": len(items),
            "active": active,
            "healthy": counts["healthy"],
            "failing": counts["failing"],
            "stale": counts["stale"],
            "pending": counts["pending"],
            "disabled": counts["disabled"],
            "last_delivery_at": _iso(last_delivery),
        },
        "subscriptions": items,
        "generated_at": now.isoformat(),
    }


async def get_slo_snapshot_service(
    session: AsyncSession,
    window_hours: int = 24,
) -> dict[str, Any]:
    quality = await get_quality_gate_service(session, window_hours)
    handoff = await get_handoff_health_service(session, include_inactive=True)
    since = datetime.fromisoformat(quality["window"]["from"])
    alerts_total = int(
        (
            await session.execute(
                select(func.count()).select_from(AlertState).where(AlertState.created_at >= since)
            )
        ).scalar_one()
        or 0
    )
    alert_rows = (
        await session.execute(
            select(AlertState.severity, func.count())
            .where(AlertState.created_at >= since)
            .group_by(AlertState.severity)
        )
    ).all()
    alerts_by_severity = {str(row[0]): int(row[1]) for row in alert_rows}
    seconds = max(1, quality["window"]["hours"] * 3600)
    eps = round(quality["totals"]["normalized"] / seconds, 4)
    active_handoff = handoff["summary"]["active"]
    healthy_handoff = handoff["summary"]["healthy"]
    handoff_success = _percent(healthy_handoff, active_handoff)

    slos = [
        {
            "name": "normalization_success",
            "target": ">= 99%",
            "actual": quality["rates"]["normalization_success_percent"],
            "status": next(
                g["status"] for g in quality["gates"] if g["name"] == "normalization_success"
            ),
        },
        {
            "name": "dlq_rate",
            "target": "<= 0.5%",
            "actual": quality["rates"]["dlq_rate_percent"],
            "status": next(g["status"] for g in quality["gates"] if g["name"] == "dlq_rate"),
        },
        {
            "name": "valid_event_rate",
            "target": ">= 95%",
            "actual": quality["rates"]["valid_event_percent"],
            "status": next(
                g["status"] for g in quality["gates"] if g["name"] == "valid_event_rate"
            ),
        },
        {
            "name": "handoff_healthy",
            "target": "100% من النشط",
            "actual": handoff_success,
            "status": (
                "fail"
                if handoff["summary"]["failing"]
                else "warn"
                if active_handoff == 0
                or handoff["summary"]["pending"]
                or handoff["summary"]["stale"]
                else "pass"
                if handoff_success >= 100
                else "warn"
            ),
        },
    ]
    return {
        "status": (
            "fail"
            if quality["status"] == "fail" or handoff["status"] == "fail"
            else "warn"
            if quality["status"] in {"warn", "no_data"} or handoff["status"] == "warn"
            else "pass"
        ),
        "window": quality["window"],
        "contract_version": HANDOFF_CONTRACT_VERSION,
        "throughput": {
            "normalized_eps": eps,
            "normalized_events": quality["totals"]["normalized"],
            "raw_events": quality["totals"]["raw"],
        },
        "alerts": {
            "total": alerts_total,
            "by_severity": alerts_by_severity,
            "alerts_per_event": round(alerts_total / max(quality["totals"]["normalized"], 1), 3),
        },
        "quality_gate": quality,
        "handoff": handoff,
        "slos": slos,
        "generated_at": datetime.now(UTC).isoformat(),
    }
