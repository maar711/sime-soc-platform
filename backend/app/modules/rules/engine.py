"""محرك توليد التنبيه الأوّلي — الحلقة بين الحدث الموحّد وسجل التنبيهات.

يأخذ حدثاً موحّداً من `soc-events-*` ويمرّره على القواعد. عند التطابق:
    1. يحسب `dedup_key` (rule|source|asset)
    2. يستعلم عن تنبيه مفتوح بنفس المفتاح خلال نافذة التكرار
       - إن وُجد: يزيد `occurrence_count` ويحدّث `last_seen`
       - وإلا: ينشئ تنبيهاً جديداً في `alerts_state` (PostgreSQL) + `soc-alerts-*` (ES)
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.constants import AlertStatus
from app.core.logging import get_logger
from app.db.models import AlertState
from app.modules.rules import DEFAULT_RULES, _matches_rule, wazuh_detection_rule

logger = get_logger(__name__)

# نافذة التكرار الافتراضية (ثوانٍ) إن لم تُحدَّد في القاعدة:
_DEFAULT_DEDUP_WINDOW = 3600


def _dedup_key(rule_id: str, event: dict[str, Any]) -> str:
    """مفتاح إزالة التكرار: rule_id | source_ip | host — يُراكم التكرارات داخل نافذة.

    مثال: `5710|203.0.113.44|srv-db-01`. النافذة ليست جزءاً من المفتاح؛
    تُحسب عند الاستعلام لأنها ثابتة لكل قاعدة لا متغيّرة للحدث.
    """
    source_ip = (
        event.get("source", {}).get("ip")
        or event.get("host", {}).get("ip", [None])[0]
        or "unknown"
    )
    host = (
        (event.get("soc") or {}).get("asset_name")
        or event.get("host", {}).get("hostname")
        or event.get("host", {}).get("name")
        or "unknown"
    )
    return f"{rule_id}|{source_ip}|{host}"


def is_unified_event(event: dict[str, Any]) -> bool:
    """هل مرّ هذا الحدث بعملية التوحيد فعلاً؟

    التنبيه الأوّلي لا يُصدر إلا من حدث موحّد: `normalization_ok=true`،
    ومرحلة `normalized` مسجّلة في رحلته، وحالة تحقّق `valid` أو `partial`.
    أي سجل خام أو حدث ناقص التوحيد لا يصل إلى محرك القواعد.
    """
    pipeline = event.get("pipeline") or {}
    stages = pipeline.get("stages") or []
    return (
        pipeline.get("normalization_ok") is True
        and "normalized" in stages
        and pipeline.get("validation_status") in {"valid", "partial"}
    )



def _risk_score(level: int, severity: str) -> int:
    """درجة خطر: خطورة القاعدة مضروبة بنسبة الحسم (0-100)."""
    base = min(level, 15) * 4  # level 1 → 4, level 15 → 60
    sev_mult = {
        "critical": 1.6,
        "high": 1.3,
        "medium": 1.0,
        "low": 0.7,
        "info": 0.4,
    }.get(severity, 1.0)
    return max(0, min(100, round(base * sev_mult)))


def _severity_label(level: int) -> str:
    if level <= 3:
        return "info"
    if level <= 6:
        return "low"
    if level <= 9:
        return "medium"
    if level <= 12:
        return "high"
    return "critical"


async def _find_open_by_dedup(
    session: AsyncSession, dedup_key: str, window_sec: int
) -> AlertState | None:
    """يبحث عن تنبيه مفتوح بنفس مفتاح التكرار خلال نافذة زمنية.

    النافذة تُقاس من ``last_seen`` لا ``first_seen``: تنبيه ما يزال مفتوحاً
    ويُشاهد الآن يجب أن يتراكم فيه التكرار، لا أن يُنشأ له تنبيه جديد كل
    ساعة. هذا كان يضاعف التنبيهات للحالات المستمرة مثل ثغرة لم تُعالَج بعد.
    """
    cutoff = datetime.now(UTC) - timedelta(seconds=window_sec)
    stmt = (
        select(AlertState)
        .where(
            AlertState.dedup_key == dedup_key,
            AlertState.status.in_([
                AlertStatus.NEW.value,
                AlertStatus.ACKNOWLEDGED.value,
                AlertStatus.IN_PROGRESS.value,
            ]),
            AlertState.last_seen >= cutoff,
        )
        .order_by(AlertState.last_seen.desc())
        .limit(1)
    )
    result = await session.execute(stmt)
    return result.scalar_one_or_none()


async def _threshold_reached(
    dedup_key: str, threshold: int, window_sec: int
) -> bool:
    """هل بلغ التكرار حدّ إنشاء التنبيه داخل النافذة؟

    قواعد المنصة على أحداث فردية (فشل دخول، رفض جدار حماية، فشل DNS) لا
    تُنشئ تنبيهاً من أول حدث: الإنترنت مليء بالضوضاء. نعدّ في Redis ونُنشئ
    التنبيه فقط عند بلوغ الحد. إن غاب Redis نفشل مفتوحاً (نُنشئ التنبيه)
    لأن فقدان تنبيه أمني أسوأ من تنبيه زائد.
    """

    if threshold <= 1:
        return True
    try:
        from app.core.clients import get_redis

        redis = get_redis()
    except RuntimeError:
        return True

    key = f"soc:alert-threshold:{dedup_key}"
    try:
        count = int(await redis.incr(key))
        if count == 1:
            await redis.expire(key, max(1, window_sec))
        if count < threshold:
            logger.info(
                "alert_deferred_below_threshold",
                dedup_key=dedup_key,
                count=count,
                threshold=threshold,
            )
            return False
        await redis.delete(key)
        return True
    except Exception as exc:  # Redis outage must not drop alerts
        logger.warning("alert_threshold_unavailable", error=str(exc))
        return True


async def create_alert_from_event(
    session: AsyncSession,
    event: dict[str, Any],
    *,
    es_available: bool = True,
) -> dict[str, Any] | None:
    """يقيّم حدثاً موحّداً على القواعد وينشئ/يحدّث التنبيه عند التطابق.

    يُعيد ملخص العملية (شكل منفّذ) أو None عند عدم تطابق أي قاعدة.

    التدفّق:
      1. رفض أي حدث لم يكمل التوحيد (لا تنبيه من سجل خام).
      2. المرور على القواعد (الأعلى مستوى أولاً).
      3. عند أول تطابق:
         - dedup_key
         - استعلام عن مفتوح خلال النافذة → تحديث أو إنشاء
      4. كتابة/تحديث في PostgreSQL + فهرس soc-alerts-* (إن توفر ES).
    """
    if not is_unified_event(event):
        logger.debug(
            "alert_skipped_not_unified",
            event_id=event.get("event_id"),
            validation_status=(event.get("pipeline") or {}).get("validation_status"),
        )
        return None

    soc = event.get("soc") or {}
    try:
        asset_id = uuid.UUID(str(soc["asset_id"])) if soc.get("asset_id") else None
    except (ValueError, TypeError, KeyError):
        asset_id = None
    asset_payload = {
        "asset_id": str(asset_id) if asset_id else None,
        "name": soc.get("asset_name"),
        "type": soc.get("asset_type"),
        "criticality": soc.get("asset_criticality"),
        "environment": soc.get("asset_environment"),
        "location": soc.get("asset_location"),
    }

    # رتّب القواعد تنازلياً بالمستوى — القاعدة الأعلى تفوز عند التعدد
    rules_sorted = sorted(DEFAULT_RULES, key=lambda r: r.get("level", 0), reverse=True)

    candidates = [rule for rule in rules_sorted if _matches_rule(event, rule)]
    archive_settings = get_settings().wazuh_archive
    wazuh_rule = wazuh_detection_rule(
        event,
        min_level=archive_settings.min_alert_level,
        suppress_rule_ids=archive_settings.suppressed_rule_ids,
        suppress_groups=archive_settings.suppressed_groups,
        allowed_rule_ids=archive_settings.allowed_rule_ids,
        allowed_groups=archive_settings.allowed_groups,
    )
    if wazuh_rule is not None:
        candidates.append(wazuh_rule)
    if not candidates:
        return None
    matched = max(candidates, key=lambda rule: int(rule.get("level", 0)))

    rule_id = matched["id"]
    rule_level = int(matched.get("level", 5))
    severity = matched.get("severity") or _severity_label(rule_level)
    window = int(matched.get("dedup_window_sec", _DEFAULT_DEDUP_WINDOW))
    dk = _dedup_key(rule_id, event)

    now = datetime.now(UTC)
    risk = _risk_score(rule_level, severity)

    # ── إزالة التكرار: تنبيه مفتوح خلال النافذة؟ ──
    existing = await _find_open_by_dedup(session, dk, window)

    if existing is not None:
        # تحديث: Increase counter + last_seen
        existing.occurrence_count += 1
        existing.last_seen = now
        if existing.asset_id is None and asset_id is not None:
            existing.asset_id = asset_id
        await session.commit()
        logger.info(
            "alert_occurrence_incremented",
            alert_id=existing.alert_id,
            count=existing.occurrence_count,
            rule_id=rule_id,
        )
        # تحديث مستند soc-alerts-* (إن كان مفتوحاً) تحديثاً خفيفاً
        if es_available:
            from app.modules.ingestion.repository import update_alert_document
            await update_alert_document(
                existing.alert_id,
                {
                    "occurrence_count": existing.occurrence_count,
                    "last_seen": now.isoformat().replace("+00:00", "Z"),
                },
            )
        return {
            "action": "incremented",
            "alert_id": existing.alert_id,
            "rule_id": rule_id,
            "occurrence_count": existing.occurrence_count,
        }

    # ── حدّ التكرار لقواعد المنصة ──
    # Wazuh يوفّر frequency/timeframe بنفسه، فلا نعدّ له مرة ثانية. أما
    # قواعد المنصة فتعمل على حدث واحد؛ نؤجل التنبيه حتى يبلغ التكرار حدّه.
    if matched.get("source_engine") != "wazuh":
        threshold = int(matched.get("threshold", 1) or 1)
        threshold_window = int(matched.get("window_sec", window))
        if threshold > 1 and not await _threshold_reached(
            dk, threshold, threshold_window
        ):
            return None

    # ── إنشاء تنبيه جديد ──
    alert_id = f"alert-{uuid.uuid4().hex[:16]}"
    event_id = event.get("event_id")
    title = matched.get("title") or matched.get("name", "تنبيه أمني")
    description = matched.get("description")

    # حقول SLA: خطورة عالية/حرجة → 4 ساعات، متوسطة → 8 ساعات، غيرها → 24 ساعة
    sla_hours = 24
    if severity in ("critical", "high"):
        sla_hours = 4
    elif severity == "medium":
        sla_hours = 8
    due_at = now + timedelta(hours=sla_hours)

    new_alert = AlertState(
        alert_id=alert_id,
        event_id=event_id,
        related_event_ids=[event_id] if event_id else [],
        rule_id=rule_id,
        rule_level=rule_level,
        title=title,
        description=description,
        severity=severity,
        severity_score=rule_level,
        risk_score=risk,
        confidence="high",
        status=AlertStatus.NEW.value,
        dedup_key=dk,
        occurrence_count=1,
        first_seen=now,
        last_seen=now,
        sla_due_at=due_at,
        sla_breached=False,
        asset_id=asset_id,
        tags=matched.get("tags", []),
    )
    session.add(new_alert)
    await session.commit()

    # مستند soc-alerts-* (مصمم لعقد §11)
    if es_available:
        from app.modules.ingestion.repository import index_alert
        await index_alert(
            {
                "@timestamp": now.isoformat().replace("+00:00", "Z"),
                "alert_id": alert_id,
                "event_id": event_id,
                "rule": {
                    "id": rule_id,
                    "name": matched.get("name"),
                    "level": rule_level,
                },
                "title": title,
                "description": description,
                "severity": severity,
                "severity_score": rule_level,
                "risk_score": risk,
                "status": AlertStatus.NEW.value,
                "dedup_key": dk,
                "occurrence_count": 1,
                "first_seen": now.isoformat().replace("+00:00", "Z"),
                "last_seen": now.isoformat().replace("+00:00", "Z"),
                "sla": {"due_at": due_at.isoformat().replace("+00:00", "Z"), "breached": False},
                "mitre": matched.get("mitre", {}),
                "asset": asset_payload,
                "evidence": {"event_ids": [event_id] if event_id else [], "count": 1},
            }
        )

    logger.info("alert_created", alert_id=alert_id, rule_id=rule_id, severity=severity)
    return {"action": "created", "alert_id": alert_id, "rule_id": rule_id, "severity": severity}
