"""نقطة إدخال وكلاء SIME — للوكلاء المُنصَّبين على أجهزة الشبكة.

المسارات:

    POST /ingest/agent/heartbeat — تسجيل/تحديث المُجمِّع ومصادره
    POST /ingest/agent/batch     — دفعة أسطر لسجل واحد من مصدر واحد

━━━ لماذا مسار منفصل عن `/ingest/raw`؟ ━━━

`/ingest/raw` مسار بشري محمي بصلاحية `events:write` من RBAC. الوكيل لا يملك
حساب مستخدم ولا أدواراً — يملك رمزاً مشتركاً فقط. فصل المسار يمنع خلط
سياسَتَي مصادقة مختلفتين في نقطة واحدة، ويجعل سجل التدقيق واضحاً: من أرسل
السجل؟ وكيل، لا محلّل.

الوكيل يرسل دفعة **لمصدر واحد** (قناة Windows أو ملف Linux). هذا يسمح
للخادم بأن يقرأ كل الحقول من الجسم بلا تجميع معقّد، ويسمح للوكيل بأن يقدّم
نقطة تفتيش المصدر فقط بعد نجاح الدفعة.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.agent_auth import derive_agent_token, require_agent_token
from app.core.config import get_settings
from app.core.constants import (
    CollectorHealth,
    CollectorType,
    ConfigurationStatus,
    Environment,
    OriginalFormat,
    SourceProtocol,
    SourceStatus,
    SourceType,
)
from app.core.logging import get_logger
from app.db.dependency import get_db_session
from app.db.models.sources import Collector, LogSource
from app.modules.ingestion.service import ingest_raw_lines

logger = get_logger(__name__)

router = APIRouter(prefix="/ingest/agent", tags=["جمع السجلات"])

SessionDep = Annotated[AsyncSession, Depends(get_db_session)]
AgentAuthorized = Annotated[None, Depends(require_agent_token)]

# العائلات المقبولة — كل قيم SourceType ما عدا unknown.
_AGENT_SOURCE_TYPES = frozenset(
    member.value
    for member in SourceType
    if member not in {SourceType.UNKNOWN, SourceType.DATABASE}
)
_ORIGINAL_FORMATS = frozenset(member.value for member in OriginalFormat)
_AGENT_ID_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


class AgentEnrollmentPayload(BaseModel):
    """طلب انضمام وكيل — يحصل بموجبه على رمز خاص بجهازه دون لمس الرمز المشترك."""

    model_config = ConfigDict(str_strip_whitespace=True)

    agent_id: str = Field(..., min_length=1, max_length=64)
    hostname: str = Field(..., min_length=1, max_length=255)
    platform: str | None = Field(default=None, max_length=64)
    agent_version: str | None = Field(default=None, max_length=32)


def _client_is_lan(request: Request) -> bool:
    """يقبل الانضمام التلقائي من الشبكة الخاصة فقط (الافتراضي)."""
    host = request.client.host if request.client else ""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_private or address.is_loopback or address.is_link_local


class AgentSourceRef(BaseModel):
    """مصدر منطقي يعلن عنه الوكيل في النبضة (قناة أو ملف)."""

    model_config = ConfigDict(str_strip_whitespace=True)

    source_type: str = Field(..., max_length=32)
    source_name: str = Field(..., min_length=1, max_length=120)
    original_format: str = Field(default=OriginalFormat.PLAIN.value, max_length=32)


class AgentNetworkInterface(BaseModel):
    """واجهة شبكة واحدة كما يكتشفها الوكيل على الجهاز."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="ignore")

    name: str = Field(default="", max_length=128)
    description: str | None = Field(default=None, max_length=256)
    kind: str = Field(default="other", max_length=16)
    ip: str | None = Field(default=None, max_length=64)
    prefix_length: int | None = Field(default=None, ge=0, le=32)
    cidr: str | None = Field(default=None, max_length=64)
    netmask: str | None = Field(default=None, max_length=64)
    gateway: str | None = Field(default=None, max_length=64)
    mac: str | None = Field(default=None, max_length=64)
    status: str | None = Field(default=None, max_length=32)
    scope: str | None = Field(default=None, max_length=32)


class AgentNetworkInfo(BaseModel):
    """الشبكة التي يستخدمها الجهاز فعلاً — أساس معرفة Wi-Fi مقابل الشبكة الداخلية."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="ignore")

    primary: AgentNetworkInterface | None = None
    interfaces: list[AgentNetworkInterface] = Field(default_factory=list, max_length=64)
    detected_at: str | None = Field(default=None, max_length=64)


class AgentHeartbeatPayload(BaseModel):
    """نُبضة دورية: هوية الوكيل ومصادره — تحوّل الجهاز إلى صفّ مرئي في اللوحة."""

    model_config = ConfigDict(str_strip_whitespace=True)

    agent_id: str = Field(..., min_length=1, max_length=64)
    agent_name: str | None = Field(default=None, max_length=128)
    hostname: str = Field(..., min_length=1, max_length=255)
    platform: str | None = Field(default=None, max_length=64)
    agent_version: str | None = Field(default=None, max_length=32)
    expected_interval_seconds: int | None = Field(default=None, ge=10, le=3600)
    sources: list[AgentSourceRef] = Field(default_factory=list, max_length=100)
    network: AgentNetworkInfo | None = None


def _network_note(network: AgentNetworkInfo | None) -> str | None:
    """ملخّص ثابت يُخزَّن في ``collectors.notes`` ويظهر في صفحة المصادر."""
    primary = network.primary if network else None
    if primary is None:
        return None
    parts = [
        "SIME endpoint agent",
        f"network={primary.kind or 'other'}",
        f"ip={primary.ip or '-'}",
        f"range={primary.cidr or '-'}",
        f"interface={primary.name or '-'}",
    ]
    if primary.gateway:
        parts.append(f"gateway={primary.gateway}")
    if primary.scope:
        parts.append(f"scope={primary.scope}")
    return " | ".join(parts)[:1000]


def _network_summary(network: AgentNetworkInfo | None) -> str | None:
    primary = network.primary if network else None
    if primary is None:
        return None
    return f"{primary.kind or 'other'} {primary.cidr or primary.ip or '-'}"


async def _apply_network_note(
    collector: Collector,
    network: AgentNetworkInfo | None,
) -> None:
    note = _network_note(network)
    if note:
        collector.notes = note
    elif collector.notes is None:
        collector.notes = "SIME endpoint agent"


class AgentBatchPayload(BaseModel):
    """دفعة أسطر من مصدر واحد — وحدة الإرسال والتأكيد في الوكيل."""

    model_config = ConfigDict(str_strip_whitespace=True)

    agent_id: str = Field(..., min_length=1, max_length=64)
    hostname: str = Field(..., min_length=1, max_length=255)
    source_type: str = Field(..., max_length=32)
    source_name: str = Field(..., min_length=1, max_length=120)
    source_ip: str | None = Field(default=None, max_length=64)
    original_format: str = Field(default=OriginalFormat.PLAIN.value, max_length=32)
    lines: list[Annotated[str, Field(min_length=1, max_length=16_384)]] = Field(
        ..., min_length=1
    )


def _check_declared_agent(request: Request, agent_id: str) -> None:
    """A derived token is bound to one agent; reject a mismatched body."""
    declared = (request.headers.get("X-SIME-Agent-Id") or "").strip()
    if declared and declared != agent_id:
        raise HTTPException(
            status_code=403,
            detail="agent_id في ترويسة X-SIME-Agent-Id لا يطابق جسم الطلب",
        )


def _validate_source_type(value: str) -> None:
    if value not in _AGENT_SOURCE_TYPES:
        raise HTTPException(
            status_code=422,
            detail=(
                f"source_type غير مدعوم: {value}. "
                f"المدعوم: {', '.join(sorted(_AGENT_SOURCE_TYPES))}"
            ),
        )


def _source_display_name(hostname: str, source_name: str) -> str:
    """اسم مقروء وفريد بما يكفي — القيد الفريد في ``log_sources.name``."""
    display = f"{source_name} @ {hostname}"
    return display[:128]


def _external_key(agent_id: str, source_type: str, source_name: str) -> str:
    return f"sime-agent:{agent_id}:{source_type}:{source_name}"[:255]


async def _upsert_collector(
    session: AsyncSession,
    payload: AgentHeartbeatPayload,
) -> Collector:
    """يسجّل المُجمِّع أو يحدّث نبضته — ولا يعيد إحياء صفّ محذوف إدارياً."""
    now = datetime.now(UTC)
    expected = payload.expected_interval_seconds or get_settings().agent_ingest.heartbeat_interval_seconds
    collector = await session.scalar(
        select(Collector).where(Collector.collector_id == payload.agent_id)
    )
    if collector is None:
        collector = Collector(
            collector_id=payload.agent_id,
            name=(payload.agent_name or payload.agent_id)[:128],
            type=CollectorType.API_PUSH.value,
            host=payload.hostname,
            version=payload.agent_version,
            expected_interval_sec=expected,
            last_heartbeat=now,
            status=CollectorHealth.ACTIVE.value,
            is_active=True,
            notes="SIME endpoint agent",
        )
        await _apply_network_note(collector, payload.network)
        session.add(collector)
        await session.flush()
        return collector

    if collector.deleted_at is not None:
        return collector

    collector.name = (payload.agent_name or collector.name)[:128]
    collector.host = payload.hostname
    collector.version = payload.agent_version or collector.version
    collector.expected_interval_sec = expected
    collector.last_heartbeat = now
    collector.status = CollectorHealth.ACTIVE.value
    await _apply_network_note(collector, payload.network)
    return collector


async def _upsert_sources(
    session: AsyncSession,
    payload: AgentHeartbeatPayload,
    collector: Collector,
) -> int:
    """ينشئ مصادر السجلات المنطقية التي يعلنها الوكيل — مرة واحدة فقط.

    لا يغيّر `enabled` ولا `status` لمصدر موجود: تعطيل مصدر قرار إداري
    يجب ألا يلغيه نبض وكيل كل دقيقة.
    """
    created = 0
    for info in payload.sources:
        if info.source_type not in _AGENT_SOURCE_TYPES:
            continue
        if info.original_format not in _ORIGINAL_FORMATS:
            continue
        key = _external_key(payload.agent_id, info.source_type, info.source_name)
        source = await session.scalar(
            select(LogSource).where(LogSource.external_key == key)
        )
        if source is not None:
            if source.deleted_at is None:
                source.collector_id = collector.id
                source.endpoint = source.endpoint or payload.hostname
                source.host = source.host or payload.hostname
            continue

        # Adopt a source pre-registered from the discovery scan instead of
        # creating a duplicate when the agent reports its first heartbeat.
        endpoint_candidates = {(payload.hostname or "").lower()}
        if payload.network and payload.network.primary and payload.network.primary.ip:
            endpoint_candidates.add(payload.network.primary.ip.lower())
        manual_source = await session.scalar(
            select(LogSource).where(
                LogSource.deleted_at.is_(None),
                LogSource.external_key.is_(None),
                LogSource.source_type == info.source_type,
                func.lower(LogSource.endpoint).in_(endpoint_candidates),
            )
        )
        if manual_source is not None:
            manual_source.external_key = key
            manual_source.collector_id = collector.id
            manual_source.collector_type = CollectorType.API_PUSH.value
            manual_source.protocol = SourceProtocol.TCP.value
            manual_source.endpoint = manual_source.endpoint or payload.hostname
            manual_source.host = manual_source.host or payload.hostname
            manual_source.status = SourceStatus.ACTIVE.value
            manual_source.configuration_status = ConfigurationStatus.VALIDATED.value
            manual_source.enabled = True
            manual_source.is_active = True
            manual_source.health_status = CollectorHealth.UNKNOWN.value
            logger.info(
                "agent_source_adopted",
                agent_id=payload.agent_id,
                source_type=info.source_type,
                source_id=str(manual_source.id),
            )
            continue

        source = LogSource(
            name=_source_display_name(payload.hostname, info.source_name),
            source_type=info.source_type,
            collector_type=CollectorType.API_PUSH.value,
            protocol=SourceProtocol.TCP.value,
            endpoint=payload.hostname,
            host=payload.hostname,
            collector_id=collector.id,
            external_key=key,
            original_format=info.original_format,
            status=SourceStatus.ACTIVE.value,
            configuration_status=ConfigurationStatus.VALIDATED.value,
            enabled=True,
            health_status=CollectorHealth.UNKNOWN.value,
            environment=Environment.PRODUCTION.value,
            is_active=True,
            notes="Auto-registered by SIME endpoint agent",
        )
        try:
            async with session.begin_nested():
                session.add(source)
                await session.flush()
            created += 1
        except IntegrityError:
            logger.warning(
                "agent_source_registration_conflict",
                agent_id=payload.agent_id,
                source_type=info.source_type,
                source_name=info.source_name,
            )
    return created


@router.post("/enroll")
async def agent_enroll(
    payload: AgentEnrollmentPayload,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    """يمنح الوكيل رمزاً خاصاً بجهازه — بلا رمز مشترك يكتبه المشغّل.

    الانضمام محمي بمفتاح على الخادم (`SIME_AGENT_ENROLLMENT_KEY` أو
    `SIME_AGENT_TOKEN`) وليس مفتوحاً: الوكيل لا يرى المفتاح أبداً، بل يحصل على
    رمز مشتق من معرّفه. إعادة الطلب تعيد نفس الرمز، فإعادة التثبيت تستعيد
    الاعتماد دون تدخل إداري. القيد الافتراضي: الشبكة الخاصة فقط.
    """
    logger.info(
        "agent_enroll_attempt",
        agent_id=payload.agent_id,
        hostname=payload.hostname,
        client=request.client.host if request.client else "unknown",
    )
    settings = get_settings().agent_ingest
    if not settings.enabled:
        raise HTTPException(status_code=503, detail="استقبال وكلاء SIME معطَّل")
    if not settings.enrollment_enabled:
        raise HTTPException(
            status_code=403,
            detail="الانضمام التلقائي معطَّل — استخدم الرمز المشترك أو فعّل SIME_AGENT_ENROLLMENT_ENABLED",
        )
    if settings.enrollment_lan_only and not _client_is_lan(request):
        raise HTTPException(
            status_code=403,
            detail="الانضمام التلقائي مسموح من الشبكة الخاصة فقط",
        )
    if not _AGENT_ID_PATTERN.fullmatch(payload.agent_id):
        raise HTTPException(
            status_code=422,
            detail="agent_id يجب أن يحتوي أحرفاً إنجليزية وأرقاماً و . _ - فقط",
        )
    master = settings.master_secret()
    if not master:
        raise HTTPException(
            status_code=503,
            detail=(
                "لا يوجد مفتاح انضمام على الخادم — اضبط SIME_AGENT_TOKEN "
                "أو SIME_AGENT_ENROLLMENT_KEY"
            ),
        )

    token = derive_agent_token(master, payload.agent_id)
    response.headers["Cache-Control"] = "no-store"
    logger.info(
        "agent_enrolled",
        agent_id=payload.agent_id,
        hostname=payload.hostname,
        platform=payload.platform,
        client=request.client.host if request.client else "unknown",
    )
    return {
        "ok": True,
        "agent_id": payload.agent_id,
        "token": token,
        "server_time": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "heartbeat_interval_seconds": settings.heartbeat_interval_seconds,
        "max_batch_records": settings.max_batch_records,
        "enrollment": "derived",
    }


@router.post("/heartbeat")
async def agent_heartbeat(
    payload: AgentHeartbeatPayload,
    request: Request,
    session: SessionDep,
    _authorize: AgentAuthorized,
) -> dict[str, Any]:
    """يسجّل الوكيل ومصادره، ويحدّث نبضته — أساس صحة المصادر في اللوحة."""
    _check_declared_agent(request, payload.agent_id)
    settings = get_settings().agent_ingest
    collector = await _upsert_collector(session, payload)
    registered = 0
    if settings.auto_register_sources and collector.deleted_at is None:
        registered = await _upsert_sources(session, payload, collector)
    await session.commit()

    logger.info(
        "agent_heartbeat",
        agent_id=payload.agent_id,
        hostname=payload.hostname,
        platform=payload.platform,
        sources=len(payload.sources),
        registered=registered,
    )
    return {
        "ok": True,
        "server_time": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "collector_id": payload.agent_id,
        "sources_declared": len(payload.sources),
        "sources_registered": registered,
        "heartbeat_interval_seconds": settings.heartbeat_interval_seconds,
        "max_batch_records": settings.max_batch_records,
        "network": _network_summary(payload.network),
    }


@router.post("/batch")
async def agent_batch(
    payload: AgentBatchPayload,
    request: Request,
    session: SessionDep,
    _authorize: AgentAuthorized,
) -> dict[str, Any]:
    """يستقبل دفعة أسطر من مصدر واحد ويعيد مصيرها الكامل للوكيل."""
    _check_declared_agent(request, payload.agent_id)
    _validate_source_type(payload.source_type)
    if payload.original_format not in _ORIGINAL_FORMATS:
        raise HTTPException(
            status_code=422,
            detail=f"original_format غير مدعوم: {payload.original_format}",
        )

    limit = get_settings().agent_ingest.max_batch_records
    if len(payload.lines) > limit:
        raise HTTPException(
            status_code=422,
            detail=f"حجم الدفعة يتجاوز الحد {limit} سطراً",
        )

    source_key = _external_key(payload.agent_id, payload.source_type, payload.source_name)
    source = await session.scalar(
        select(LogSource).where(
            LogSource.external_key == source_key,
            LogSource.deleted_at.is_(None),
        )
    )
    if source is None:
        source = await session.scalar(
            select(LogSource).where(
                LogSource.name == _source_display_name(payload.hostname, payload.source_name),
                LogSource.source_type == payload.source_type,
                LogSource.deleted_at.is_(None),
            )
        )

    results = await ingest_raw_lines(
        payload.lines,
        source_type=payload.source_type,
        session=session,
        collector_id=payload.agent_id,
        collector_type=CollectorType.API_PUSH.value,
        source_name=payload.source_name,
        source_ip=payload.source_ip,
        source_hostname=payload.hostname,
        source_id=str(source.id) if source is not None else None,
        original_format=payload.original_format,
    )

    # وصول دفعة دليل حياة حتى لو تأخرت النبضة التالية.
    now = datetime.now(UTC)
    if source is not None:
        source.last_seen = now
        source.last_event_at = now
        source.health_status = CollectorHealth.ACTIVE.value
    collector = await session.scalar(
        select(Collector).where(Collector.collector_id == payload.agent_id)
    )
    if collector is not None and collector.deleted_at is None:
        collector.last_heartbeat = now
        collector.status = CollectorHealth.ACTIVE.value
    await session.commit()

    logger.info(
        "agent_batch_ingested",
        agent_id=payload.agent_id,
        source_type=payload.source_type,
        source_name=payload.source_name,
        lines=len(payload.lines),
        raw_written=results["raw_written"],
        accepted=results["accepted"],
        quarantined=results["quarantined"],
        failed=results["failed"],
    )
    return {
        "ok": results["failed"] == 0 and results["raw_written"] == len(payload.lines),
        "server_time": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "total_lines": len(payload.lines),
        "raw_written": results["raw_written"],
        "accepted": results["accepted"],
        "quarantined": results["quarantined"],
        "failed": results["failed"],
        "alerts": results["alerts"],
        "invalid_details": results["invalid"],
    }

