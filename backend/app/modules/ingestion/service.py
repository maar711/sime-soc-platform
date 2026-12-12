"""محرك الجمع والتوحيد — يقرأ soc-raw-*، يوحّد، يتحقق، يكتب soc-events-*.

المسؤولية: تحويل السجلات الخام من العائلات المدعومة إلى أحداث ECS موحّدة
مفهرسة في `soc-events-*` — أو إرسال الفاسد منها إلى `soc-quarantine-*`.
لا توليد تنبيهات هنا (تلك مسؤولية محرك القواعد).
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import UTC, datetime
from typing import Any

import jsonschema
from sqlalchemy import func, select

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
from app.db.models.sources import Collector, LogSource
from app.modules.ingestion.pg_repository import (
    fetch_unprocessed_raw_from_db,
    mark_raw_processed_in_db,
    persist_quarantine_to_db,
    persist_raw_event_to_db,
)
from app.modules.ingestion.repository import (
    fetch_unprocessed_raw,
    index_quarantine,
    index_raw,
    mark_raw_processed,
)
from app.modules.normalization.service import normalize_raw_to_event
from app.modules.sources.ingestion_health import record_source_event

logger = get_logger(__name__)

# معرّفات خط الأنابيب من schema:
_RAW_SCHEMA_PATH = "raw-log.v1.schema.json"
_EVENT_SCHEMA_PATH = "normalized-event.v1.schema.json"


def _load_schema(name: str) -> dict[str, Any]:
    path = get_settings().repo_root / "schemas" / name
    if not path.exists():
        logger.error("schema_missing", path=str(path))
        raise FileNotFoundError(f"Required event schema is missing: {path}")
    try:
        schema = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        logger.error("schema_invalid_json", path=str(path), error=str(exc))
        raise RuntimeError(f"Required event schema is invalid JSON: {path}") from exc
    try:
        jsonschema.Draft202012Validator.check_schema(schema)
    except jsonschema.SchemaError as exc:
        logger.error("schema_invalid", path=str(path), error=str(exc))
        raise RuntimeError(f"Required event schema is invalid: {path}") from exc
    return schema


def _validate_against_schema(doc: dict[str, Any], schema_name: str) -> list[dict[str, Any]]:
    """يعيد قائمة أخطاء jsonschema (فارغة = صالح)."""
    schema = _load_schema(schema_name)
    validator = jsonschema.Draft202012Validator(
        schema,
        format_checker=jsonschema.FormatChecker(),
    )
    errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.path) or [""])
    return [
        {
            "path": "/" + "/".join(str(part) for part in error.path),
            "message": error.message,
        }
        for error in errors
    ]


def _generate_raw_id() -> str:
    """معرّف خام عشوائي — يحاكي نوع ULID (32 حرفاً سداسياً)."""
    return f"raw-{uuid.uuid4().hex}"


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _ensure_raw_fields(raw: dict[str, Any]) -> dict[str, Any]:
    """يُكمّل الحقول المطلوبة في السجل الخام — ويستبدل القيم الفارغة أيضاً.

    ``setdefault`` لا يكفي هنا: صفوف قاعدة البيانات قد تحمل ``None`` صريحاً
    (مثل ``collected_at`` أو ``collector_id``)، و``setdefault`` يترك ``None``
    كما هو. فيرفض مخطط ``raw-log.v1`` السجل ويُحجَر قبل أن يصل إلى التوحيد،
    فتظهر المعالجة كأنها متوقفة. لذلك نفحص القيمة الفعلية لا وجود المفتاح.
    """
    d = dict(raw)
    if not d.get("raw_id"):
        d["raw_id"] = _generate_raw_id()
    now = datetime.now(UTC).isoformat().replace("+00:00", "Z")

    if not d.get("received_at"):
        d["received_at"] = now
    if not d.get("collected_at"):
        d["collected_at"] = d["received_at"]

    if not d.get("collector_id"):
        d["collector_id"] = "unknown"
    collector_type = str(d.get("collector_type") or "")
    valid_collector_types = {str(item.value) for item in CollectorType}
    d["collector_type"] = (
        collector_type if collector_type in valid_collector_types else "manual"
    )

    if not d.get("source_type"):
        d["source_type"] = "unknown"
    if d.get("source_id") is not None:
        try:
            d["source_id"] = str(uuid.UUID(str(d["source_id"])))
        except (ValueError, TypeError):
            # المخطط يطلب UUID أو null؛ معرّف غير صالح لا يجوز أن يحجر السجل.
            d["source_id"] = None

    if not d.get("original"):
        d["original"] = ""
    if not d.get("original_format"):
        d["original_format"] = "plain"
    if not d.get("sha256"):
        d["sha256"] = _sha256(str(d.get("original") or ""))
    if not isinstance(d.get("processing"), dict):
        d["processing"] = {"status": "pending"}
    return d


def build_raw_envelope(
    original: str,
    *,
    source_type: str,
    raw_id: str | None = None,
    collector_id: str = "api_push",
    collector_type: str = "api_push",
    source_name: str | None = None,
    source_ip: str | None = None,
    source_hostname: str | None = None,
    source_id: str | None = None,
    original_format: str = "plain",
) -> dict[str, Any]:
    """يبني غلاف السجل الخام من سطر خام ونوع المصدر — مسار الإدراج المباشر."""
    now = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    return _ensure_raw_fields(
        {
            "raw_id": raw_id,
            "collector_id": collector_id,
            "collector_type": collector_type,
            "source_type": source_type,
            "source_name": source_name,
            "source_ip": source_ip,
            "source_hostname": source_hostname,
            "source_id": source_id,
            "collected_at": now,
            "received_at": now,
            "original": original,
            "original_format": original_format,
            "sha256": _sha256(original),
            "parsed": False,
            "processing": {"status": "pending"},
        }
    )


async def ingest_raw_lines(
    lines: list[str],
    *,
    source_type: str,
    session: Any | None = None,
    **extra: Any,
) -> dict[str, Any]:
    """يستقبل سطوراً خاماً، يبني الأغلفة، يكتب soc-raw-* ثم يمرر خط الأنابيب.

    مسار العرض/الاختبار والواجهة: سطور حقيقية تُكتب خاماً ثم تُوحَّد.
    `session` اختياري — عند تمريره يُولَّد تنبيه أوّلي للأحداث المطابقة.
    """
    results: dict[str, Any] = {
        "accepted": 0,
        "quarantined": 0,
        "raw_written": 0,
        "raw_indexed_es": 0,
        "event_written": 0,
        "alerts": 0,
        "failed": 0,
        "invalid": [],
    }

    for line in lines:
        if not line or not line.strip():
            continue
        envelope = build_raw_envelope(line, source_type=source_type, **extra)
        if await index_raw(envelope):
            results["raw_indexed_es"] += 1
        outcome = await process_raw_document(envelope, session=session)
        if session is not None:
            results["raw_written"] += 1
        if outcome["status"] == "valid":
            results["accepted"] += 1
            if outcome["event_indexed"]:
                results["event_written"] += 1
            if outcome.get("alert"):
                results["alerts"] += 1
        elif outcome["status"] == "invalid":
            results["quarantined"] += 1
            results["invalid"].append(
                {
                    "raw_id": envelope["raw_id"],
                    "reason": outcome.get("reason", "unknown"),
                    "validation_errors": outcome.get("errors", []),
                }
            )
        else:
            results["failed"] += 1
            results["invalid"].append(
                {
                    "raw_id": envelope["raw_id"],
                    "reason": outcome.get("reason", "processing_failed"),
                }
            )

    return results


async def process_raw_document(
    raw: dict[str, Any],
    *,
    session: Any | None = None,
    es_available: bool | None = None,
) -> dict[str, Any]:
    """خط الأنابيب الكامل لسجل خام واحد: توحيد → تحقق → فهرسة أو حجر.

    الخطوات:
      1. إنشاء event_id (UUIDv7)
      2. التوحيد (normalize_raw_to_event)
      3. التحقق من المخطط الموحّد
      4. الكتابة في soc-events-* أو soc-quarantine-*
      5. (اختياري) عند تمرير جلسة DB: تقييم القواعد وتوليد تنبيه أوّلي

    `session` و`es_available` اختياريان: يُمرَّران من مسار API (عندما يكون
    PG/ES جاهزين) ويُتركان فارغين في سياقات تمريرية لا تحتاج سجلات تنبيه.
    """
    raw = _ensure_raw_fields(raw)
    event_id = f"evt-{uuid.uuid5(uuid.NAMESPACE_URL, str(raw['raw_id'])).hex}"
    if session is not None:
        await persist_raw_event_to_db(session, raw)

    raw_errors = _validate_against_schema(raw, _RAW_SCHEMA_PATH)
    if raw_errors:
        return await _quarantine(
            raw,
            event_id=event_id,
            event=None,
            reason="raw_schema_invalid",
            errors=raw_errors,
            session=session,
        )

    event, _ = normalize_raw_to_event(raw, event_id)

    if event is None:
        return await _quarantine(
            raw,
            event_id=event_id,
            event=None,
            reason="normalization_failed",
            errors=[],
            session=session,
        )

    # إثراء هوية الأصل — قبل التحقق حتى يحمل الحدث الموحّد `soc.asset_id`
    # عند الكتابة. غياب الأصل ليس خطأ: الحدث يُحفظ بلا ربط، لكن الجهاز غير
    # المسجّل لا يظهر كعقدة في خريطة الأجهزة ولا يُنسب إليه تنبيه.
    if session is not None:
        try:
            from app.modules.assets.enrichment import enrich_event_from_db

            await enrich_event_from_db(session, event)
        except Exception as exc:
            logger.warning("asset_enrichment_failed", event_id=event_id, error=str(exc))

    # تحقق من المخطط:
    errors = _validate_against_schema(event, _EVENT_SCHEMA_PATH)
    if errors:
        event["pipeline"]["validation_status"] = "invalid"
        event["pipeline"]["quality_score"] = max(0, 100 - len(errors) * 5)
        return await _quarantine(
            raw,
            event_id=event_id,
            event=event,
            reason="schema_invalid",
            errors=errors,
            session=session,
        )

    # صالح — كتابة مركزية إلزامية في PostgreSQL (مخزن SIME الأساسي)
    event_copy: dict[str, Any] = {"event_indexed_pg": False, "reason": None}
    if event["pipeline"].get("parse_ok") and not event["pipeline"].get("dropped_fields"):
        event["pipeline"]["validation_status"] = "valid"
    else:
        event["pipeline"]["validation_status"] = "partial"
    if "validated" not in event["pipeline"]["stages"]:
        event["pipeline"]["stages"].append("validated")

    if session is not None:
        event["pipeline"]["stages"].append("pg_persisted")
        try:
            from app.modules.events.pg_repository import persist_event_to_db

            _, inserted = await persist_event_to_db(session, event=event, raw_message=raw.get("original"))
            event_copy["event_indexed_pg"] = True
            event_copy["inserted"] = inserted
        except Exception as exc:
            # فشل كتابة PG يُسجَّل — الحدث لا يُسقَط، ويُبلَّغ كفشل ظاهر
            logger.error("pg_persist_failed", event_id=event_id, error=str(exc))
            event_copy["event_indexed_pg"] = False
            event_copy["reason"] = "pg_persist_failed"
            event["pipeline"]["stages"].remove("pg_persisted")

    # كتابة Elasticsearch — اختيارية: عند توفره يُكتب هناك أيضاً للتحليل النصي
    # العميق، وعند غيابه تبقى PostgreSQL المخزن الوحيد (لا يسقط الحدث).
    es_indexed = False
    if es_available is not False:
        es_indexed = await asyncio_optional_index(event)

    # توليد التنبيه الأوّلي (عند توفر جلسة DB)
    alert_outcome: dict[str, Any] | None = None
    event_persisted = event_copy["event_indexed_pg"] if session is not None else es_indexed
    if session is not None and event_persisted:
        try:
            from app.modules.rules.engine import create_alert_from_event

            alert_outcome = await create_alert_from_event(
                session, event, es_available=(es_available if es_available is not None else True)
            )
        except Exception as exc:
            # فشل التوليد لا يُسقط الحدث — يبقى مُفهرساً ويُسجَّل سبب فشل التنبيه
            logger.warning("alert_generation_failed", event_id=event_id, error=str(exc))

    if event_persisted:
        if session is not None:
            await mark_raw_processed_in_db(
                session,
                raw_id=str(raw["raw_id"]),
                status="normalized",
                event_id=event_id,
            )
            # صحة المصدر تُشتق من حدث فعلي وصل، لا من صف إعداد موجود.
            await record_source_event(session, raw)
        await mark_raw_processed(
            raw,
            status="processed",
            event_id=event_id,
            parsed=bool(event["pipeline"].get("parse_ok")),
        )

    return {
        "event_indexed": event_persisted,
        "event_indexed_pg": event_copy["event_indexed_pg"],
        "event_indexed_es": es_indexed,
        "pg_reason": event_copy["reason"],
        "event_id": event_id,
        "alert": alert_outcome,
        "quality_status": event["pipeline"]["validation_status"],
        "status": "valid" if event_persisted else "storage_failed",
        "reason": None if event_persisted else event_copy["reason"] or "event_not_persisted",
    }


async def asyncio_optional_index(event: dict[str, Any]) -> bool:
    """يكتب حدثاً إلى soc-events-* إن توفر ES — بلا إسقاط الحدث عند غيابه."""
    from app.modules.ingestion.repository import index_event

    try:
        return await index_event(event)
    except Exception as exc:
        logger.warning("es_index_skipped", event_id=event.get("event_id"), error=str(exc))
        return False


def _quarantine_record(
    raw: dict[str, Any],
    reason: str,
    event: dict[str, Any] | None,
    errors: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """يبني سجل حجر (DLQ) من سجل خام وسببه."""
    return {
        "@timestamp": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "raw_ref": raw.get("raw_id"),
        "event_id": (event or {}).get("event_id"),
        "reason": reason,
        "source_type": raw.get("source_type"),
        "validation_errors": [error["message"] for error in (errors or [])],
        "original": raw.get("original"),
        "sha256": raw.get("sha256"),
        "quarantine": {
            "stage": "normalization",
            "reason": reason,
        },
    }


async def _quarantine(
    raw: dict[str, Any],
    *,
    event_id: str,
    event: dict[str, Any] | None,
    reason: str,
    errors: list[dict[str, Any]],
    session: Any | None,
) -> dict[str, Any]:
    record = _quarantine_record(raw, reason, event, errors)
    if session is not None:
        await persist_quarantine_to_db(
            session,
            raw=raw,
            event_id=event_id,
            event=event,
            reason=reason,
            errors=errors,
        )
        await mark_raw_processed_in_db(
            session,
            raw_id=str(raw["raw_id"]),
            status="quarantined",
            event_id=event_id,
            processing_error=reason,
        )
    if await index_quarantine(record):
        await mark_raw_processed(raw, status="quarantined", event_id=event_id)
    return {
        "status": "invalid",
        "reason": reason,
        "event_indexed": False,
        "errors": errors,
    }


_SYSLOG_HOST_RE = re.compile(r"/remote/([^/]+)/[^/]+\.log$")
_VALID_SOURCE_TYPES = {member.value for member in SourceType}
_VALID_SOURCE_TYPES.add("network_device")


def _is_syslog_raw(raw: dict[str, Any]) -> bool:
    return (
        str(raw.get("collector_id") or "") == "syslog-ng"
        or str(raw.get("collector_type") or "") == CollectorType.SYSLOG_NG.value
    )


def _syslog_sender_host(raw: dict[str, Any]) -> str | None:
    """Recover the sender name from the syslog-ng file path.

    syslog-ng writes ``/var/log/remote/<HOST>/<date>.log`` and Filebeat keeps
    ``log.file.path`` on the raw document. The host segment is what identifies
    the device, so a source can be created for it without any manual setup.
    """
    direct = raw.get("source_hostname") or raw.get("syslog_host")
    if isinstance(direct, str) and direct.strip():
        return direct.strip()

    path: Any = None
    log = raw.get("log")
    if isinstance(log, dict):
        file_info = log.get("file")
        if isinstance(file_info, dict):
            path = file_info.get("path")
    if not path:
        path = raw.get("log.file.path")
    if isinstance(path, str):
        match = _SYSLOG_HOST_RE.search(path)
        if match:
            return match.group(1).strip()
    return None


async def _ensure_syslog_source(
    session: Any,
    *,
    host: str,
    source_type: str,
    original_format: str,
) -> str | None:
    """Create/refresh one source per syslog sender so it shows in Sources."""
    now = datetime.now(UTC)
    collector = await session.scalar(
        select(Collector).where(Collector.collector_id == "syslog-ng")
    )
    if collector is None:
        collector = Collector(
            collector_id="syslog-ng",
            name="Syslog-ng receiver",
            type=CollectorType.SYSLOG_NG.value,
            host="platform",
            expected_interval_sec=60,
            last_heartbeat=now,
            status=CollectorHealth.ACTIVE.value,
            is_active=True,
            notes="Auto-registered syslog receiver",
        )
        session.add(collector)
        await session.flush()
    else:
        collector.last_heartbeat = now
        collector.status = CollectorHealth.ACTIVE.value
        collector.is_active = True

    key = f"syslog:{host.lower()}:{source_type}"[:255]
    source = await session.scalar(
        select(LogSource).where(LogSource.external_key == key)
    )
    if source is not None and source.deleted_at is not None:
        # Respect an explicit deletion; do not resurrect a removed source.
        await session.commit()
        return None

    if source is None:
        # A device may have been registered manually from the discovery page.
        # Adopt that row instead of creating a duplicate when its first syslog
        # event arrives: prefer the same family, otherwise the first manual row
        # for this endpoint that has not received events yet.
        manual_sources = (
            await session.execute(
                select(LogSource).where(
                    LogSource.deleted_at.is_(None),
                    LogSource.external_key.is_(None),
                    func.lower(LogSource.endpoint) == host.lower(),
                )
            )
        ).scalars().all()
        if manual_sources:
            source = next(
                (item for item in manual_sources if item.source_type == source_type),
                None,
            )
            if source is None:
                source = next(
                    (item for item in manual_sources if item.last_event_at is None),
                    None,
                )
        if source is not None:
            source.source_type = source_type
            source.collector_type = CollectorType.SYSLOG_NG.value
            source.protocol = SourceProtocol.UDP.value
            source.collector_id = collector.id
            source.external_key = key
            source.host = source.host or host[:255]
            source.status = SourceStatus.ACTIVE.value
            source.configuration_status = ConfigurationStatus.VALIDATED.value
            source.enabled = True
            source.health_status = CollectorHealth.ACTIVE.value
            source.is_active = True
            logger.info(
                "syslog_source_adopted",
                host=host,
                source_type=source_type,
                source_id=str(source.id),
            )
        else:
            source = LogSource(
                name=f"{host} @ syslog"[:128],
                source_type=source_type,
                collector_type=CollectorType.SYSLOG_NG.value,
                protocol=SourceProtocol.UDP.value,
                endpoint=host[:255],
                host=host[:255],
                collector_id=collector.id,
                external_key=key,
                original_format=(
                    original_format
                    if original_format in {m.value for m in OriginalFormat}
                    else OriginalFormat.SYSLOG_RFC3164.value
                ),
                status=SourceStatus.ACTIVE.value,
                configuration_status=ConfigurationStatus.VALIDATED.value,
                enabled=True,
                health_status=CollectorHealth.ACTIVE.value,
                environment=Environment.PRODUCTION.value,
                is_active=True,
                notes="Auto-registered from syslog",
            )
            session.add(source)
            await session.flush()
            logger.info("syslog_source_registered", host=host, source_type=source_type)
    else:
        source.collector_id = collector.id
        source.endpoint = source.endpoint or host[:255]
        source.host = source.host or host[:255]
        source.is_active = True

    source.last_event_at = now
    source.last_seen = now
    source.health_status = CollectorHealth.ACTIVE.value
    source_id = str(source.id)
    await session.commit()
    return source_id


async def run_pipeline_once(
    limit: int = 100,
    *,
    session: Any | None = None,
) -> dict[str, Any]:
    """حلقة معالجة دورية: يقرأ أحدث soc-raw-* ويعالج ما لم يُعالَج.

    تُستدعى من مهام خلفية أو من `POST /ingest/pipeline/run`. عند تمرير
    `session` يُولَّد تنبيه أوّلي للأحداث المطابقة.
    """
    raw_docs: list[dict[str, Any]] = []
    if session is not None:
        raw_docs = await fetch_unprocessed_raw_from_db(session, limit=limit)
    if not raw_docs:
        raw_docs = await fetch_unprocessed_raw(limit=limit)
    stats = {"scanned": len(raw_docs), "valid": 0, "invalid": 0, "skipped": 0, "failed": 0, "alerts": 0}
    syslog_hosts: set[str] = set()
    for raw in raw_docs:
        if session is not None and _is_syslog_raw(raw):
            host = _syslog_sender_host(raw)
            if host:
                # Make the sender identifiable to record_source_event even when
                # only the first document of this batch creates the row.
                raw["source_hostname"] = host
                raw["source_name"] = raw.get("source_name") or host
                host_key = host.lower()
                if host_key not in syslog_hosts:
                    syslog_hosts.add(host_key)
                    source_type = str(raw.get("source_type") or "network_device")
                    if source_type not in _VALID_SOURCE_TYPES:
                        source_type = "network_device"
                    try:
                        source_id = await _ensure_syslog_source(
                            session,
                            host=host,
                            source_type=source_type,
                            original_format=str(
                                raw.get("original_format") or "syslog_rfc3164"
                            ),
                        )
                        if source_id:
                            raw["source_id"] = source_id
                    except Exception as exc:
                        await session.rollback()
                        logger.warning(
                            "syslog_source_registration_failed",
                            host=host,
                            error=str(exc),
                        )
        try:
            outcome = await process_raw_document(raw, session=session)
        except Exception as exc:
            # سجل واحد فاسد لا يجب أن يوقف الدفعة كلها. بدون هذا العزل يبقى
            # أول صفٍّ يرمي استثناءً في مقدمة الطابور ويُعاد كل 15 ثانية،
            # فلا تُعالج أي سجلات أحدث — وهو ما يظهر كـ«المعالجة لا تتم».
            stats["failed"] += 1
            logger.error(
                "pipeline_raw_failed",
                raw_id=raw.get("raw_id"),
                error_type=type(exc).__name__,
                error=str(exc),
            )
            if session is not None and raw.get("raw_id"):
                try:
                    await session.rollback()
                    await mark_raw_processed_in_db(
                        session,
                        raw_id=str(raw["raw_id"]),
                        status="failed",
                        processing_error=f"{type(exc).__name__}: {exc}",
                    )
                except Exception as mark_exc:
                    await session.rollback()
                    logger.warning(
                        "pipeline_raw_failure_state_unrecorded",
                        raw_id=raw.get("raw_id"),
                        error_type=type(mark_exc).__name__,
                    )
            continue
        if outcome["status"] == "valid":
            stats["valid"] += 1
            if outcome.get("alert"):
                stats["alerts"] += 1
        elif outcome["status"] == "invalid":
            stats["invalid"] += 1
        else:
            stats["skipped"] += 1
    return stats
