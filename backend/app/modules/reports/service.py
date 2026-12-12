"""محرّك التقارير الموحّد لمنصة SIME.

الوحدة تبني تقارير من السجلات (الأحداث الموحّدة) ومن مخرجات التسليم إلى
المنصتين الثانية والثالثة، وتصدّرها بصيغ JSON و CSV و PDF و PowerPoint،
مع نسخ احتياطية NDJSON/ZIP قابلة للتنزيل أو الحفظ على الخادم.

المبدأ الحاكم: كل تقرير يمرّ عبر «نموذج السجل الموحّد» نفسه، حتى تخرج
كل الصيغ بنفس ترتيب الحقول ونفس المعاني. الصيغ المتخصصة P2/P3 إضافات
فوق هذا النموذج لا بدائل عنه.
"""

from __future__ import annotations

import asyncio
import csv
import io
import json
import uuid
import zipfile
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any

from sqlalchemy import String, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.db.models import AlertState, NormalizedEvent
from app.db.models.handoff import HandoffSubscription

MAX_EXPORT_EVENTS = 100_000
MAX_EXPORT_ALERTS = 50_000
MAX_REPORT_DETAIL = 5_000
PLATFORM_VERSION = "2.0.0"
SCHEMA_VERSION = "sime-export.v1"
REPORT_SCHEMA = "sime-report.v2"

REPORT_TYPES: dict[str, dict[str, Any]] = {
    "summary": {
        "title": "التقرير الملخّص",
        "short": "ملخص",
        "description": "مؤشرات إجمالية وتوزيعات وأبرز الأحداث والتنبيهات.",
        "formats": ["pdf", "pptx", "xlsx", "json", "csv"],
        "granularities": ["day", "week", "month"],
        "icon": "◈",
    },
    "detailed": {
        "title": "التقرير التفصيلي المفهرس",
        "short": "تفصيلي",
        "description": "ملخص + تفصيل يومي/أسبوعي/ساعي + سجلات وتنبيهات كاملة.",
        "formats": ["pdf", "pptx", "xlsx", "json", "csv"],
        "granularities": ["hour", "day", "week", "month"],
        "icon": "▦",
    },
    "p2": {
        "title": "تقرير مخرجات المنصة 2 — صيد التهديدات",
        "short": "P2",
        "description": "تكتيكات وتقنيات MITRE ATT&CK ومؤشرات التهديد بصيغة صيد التهديدات.",
        "formats": ["pdf", "pptx", "xlsx", "json", "csv", "ndjson"],
        "granularities": ["day", "week", "month"],
        "icon": "◉",
    },
    "p3": {
        "title": "تقرير مخرجات المنصة 3 — التحليل الجنائي",
        "short": "P3",
        "description": "الملفات والعمليات والـ Registry و DNS/HTTP والتسلسل الزمني الجنائي.",
        "formats": ["pdf", "pptx", "xlsx", "json", "csv", "ndjson"],
        "granularities": ["hour", "day", "week", "month"],
        "icon": "⌖",
    },
    "backup": {
        "title": "النسخة الاحتياطية الشاملة",
        "short": "نسخة احتياطية",
        "description": "أحداث وتنبيهات وبيانات وصفية في NDJSON أو أرشيف ZIP.",
        "formats": ["ndjson", "zip"],
        "granularities": [],
        "icon": "⛁",
    },
}

FORMATS: dict[str, dict[str, str]] = {
    "pdf": {"label": "PDF", "extension": "pdf", "media": "application/pdf"},
    "pptx": {
        "label": "PowerPoint",
        "extension": "pptx",
        "media": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    },
    "xlsx": {
        "label": "Excel",
        "extension": "xlsx",
        "media": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    },
    "json": {"label": "JSON", "extension": "json", "media": "application/json; charset=utf-8"},
    "csv": {"label": "CSV", "extension": "csv", "media": "text/csv; charset=utf-8"},
    "ndjson": {"label": "NDJSON", "extension": "ndjson", "media": "application/x-ndjson; charset=utf-8"},
    "zip": {"label": "ZIP", "extension": "zip", "media": "application/zip"},
}

GRANULARITIES: dict[str, dict[str, str]] = {
    "hour": {"label": "ساعي", "unit": "hour"},
    "day": {"label": "يومي", "unit": "day"},
    "week": {"label": "أسبوعي", "unit": "week"},
    "month": {"label": "شهري", "unit": "month"},
}

UNIFIED_RECORD_FIELDS: list[dict[str, Any]] = [
    {"name": "event_id", "label": "معرّف الحدث", "type": "string", "required": True, "description": "UUIDv7 مستقر عبر خط المعالجة."},
    {"name": "timestamp", "label": "وقت الحدث", "type": "datetime", "required": True, "description": "وقت الوقوع بتوقيت UTC بصيغة ISO 8601."},
    {"name": "ingested_at", "label": "وقت الاستقبال", "type": "datetime", "required": False, "description": "وقت دخول الحدث إلى المنصة."},
    {"name": "source_type", "label": "عائلة المصدر", "type": "string", "required": True, "description": "windows | linux | network_device | firewall | web_server | application | dns | dhcp | vpn."},
    {"name": "source_name", "label": "اسم المصدر", "type": "string", "required": False, "description": "مثل sshd أو nginx."},
    {"name": "hostname", "label": "المضيف", "type": "string", "required": False, "description": "اسم الجهاز أو المضيف."},
    {"name": "asset_id", "label": "معرّف الأصل", "type": "string", "required": False, "description": "ربط الحدث بمخزون الأصول."},
    {"name": "username", "label": "المستخدم", "type": "string", "required": False, "description": "الحساب المرتبط بالحدث."},
    {"name": "source_ip", "label": "IP المصدر", "type": "string", "required": False, "description": "عنوان المصدر."},
    {"name": "destination_ip", "label": "IP الوجهة", "type": "string", "required": False, "description": "عنوان الوجهة."},
    {"name": "event_category", "label": "الفئة", "type": "string", "required": False, "description": "authentication | network | process ..."},
    {"name": "event_action", "label": "الفعل", "type": "string", "required": False, "description": "الفعل الأمني الموحّد."},
    {"name": "event_outcome", "label": "النتيجة", "type": "string", "required": False, "description": "success | failure | unknown."},
    {"name": "severity", "label": "درجة الخطورة", "type": "integer", "required": True, "description": "1-15."},
    {"name": "severity_label", "label": "تصنيف الخطورة", "type": "string", "required": False, "description": "informational | low | medium | high | critical."},
    {"name": "rule_id", "label": "معرّف القاعدة", "type": "string", "required": False, "description": "القاعدة التي أنتجت التنبيه إن وُجدت."},
    {"name": "quality_status", "label": "جودة المعالجة", "type": "string", "required": True, "description": "complete | partial | unparsed."},
    {"name": "message", "label": "الرسالة", "type": "string", "required": False, "description": "الرسالة الأصلية/الموحّدة المختصرة."},
    {"name": "raw_ref", "label": "مرجع السجل الخام", "type": "string", "required": False, "description": "رابط السجل الخام لبصمة السلامة."},
]

P2_RECORD_FIELDS: list[dict[str, Any]] = [
    {"name": "event_id", "label": "معرّف الحدث", "type": "string", "required": True, "description": "هوية الحدث."},
    {"name": "@timestamp", "label": "وقت الحدث", "type": "datetime", "required": True, "description": "ISO 8601 UTC."},
    {"name": "host", "label": "المضيف", "type": "object", "required": False, "description": "name/ip/os."},
    {"name": "network", "label": "الشبكة", "type": "object", "required": False, "description": "direction/protocol/community_id/bytes/packets."},
    {"name": "source", "label": "المصدر", "type": "object", "required": False, "description": "ip/port/geo/as."},
    {"name": "destination", "label": "الوجهة", "type": "object", "required": False, "description": "ip/port/geo."},
    {"name": "process", "label": "العملية", "type": "object", "required": False, "description": "name/pid/command_line/hash."},
    {"name": "rule", "label": "القاعدة", "type": "object", "required": False, "description": "id/name/category/tags."},
    {"name": "mitre", "label": "MITRE ATT&CK", "type": "object", "required": False, "description": "tactics/techniques."},
    {"name": "threat_indicators", "label": "مؤشرات التهديد", "type": "array", "required": False, "description": "IOC المرتبطة بالحدث."},
    {"name": "threat_group", "label": "مجموعة التهديد", "type": "object", "required": False, "description": "CTI group."},
    {"name": "message", "label": "الرسالة", "type": "string", "required": False, "description": "ملخص الحدث."},
]

P3_RECORD_FIELDS: list[dict[str, Any]] = [
    {"name": "event_id", "label": "معرّف الحدث", "type": "string", "required": True, "description": "هوية الحدث."},
    {"name": "@timestamp", "label": "وقت الحدث", "type": "datetime", "required": True, "description": "ISO 8601 UTC."},
    {"name": "host", "label": "الجهاز", "type": "object", "required": False, "description": "name/ip/os/architecture/mac."},
    {"name": "user", "label": "المستخدم", "type": "object", "required": False, "description": "name/group/effective/target."},
    {"name": "process", "label": "العملية", "type": "object", "required": False, "description": "سلسلة العمليات والهاش والتوقيع."},
    {"name": "file", "label": "الملف", "type": "object", "required": False, "description": "name/path/hash/mtime/ctime."},
    {"name": "registry", "label": "Registry", "type": "object", "required": False, "description": "key/value/hive."},
    {"name": "dns", "label": "DNS", "type": "object", "required": False, "description": "question/answers/type."},
    {"name": "http", "label": "HTTP", "type": "object", "required": False, "description": "request/response/version."},
    {"name": "_forensic_timeline", "label": "التسلسل الجنائي", "type": "object", "required": False, "description": "event_time/ingest_time/latency_seconds."},
    {"name": "message", "label": "الرسالة", "type": "string", "required": False, "description": "ملخص الحدث."},
]


def report_catalog_service() -> dict[str, Any]:
    return {
        "schema": REPORT_SCHEMA,
        "reports": [
            {"id": key, **value} for key, value in REPORT_TYPES.items()
        ],
        "formats": FORMATS,
        "granularities": GRANULARITIES,
        "unified_record_form": UNIFIED_RECORD_FIELDS,
    }


def record_schema_service() -> dict[str, Any]:
    return {
        "schema": REPORT_SCHEMA,
        "unified": {"name": "normalized-event.v1", "fields": UNIFIED_RECORD_FIELDS},
        "p2": {"name": "p2-threat-hunting.v1", "fields": P2_RECORD_FIELDS},
        "p3": {"name": "p3-forensics.v1", "fields": P3_RECORD_FIELDS},
    }


def _event_core(event: NormalizedEvent) -> dict[str, Any]:
    p = event.payload or {}
    return {
        "event_id": event.event_id,
        "@timestamp": event.event_timestamp.isoformat(),
        "source_type": event.source_type,
        "hostname": event.hostname,
        "source_ip": event.source_ip,
        "destination_ip": event.destination_ip,
        "severity": event.severity_label or str(event.severity),
        "message": p.get("message") or event.raw_message or "",
    }


def _event_unified(event: NormalizedEvent) -> dict[str, Any]:
    p = event.payload or {}
    return {
        "event_id": event.event_id,
        "timestamp": event.event_timestamp.isoformat() if event.event_timestamp else None,
        "ingested_at": event.created_at.isoformat() if event.created_at else None,
        "source_type": event.source_type,
        "source_name": event.source_name,
        "hostname": event.hostname,
        "asset_id": event.asset_id,
        "username": event.username,
        "source_ip": event.source_ip,
        "destination_ip": event.destination_ip,
        "event_category": event.event_category,
        "event_action": event.event_action,
        "event_outcome": event.event_outcome,
        "severity": event.severity,
        "severity_label": event.severity_label,
        "rule_id": event.rule_id,
        "quality_status": event.quality_status,
        "message": (p.get("message") or event.raw_message or "")[:1000],
        "raw_ref": event.raw_ref,
    }


def _event_full(event: NormalizedEvent) -> dict[str, Any]:
    return event.payload or {}


def _event_p2(event: NormalizedEvent) -> dict[str, Any]:
    p = event.payload or {}
    rule = p.get("rule") or {}
    threat = p.get("threat") or {}
    network = p.get("network") or {}
    process = p.get("process") or {}
    source = p.get("source") or {}
    destination = p.get("destination") or {}
    raw_tactics = threat.get("tactic")
    tactic_items = raw_tactics if isinstance(raw_tactics, list) else [raw_tactics] if raw_tactics else []
    raw_techniques = threat.get("technique")
    technique_items = (
        raw_techniques if isinstance(raw_techniques, list) else [raw_techniques] if raw_techniques else []
    )
    return {
        "event_id": event.event_id,
        "@timestamp": event.event_timestamp.isoformat(),
        "schema": SCHEMA_VERSION,
        "export_format": "p2_threat_hunting",
        "event": {
            "category": p.get("event", {}).get("category") or [],
            "type": p.get("event", {}).get("type") or [],
            "action": p.get("event", {}).get("action"),
            "outcome": p.get("event", {}).get("outcome"),
            "severity": event.severity,
            "risk_score": p.get("event", {}).get("risk_score"),
        },
        "host": {
            "name": event.hostname,
            "ip": source.get("ip") or event.source_ip,
            "os": {
                "name": p.get("host", {}).get("os", {}).get("name"),
                "version": p.get("host", {}).get("os", {}).get("version"),
            },
        },
        "network": {
            "direction": network.get("direction"),
            "transport": network.get("transport"),
            "protocol": network.get("protocol"),
            "community_id": network.get("community_id"),
            "bytes": network.get("bytes"),
            "packets": network.get("packets"),
        },
        "source": {
            "ip": source.get("ip") or event.source_ip,
            "port": source.get("port"),
            "geo": source.get("geo"),
            "as": source.get("as"),
        },
        "destination": {
            "ip": destination.get("ip") or event.destination_ip,
            "port": destination.get("port"),
            "geo": destination.get("geo"),
        },
        "process": {
            "name": process.get("name"),
            "pid": process.get("pid"),
            "command_line": process.get("command_line"),
            "parent": {
                "name": process.get("parent", {}).get("name"),
                "pid": process.get("parent", {}).get("pid"),
            },
            "hash": process.get("hash"),
        },
        "user": p.get("user") or {},
        "rule": {
            "id": event.rule_id,
            "name": rule.get("name"),
            "description": rule.get("description"),
            "category": rule.get("category"),
            "tags": rule.get("tags") or [],
        },
        "mitre": {
            "tactics": [t.get("name") for t in tactic_items if isinstance(t, dict)],
            "techniques": [
                {
                    "id": t.get("id"),
                    "name": t.get("name"),
                    "subtechnique": t.get("subtechnique", {}).get("id"),
                }
                for t in technique_items
                if isinstance(t, dict)
            ],
        },
        "threat_indicators": p.get("threat_indicators") or [],
        "threat_group": threat.get("group") or {},
        "threat_software": threat.get("software") or {},
        "collector": p.get("collector"),
        "source_type": event.source_type,
        "raw_ref": event.raw_ref,
        "message": p.get("message") or "",
        "labels": p.get("labels") or {},
    }


def _event_p3(event: NormalizedEvent) -> dict[str, Any]:
    p = event.payload or {}
    file_data = p.get("file") or {}
    process = p.get("process") or {}
    registry = p.get("registry") or {}
    dns = p.get("dns") or {}
    http = p.get("http") or {}
    latency = None
    if event.created_at and event.event_timestamp:
        latency = round((event.created_at - event.event_timestamp).total_seconds(), 2)
    return {
        "event_id": event.event_id,
        "@timestamp": event.event_timestamp.isoformat(),
        "schema": SCHEMA_VERSION,
        "export_format": "p3_forensics",
        "ingested_at": event.created_at.isoformat() if event.created_at else None,
        "event": {
            "category": p.get("event", {}).get("category") or [],
            "type": p.get("event", {}).get("type") or [],
            "action": p.get("event", {}).get("action"),
            "outcome": p.get("event", {}).get("outcome"),
            "original": p.get("event", {}).get("original"),
            "sequence": p.get("event", {}).get("sequence"),
        },
        "host": {
            "name": event.hostname,
            "ip": event.source_ip,
            "os": p.get("host", {}).get("os") or {},
            "architecture": p.get("host", {}).get("architecture"),
            "domain": p.get("host", {}).get("domain"),
            "mac": p.get("host", {}).get("mac"),
        },
        "user": {
            **(p.get("user") or {}),
            "group": p.get("user", {}).get("group") if p.get("user") else None,
            "effective": p.get("user", {}).get("effective") if p.get("user") else None,
            "target": p.get("user", {}).get("target") if p.get("user") else None,
        },
        "process": {
            "name": process.get("name"),
            "pid": process.get("pid"),
            "ppid": process.get("ppid"),
            "command_line": process.get("command_line"),
            "args": process.get("args") or [],
            "executable": process.get("executable"),
            "working_directory": process.get("working_directory"),
            "start": process.get("start"),
            "hash": process.get("hash") or {},
            "code_signature": process.get("code_signature") or {},
            "parent": process.get("parent") or {},
        },
        "file": {
            "name": file_data.get("name"),
            "path": file_data.get("path"),
            "extension": file_data.get("extension"),
            "size": file_data.get("size"),
            "hash": file_data.get("hash") or {},
            "mtime": file_data.get("mtime"),
            "ctime": file_data.get("ctime"),
            "owner": file_data.get("owner"),
            "attributes": file_data.get("attributes") or [],
        },
        "registry": {
            "key": registry.get("key"),
            "value": registry.get("value") or {},
            "hive": registry.get("hive"),
        },
        "source": {
            "ip": event.source_ip,
            "port": p.get("source", {}).get("port"),
        },
        "destination": {
            "ip": event.destination_ip,
            "port": p.get("destination", {}).get("port"),
        },
        "dns": {
            "question": dns.get("question") or {},
            "answers": dns.get("answers") or [],
            "type": dns.get("type"),
        },
        "http": {
            "request": http.get("request") or {},
            "response": http.get("response") or {},
            "version": http.get("version"),
        },
        "rule": {
            "id": event.rule_id,
            "name": (p.get("rule") or {}).get("name"),
            "tags": (p.get("rule") or {}).get("tags") or [],
        },
        "source_type": event.source_type,
        "raw_ref": event.raw_ref,
        "message": p.get("message") or "",
        "labels": p.get("labels") or {},
        "_forensic_timeline": {
            "event_time": event.event_timestamp.isoformat(),
            "ingest_time": event.created_at.isoformat() if event.created_at else None,
            "latency_seconds": latency,
        },
    }


def _format_event(event: NormalizedEvent, fmt: str) -> dict[str, Any]:
    if fmt == "core":
        return _event_core(event)
    if fmt == "p2":
        return _event_p2(event)
    if fmt == "p3":
        return _event_p3(event)
    return _event_full(event)


def _alert_unified(alert: AlertState) -> dict[str, Any]:
    # مفتاح إزالة التكرار يحمل (rule|source_ip|host) — نستخرج منه طرفي
    # الحادثة حتى يوضّح التقرير «من أين» و«على أي أصل» دون استعلام إضافي.
    dedup_parts = (alert.dedup_key or "").split("|")
    source_ip = dedup_parts[1] if len(dedup_parts) >= 3 else None
    asset_host = dedup_parts[2] if len(dedup_parts) >= 3 else None
    return {
        "alert_id": alert.alert_id,
        "event_id": alert.event_id,
        "rule_id": alert.rule_id,
        "rule_level": alert.rule_level,
        "title": alert.title,
        "description": alert.description,
        "severity": alert.severity,
        "severity_score": alert.severity_score,
        "risk_score": alert.risk_score,
        "confidence": alert.confidence,
        "status": alert.status,
        "occurrence_count": alert.occurrence_count,
        "first_seen": alert.first_seen.isoformat() if alert.first_seen else None,
        "last_seen": alert.last_seen.isoformat() if alert.last_seen else None,
        "source_ip": source_ip if source_ip not in {"", "unknown"} else None,
        "asset_host": asset_host if asset_host not in {"", "unknown"} else None,
        "asset_id": str(alert.asset_id) if alert.asset_id else None,
        "tags": alert.tags or [],
        "sla_breached": alert.sla_breached,
        "sla_due_at": alert.sla_due_at.isoformat() if alert.sla_due_at else None,
    }


def _alert_dict(alert: AlertState) -> dict[str, Any]:
    return _alert_unified(alert)


def _event_conditions(
    time_from: datetime,
    time_to: datetime,
    source_types: list[str] | None = None,
) -> list[Any]:
    conditions: list[Any] = [
        NormalizedEvent.event_timestamp >= time_from,
        NormalizedEvent.event_timestamp <= time_to,
    ]
    if source_types:
        conditions.append(NormalizedEvent.source_type.in_(source_types))
    return conditions


def _alert_conditions(time_from: datetime, time_to: datetime) -> list[Any]:
    return [AlertState.first_seen >= time_from, AlertState.first_seen <= time_to]


async def _fetch_events(
    session: AsyncSession,
    *,
    time_from: datetime,
    time_to: datetime,
    source_types: list[str] | None = None,
    limit: int = MAX_EXPORT_EVENTS,
) -> tuple[list[NormalizedEvent], bool]:
    stmt = (
        select(NormalizedEvent)
        .where(*_event_conditions(time_from, time_to, source_types))
        .order_by(NormalizedEvent.event_timestamp, NormalizedEvent.event_id)
        .limit(limit + 1)
    )
    rows = list((await session.execute(stmt)).scalars().all())
    return rows[:limit], len(rows) > limit


async def _fetch_alerts(
    session: AsyncSession,
    *,
    time_from: datetime,
    time_to: datetime,
    limit: int = MAX_EXPORT_ALERTS,
) -> tuple[list[AlertState], bool]:
    stmt = (
        select(AlertState)
        .where(*_alert_conditions(time_from, time_to))
        .order_by(AlertState.first_seen.desc())
        .limit(limit + 1)
    )
    rows = list((await session.execute(stmt)).scalars().all())
    return rows[:limit], len(rows) > limit


async def _top_events(
    session: AsyncSession,
    *,
    time_from: datetime,
    time_to: datetime,
    top_n: int,
    source_types: list[str] | None = None,
) -> list[NormalizedEvent]:
    stmt = (
        select(NormalizedEvent)
        .where(*_event_conditions(time_from, time_to, source_types))
        .order_by(NormalizedEvent.severity.desc(), NormalizedEvent.event_timestamp.desc())
        .limit(top_n)
    )
    return list((await session.execute(stmt)).scalars().all())


async def _top_alerts(
    session: AsyncSession,
    *,
    time_from: datetime,
    time_to: datetime,
    top_n: int,
) -> list[AlertState]:
    stmt = (
        select(AlertState)
        .where(*_alert_conditions(time_from, time_to))
        .order_by(AlertState.risk_score.desc().nullslast(), AlertState.last_seen.desc())
        .limit(top_n)
    )
    return list((await session.execute(stmt)).scalars().all())


def _period_label(value: datetime, granularity: str) -> str:
    if granularity == "hour":
        return value.strftime("%Y-%m-%d %H:00")
    if granularity == "week":
        iso = value.isocalendar()
        return f"{iso.year}-W{iso.week:02d}"
    if granularity == "month":
        return value.strftime("%Y-%m")
    return value.strftime("%Y-%m-%d")


def _period_sequence(time_from: datetime, time_to: datetime, granularity: str) -> list[str]:
    if granularity == "hour":
        cursor = time_from.replace(minute=0, second=0, microsecond=0)
    elif granularity == "day":
        cursor = time_from.replace(hour=0, minute=0, second=0, microsecond=0)
    elif granularity == "week":
        cursor = (time_from - timedelta(days=time_from.weekday())).replace(
            hour=0, minute=0, second=0, microsecond=0
        )
    else:
        cursor = time_from.replace(day=1, hour=0, minute=0, second=0, microsecond=0)

    labels: list[str] = []
    while cursor <= time_to and len(labels) < 500:
        labels.append(_period_label(cursor, granularity))
        if granularity == "hour":
            cursor += timedelta(hours=1)
        elif granularity == "day":
            cursor += timedelta(days=1)
        elif granularity == "week":
            cursor += timedelta(weeks=1)
        else:
            cursor = (cursor.replace(day=28) + timedelta(days=4)).replace(day=1)
    return labels


def _new_bucket(period: str) -> dict[str, Any]:
    return {
        "period": period,
        "events": 0,
        "alerts": 0,
        "by_source": defaultdict(int),
        "by_severity": defaultdict(int),
    }


async def _event_periods(
    session: AsyncSession,
    *,
    time_from: datetime,
    time_to: datetime,
    granularity: str,
    source_types: list[str] | None = None,
) -> list[dict[str, Any]]:
    unit = GRANULARITIES[granularity]["unit"]
    period = func.date_trunc(unit, NormalizedEvent.event_timestamp).label("period")
    severity = func.coalesce(NormalizedEvent.severity_label, func.cast(NormalizedEvent.severity, String))
    rows: Any = (
        await session.execute(
            select(period, NormalizedEvent.source_type, severity, func.count().label("cnt"))
            .where(*_event_conditions(time_from, time_to, source_types))
            .group_by(period, NormalizedEvent.source_type, severity)
            .order_by(period)
        )
    ).all()
    buckets = {label: _new_bucket(label) for label in _period_sequence(time_from, time_to, granularity)}
    for period_value, source_type, severity_label, count in rows:
        if period_value is None:
            continue
        label = _period_label(period_value, granularity)
        bucket = buckets.setdefault(label, _new_bucket(label))
        bucket["events"] += int(count)
        if source_type:
            bucket["by_source"][source_type] += int(count)
        if severity_label:
            bucket["by_severity"][str(severity_label)] += int(count)
    return _finalize_buckets(buckets)


async def _alert_periods(
    session: AsyncSession,
    *,
    time_from: datetime,
    time_to: datetime,
    granularity: str,
) -> list[dict[str, Any]]:
    unit = GRANULARITIES[granularity]["unit"]
    period = func.date_trunc(unit, AlertState.first_seen).label("period")
    rows: Any = (
        await session.execute(
            select(period, AlertState.severity, func.count().label("cnt"))
            .where(*_alert_conditions(time_from, time_to))
            .group_by(period, AlertState.severity)
            .order_by(period)
        )
    ).all()
    buckets = {label: _new_bucket(label) for label in _period_sequence(time_from, time_to, granularity)}
    for period_value, severity, count in rows:
        if period_value is None:
            continue
        label = _period_label(period_value, granularity)
        bucket = buckets.setdefault(label, _new_bucket(label))
        bucket["alerts"] += int(count)
        if severity:
            bucket["by_severity"][str(severity)] += int(count)
    return _finalize_buckets(buckets)


def _finalize_buckets(buckets: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    result = []
    for key in sorted(buckets):
        bucket = buckets[key]
        result.append(
            {
                "period": bucket["period"],
                "events": bucket["events"],
                "alerts": bucket["alerts"],
                "by_source": dict(bucket["by_source"]),
                "by_severity": dict(bucket["by_severity"]),
            }
        )
    return result


def _merge_periods(
    event_periods: list[dict[str, Any]],
    alert_periods: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    for bucket in event_periods:
        merged[bucket["period"]] = {
            "period": bucket["period"],
            "events": bucket["events"],
            "alerts": 0,
            "by_source": bucket["by_source"],
            "by_severity": bucket["by_severity"],
        }
    for bucket in alert_periods:
        target = merged.setdefault(
            bucket["period"],
            {"period": bucket["period"], "events": 0, "alerts": 0, "by_source": {}, "by_severity": {}},
        )
        target["alerts"] = bucket["alerts"]
    return [merged[key] for key in sorted(merged)]


async def _group_counts(
    session: AsyncSession,
    *,
    column: Any,
    time_from: datetime,
    time_to: datetime,
    source_types: list[str] | None = None,
    limit: int | None = None,
) -> list[dict[str, Any]]:
    stmt = (
        select(column.label("key"), func.count().label("count"))
        .where(*_event_conditions(time_from, time_to, source_types))
        .where(column.is_not(None), column != "")
        .group_by(column)
        .order_by(func.count().desc())
    )
    if limit:
        stmt = stmt.limit(limit)
    rows: Any = (await session.execute(stmt)).all()
    return [{"key": str(key), "count": int(count)} for key, count in rows]


async def _alert_group_counts(
    session: AsyncSession,
    *,
    column: Any,
    time_from: datetime,
    time_to: datetime,
    limit: int | None = None,
) -> list[dict[str, Any]]:
    stmt = (
        select(column.label("key"), func.count().label("count"))
        .where(*_alert_conditions(time_from, time_to))
        .where(column.is_not(None), column != "")
        .group_by(column)
        .order_by(func.count().desc())
    )
    if limit:
        stmt = stmt.limit(limit)
    rows: Any = (await session.execute(stmt)).all()
    return [{"key": str(key), "count": int(count)} for key, count in rows]


async def _distinct_count(
    session: AsyncSession,
    *,
    column: Any,
    time_from: datetime,
    time_to: datetime,
    source_types: list[str] | None = None,
) -> int:
    value = (
        await session.execute(
            select(func.count(func.distinct(column)))
            .where(*_event_conditions(time_from, time_to, source_types))
            .where(column.is_not(None), column != "")
        )
    ).scalar_one()
    return int(value or 0)


async def _handoff_status(session: AsyncSession) -> list[dict[str, Any]]:
    stmt = (
        select(HandoffSubscription)
        .where(
            HandoffSubscription.deleted_at.is_(None),
            HandoffSubscription.name.not_like("acceptance-%"),
        )
        .order_by(HandoffSubscription.consumer, HandoffSubscription.resource, HandoffSubscription.created_at)
    )
    subscriptions = list((await session.execute(stmt)).scalars().all())
    return [
        {
            "name": subscription.name,
            "consumer": subscription.consumer,
            "resource": subscription.resource,
            "channel": subscription.channel,
            "format": subscription.format,
            "is_active": subscription.is_active,
            "last_status": subscription.last_status,
            "last_delivery_at": (
                subscription.last_delivery_at.isoformat()
                if subscription.last_delivery_at
                else None
            ),
            "last_attempt_at": (
                subscription.last_attempt_at.isoformat()
                if subscription.last_attempt_at
                else None
            ),
            "cursor": subscription.cursor,
            "failures": subscription.failures,
            "consecutive_failures": subscription.consecutive_failures,
            "last_error": subscription.last_error,
        }
        for subscription in subscriptions
    ]


async def _build_analysis(
    session: AsyncSession,
    *,
    time_from: datetime,
    time_to: datetime,
    granularity: str,
    top_n: int,
    source_types: list[str] | None = None,
) -> dict[str, Any]:
    event_periods = await _event_periods(
        session,
        time_from=time_from,
        time_to=time_to,
        granularity=granularity,
        source_types=source_types,
    )
    alert_periods = await _alert_periods(
        session,
        time_from=time_from,
        time_to=time_to,
        granularity=granularity,
    )
    periods = _merge_periods(event_periods, alert_periods)
    total_events = sum(bucket["events"] for bucket in event_periods)
    total_alerts = sum(bucket["alerts"] for bucket in alert_periods)

    by_source = await _group_counts(
        session,
        column=NormalizedEvent.source_type,
        time_from=time_from,
        time_to=time_to,
        source_types=source_types,
    )
    severity_expr = func.coalesce(
        NormalizedEvent.severity_label,
        func.cast(NormalizedEvent.severity, String),
    )
    by_severity = await _group_counts(
        session,
        column=severity_expr,
        time_from=time_from,
        time_to=time_to,
        source_types=source_types,
    )
    by_category = await _group_counts(
        session,
        column=NormalizedEvent.event_category,
        time_from=time_from,
        time_to=time_to,
        source_types=source_types,
    )
    by_action = await _group_counts(
        session,
        column=NormalizedEvent.event_action,
        time_from=time_from,
        time_to=time_to,
        source_types=source_types,
        limit=top_n,
    )
    by_quality = await _group_counts(
        session,
        column=NormalizedEvent.quality_status,
        time_from=time_from,
        time_to=time_to,
        source_types=source_types,
    )
    top_hosts = await _group_counts(
        session,
        column=NormalizedEvent.hostname,
        time_from=time_from,
        time_to=time_to,
        source_types=source_types,
        limit=top_n,
    )
    top_source_ips = await _group_counts(
        session,
        column=NormalizedEvent.source_ip,
        time_from=time_from,
        time_to=time_to,
        source_types=source_types,
        limit=top_n,
    )
    top_destination_ips = await _group_counts(
        session,
        column=NormalizedEvent.destination_ip,
        time_from=time_from,
        time_to=time_to,
        source_types=source_types,
        limit=top_n,
    )
    top_rules = await _group_counts(
        session,
        column=NormalizedEvent.rule_id,
        time_from=time_from,
        time_to=time_to,
        source_types=source_types,
        limit=top_n,
    )
    alerts_by_severity = await _alert_group_counts(
        session,
        column=AlertState.severity,
        time_from=time_from,
        time_to=time_to,
    )
    alerts_by_status = await _alert_group_counts(
        session,
        column=AlertState.status,
        time_from=time_from,
        time_to=time_to,
    )
    top_alert_rules = await _alert_group_counts(
        session,
        column=AlertState.rule_id,
        time_from=time_from,
        time_to=time_to,
        limit=top_n,
    )

    return {
        "totals": {
            "events": total_events,
            "alerts": total_alerts,
            "hosts": await _distinct_count(
                session,
                column=NormalizedEvent.hostname,
                time_from=time_from,
                time_to=time_to,
                source_types=source_types,
            ),
            "source_ips": await _distinct_count(
                session,
                column=NormalizedEvent.source_ip,
                time_from=time_from,
                time_to=time_to,
                source_types=source_types,
            ),
            "rules": await _distinct_count(
                session,
                column=NormalizedEvent.rule_id,
                time_from=time_from,
                time_to=time_to,
                source_types=source_types,
            ),
        },
        "by_source": by_source,
        "by_severity": by_severity,
        "by_category": by_category,
        "by_action": by_action,
        "by_quality": by_quality,
        "top_hosts": top_hosts,
        "top_source_ips": top_source_ips,
        "top_destination_ips": top_destination_ips,
        "top_rules": top_rules,
        "alerts_by_severity": alerts_by_severity,
        "alerts_by_status": alerts_by_status,
        "top_alert_rules": top_alert_rules,
        "periods": periods,
        "handoff": await _handoff_status(session),
    }


def _mitre_summary(events: list[NormalizedEvent]) -> dict[str, Any]:
    tactics: dict[str, int] = defaultdict(int)
    techniques: dict[str, int] = defaultdict(int)
    indicators = 0
    for event in events:
        payload = event.payload or {}
        threat = payload.get("threat") or {}
        raw_tactics = threat.get("tactic")
        if isinstance(raw_tactics, dict):
            raw_tactics = [raw_tactics]
        for tactic in raw_tactics or []:
            if isinstance(tactic, dict) and tactic.get("name"):
                tactics[str(tactic["name"])] += 1
        raw_techniques = threat.get("technique")
        if isinstance(raw_techniques, dict):
            raw_techniques = [raw_techniques]
        for technique in raw_techniques or []:
            if isinstance(technique, dict):
                key = " / ".join(
                    part
                    for part in (technique.get("id"), technique.get("name"))
                    if part
                )
                if key:
                    techniques[key] += 1
        indicators += len(payload.get("threat_indicators") or [])
    return {
        "tactics": [{"key": key, "count": value} for key, value in sorted(tactics.items(), key=lambda item: -item[1])],
        "techniques": [{"key": key, "count": value} for key, value in sorted(techniques.items(), key=lambda item: -item[1])],
        "indicator_count": indicators,
    }


def _hash_text(value: Any) -> str:
    if isinstance(value, dict):
        for key in ("sha256", "sha1", "md5"):
            if value.get(key):
                return str(value[key])
        return ""
    return str(value) if value else ""


def _forensics_summary(events: list[NormalizedEvent]) -> dict[str, Any]:
    files: dict[str, int] = defaultdict(int)
    processes: dict[str, int] = defaultdict(int)
    hashes: dict[str, int] = defaultdict(int)
    latencies: list[float] = []
    for event in events:
        payload = event.payload or {}
        file_data = payload.get("file") or {}
        process = payload.get("process") or {}
        if file_data.get("name"):
            files[str(file_data["name"])] += 1
        hash_value = _hash_text(file_data.get("hash"))
        if hash_value:
            hashes[hash_value] += 1
        if process.get("name"):
            processes[str(process["name"])] += 1
        if event.created_at and event.event_timestamp:
            latencies.append((event.created_at - event.event_timestamp).total_seconds())
    return {
        "files": [{"key": key, "count": value} for key, value in sorted(files.items(), key=lambda item: -item[1])[:20]],
        "processes": [{"key": key, "count": value} for key, value in sorted(processes.items(), key=lambda item: -item[1])[:20]],
        "hashes": [{"key": key, "count": value} for key, value in sorted(hashes.items(), key=lambda item: -item[1])[:20]],
        "average_latency_seconds": round(sum(latencies) / len(latencies), 2) if latencies else None,
        "max_latency_seconds": round(max(latencies), 2) if latencies else None,
        "sampled_events": len(events),
    }


def _build_index(report_type: str) -> list[dict[str, Any]]:
    sections = [
        {"no": 1, "title": "بطاقة التقرير والنطاق الزمني"},
        {"no": 2, "title": "الملخص التنفيذي والمؤشرات"},
        {"no": 3, "title": "التوزيع حسب المصدر"},
        {"no": 4, "title": "التوزيع حسب الخطورة والجودة"},
        {"no": 5, "title": "التحليل الزمني المفهرس"},
        {"no": 6, "title": "أعلى المضيفين وعناوين IP والقواعد"},
        {"no": 7, "title": "التنبيهات الأمنية"},
        {"no": 8, "title": "نموذج السجل الموحّد"},
        {"no": 9, "title": "حالة التسليم إلى المشاريع 1 و2 و3"},
    ]
    if report_type == "p2":
        sections.append({"no": 10, "title": "تكتيكات وتقنيات MITRE ATT&CK"})
    if report_type == "p3":
        sections.append({"no": 10, "title": "الملفات والعمليات والتسلسل الجنائي"})
    if report_type in {"summary", "detailed", "p2", "p3"}:
        sections.append({"no": 11, "title": "السجلات التفصيلية"})
        sections.append({"no": 12, "title": "تفاصيل التنبيهات"})
    return sections


def _build_meta(
    time_from: datetime,
    time_to: datetime,
    *,
    export_id: str,
    generated_by: str = "sime-platform",
) -> dict[str, Any]:
    return {
        "schema": SCHEMA_VERSION,
        "platform": "SIME",
        "version": PLATFORM_VERSION,
        "export_id": export_id,
        "generated_at": datetime.now(UTC).isoformat(),
        "generated_by": generated_by,
        "time_range": {"from": time_from.isoformat(), "to": time_to.isoformat()},
    }


def _events_to_ndjson(events: list[NormalizedEvent], fmt: str) -> str:
    lines = [
        json.dumps(_format_event(event, fmt), ensure_ascii=False, separators=(",", ":"), default=str)
        for event in events
    ]
    return "\n".join(lines) + ("\n" if lines else "")


def _events_to_json(events: list[NormalizedEvent], fmt: str, meta: dict[str, Any]) -> str:
    return json.dumps(
        {**meta, "events": [_format_event(event, fmt) for event in events]},
        ensure_ascii=False,
        indent=2,
        default=str,
    )


def _events_to_csv(events: list[NormalizedEvent], fmt: str = "unified") -> str:
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")
    if fmt == "p2":
        writer.writerow([
            "event_id", "@timestamp", "source_type", "hostname", "source_ip",
            "destination_ip", "severity", "rule_id", "mitre_tactics", "mitre_techniques", "message",
        ])
        for event in events:
            record = _event_p2(event)
            mitre = record.get("mitre") or {}
            writer.writerow([
                record["event_id"], record["@timestamp"], record.get("source_type", ""),
                (record.get("host") or {}).get("name", ""),
                (record.get("source") or {}).get("ip", ""),
                (record.get("destination") or {}).get("ip", ""),
                (record.get("event") or {}).get("severity", ""),
                (record.get("rule") or {}).get("id", ""),
                " | ".join(mitre.get("tactics") or []),
                " | ".join(
                    " / ".join(part for part in (item.get("id"), item.get("name")) if part)
                    for item in mitre.get("techniques") or []
                ),
                (record.get("message") or "")[:500],
            ])
        return output.getvalue()
    if fmt == "p3":
        writer.writerow([
            "event_id", "@timestamp", "hostname", "source_ip", "file_name", "file_path",
            "file_sha256", "process_name", "process_command_line", "latency_seconds", "message",
        ])
        for event in events:
            record = _event_p3(event)
            file_data = record.get("file") or {}
            process = record.get("process") or {}
            timeline = record.get("_forensic_timeline") or {}
            writer.writerow([
                record["event_id"], record["@timestamp"],
                (record.get("host") or {}).get("name", ""),
                (record.get("host") or {}).get("ip", ""),
                file_data.get("name") or "",
                file_data.get("path") or "",
                _hash_text(file_data.get("hash")),
                process.get("name") or "",
                process.get("command_line") or "",
                timeline.get("latency_seconds"),
                (record.get("message") or "")[:500],
            ])
        return output.getvalue()

    writer.writerow([field["name"] for field in UNIFIED_RECORD_FIELDS])
    for event in events:
        record = _event_unified(event)
        writer.writerow([record.get(field["name"]) for field in UNIFIED_RECORD_FIELDS])
    return output.getvalue()


def _alerts_to_ndjson(alerts: list[AlertState]) -> str:
    lines = [
        json.dumps(_alert_unified(alert), ensure_ascii=False, separators=(",", ":"), default=str)
        for alert in alerts
    ]
    return "\n".join(lines) + ("\n" if lines else "")


def _alerts_to_json(alerts: list[AlertState], meta: dict[str, Any]) -> str:
    return json.dumps(
        {**meta, "alerts": [_alert_unified(alert) for alert in alerts]},
        ensure_ascii=False,
        indent=2,
        default=str,
    )


def _alerts_to_csv(alerts: list[AlertState]) -> str:
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")
    fields = [
        "alert_id", "event_id", "rule_id", "title", "severity", "severity_score",
        "risk_score", "confidence", "status", "occurrence_count", "first_seen",
        "last_seen", "asset_id", "tags", "sla_breached",
    ]
    writer.writerow(fields)
    for alert in alerts:
        record = _alert_unified(alert)
        writer.writerow([record.get(field) for field in fields])
    return output.getvalue()


async def export_events_service(
    session: AsyncSession,
    *,
    time_from: datetime,
    time_to: datetime,
    output_format: str = "ndjson",
    event_format: str = "full",
    source_types: list[str] | None = None,
) -> tuple[str, str, int]:
    events, truncated = await _fetch_events(
        session,
        time_from=time_from,
        time_to=time_to,
        source_types=source_types,
        limit=MAX_EXPORT_EVENTS,
    )
    export_id = str(uuid.uuid4())
    meta = _build_meta(time_from, time_to, export_id=export_id)
    if truncated:
        meta["warning"] = f"تم اقتطاع النتائج إلى {MAX_EXPORT_EVENTS:,} حدث"

    if output_format == "csv":
        content = _events_to_csv(events, event_format)
        content_type = "text/csv; charset=utf-8"
    elif output_format == "json":
        content = _events_to_json(events, event_format, meta)
        content_type = "application/json; charset=utf-8"
    else:
        content = _events_to_ndjson(events, event_format)
        content_type = "application/x-ndjson; charset=utf-8"
    return content, content_type, len(events)


async def export_alerts_service(
    session: AsyncSession,
    *,
    time_from: datetime,
    time_to: datetime,
    output_format: str = "ndjson",
) -> tuple[str, str, int]:
    alerts, truncated = await _fetch_alerts(
        session,
        time_from=time_from,
        time_to=time_to,
        limit=MAX_EXPORT_ALERTS,
    )
    export_id = str(uuid.uuid4())
    meta = _build_meta(time_from, time_to, export_id=export_id)
    if truncated:
        meta["warning"] = f"تم اقتطاع النتائج إلى {MAX_EXPORT_ALERTS:,} تنبيه"

    if output_format == "csv":
        content = _alerts_to_csv(alerts)
        content_type = "text/csv; charset=utf-8"
    elif output_format == "json":
        content = _alerts_to_json(alerts, meta)
        content_type = "application/json; charset=utf-8"
    else:
        content = _alerts_to_ndjson(alerts)
        content_type = "application/x-ndjson; charset=utf-8"
    return content, content_type, len(alerts)


async def generate_report_data_service(
    session: AsyncSession,
    *,
    report_type: str = "detailed",
    time_from: datetime,
    time_to: datetime,
    granularity: str = "day",
    top_n: int = 10,
    detail_limit: int = 500,
    source_types: list[str] | None = None,
) -> dict[str, Any]:
    if report_type not in REPORT_TYPES:
        raise ValueError(f"نوع التقرير غير مدعوم: {report_type}")
    if granularity not in GRANULARITIES:
        raise ValueError(f"مستوى التفصيل غير مدعوم: {granularity}")
    detail_limit = max(1, min(detail_limit, MAX_REPORT_DETAIL))
    export_id = str(uuid.uuid4())
    analysis = await _build_analysis(
        session,
        time_from=time_from,
        time_to=time_to,
        granularity=granularity,
        top_n=top_n,
        source_types=source_types,
    )

    records: list[dict[str, Any]] = []
    alerts: list[dict[str, Any]] = []
    truncated_events = False
    truncated_alerts = False

    if report_type == "summary":
        top_events = await _top_events(
            session,
            time_from=time_from,
            time_to=time_to,
            top_n=top_n,
            source_types=source_types,
        )
        critical_alerts = await _top_alerts(
            session,
            time_from=time_from,
            time_to=time_to,
            top_n=top_n,
        )
        records = [_event_unified(event) for event in top_events]
        alerts = [_alert_unified(alert) for alert in critical_alerts]
    elif report_type == "detailed":
        events, truncated_events = await _fetch_events(
            session,
            time_from=time_from,
            time_to=time_to,
            source_types=source_types,
            limit=detail_limit,
        )
        alert_rows, truncated_alerts = await _fetch_alerts(
            session,
            time_from=time_from,
            time_to=time_to,
            limit=detail_limit,
        )
        records = [_event_unified(event) for event in events]
        alerts = [_alert_unified(alert) for alert in alert_rows]
    elif report_type == "p2":
        events, truncated_events = await _fetch_events(
            session,
            time_from=time_from,
            time_to=time_to,
            source_types=source_types,
            limit=detail_limit,
        )
        records = [_event_p2(event) for event in events]
        analysis["mitre"] = _mitre_summary(events)
        alert_rows = await _top_alerts(
            session,
            time_from=time_from,
            time_to=time_to,
            top_n=top_n,
        )
        alerts = [_alert_unified(alert) for alert in alert_rows]
    elif report_type == "p3":
        events, truncated_events = await _fetch_events(
            session,
            time_from=time_from,
            time_to=time_to,
            source_types=source_types,
            limit=detail_limit,
        )
        records = [_event_p3(event) for event in events]
        analysis["forensics"] = _forensics_summary(events)
        alert_rows = await _top_alerts(
            session,
            time_from=time_from,
            time_to=time_to,
            top_n=top_n,
        )
        alerts = [_alert_unified(alert) for alert in alert_rows]

    data = {
        "schema": REPORT_SCHEMA,
        "report_type": report_type,
        "title": REPORT_TYPES[report_type]["title"],
        "short_title": REPORT_TYPES[report_type]["short"],
        "export_id": export_id,
        "generated_at": datetime.now(UTC).isoformat(),
        "platform": {"name": "SIME", "version": PLATFORM_VERSION},
        "time_range": {
            "from": time_from.isoformat(),
            "to": time_to.isoformat(),
            "duration_hours": round((time_to - time_from).total_seconds() / 3600, 2),
        },
        "granularity": {"id": granularity, "label": GRANULARITIES[granularity]["label"]},
        "index": _build_index(report_type),
        "analysis": analysis,
        "records": records,
        "alerts": alerts,
        "record_form": UNIFIED_RECORD_FIELDS,
        "truncated": {"events": truncated_events, "alerts": truncated_alerts},
        "notes": [
            "كل السجلات تمرّ عبر نموذج السجل الموحّد نفسه قبل التصدير.",
            "تقارير P2/P3 امتداد متخصص لنفس السجل ولا تغيّر هويته.",
            "النسخة الاحتياطية تحفظ الأحداث والتنبيهات والبيانات الوصفية معاً.",
        ],
    }
    return data


async def generate_summary_report_service(
    session: AsyncSession,
    *,
    time_from: datetime,
    time_to: datetime,
    top_n: int = 10,
    granularity: str = "day",
    source_types: list[str] | None = None,
) -> dict[str, Any]:
    return await generate_report_data_service(
        session,
        report_type="summary",
        time_from=time_from,
        time_to=time_to,
        granularity=granularity,
        top_n=top_n,
        detail_limit=top_n,
        source_types=source_types,
    )


def render_report_json(data: dict[str, Any]) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2, default=str)


def render_report_csv(data: dict[str, Any]) -> str:
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")
    records = data.get("records") or []
    if records:
        first = records[0]
        if data.get("report_type") == "p2":
            headers = [
                "event_id", "@timestamp", "source_type", "hostname", "source_ip",
                "destination_ip", "severity", "rule_id", "mitre_tactics", "mitre_techniques", "message",
            ]
            writer.writerow(headers)
            for record in records:
                mitre = record.get("mitre") or {}
                writer.writerow([
                    record.get("event_id"), record.get("@timestamp"), record.get("source_type"),
                    (record.get("host") or {}).get("name"),
                    (record.get("source") or {}).get("ip"),
                    (record.get("destination") or {}).get("ip"),
                    (record.get("event") or {}).get("severity"),
                    (record.get("rule") or {}).get("id"),
                    " | ".join(mitre.get("tactics") or []),
                    " | ".join(
                        " / ".join(part for part in (item.get("id"), item.get("name")) if part)
                        for item in mitre.get("techniques") or []
                    ),
                    record.get("message"),
                ])
            return output.getvalue()
        if data.get("report_type") == "p3":
            headers = [
                "event_id", "@timestamp", "hostname", "source_ip", "file_name",
                "file_path", "file_sha256", "process_name", "process_command_line",
                "latency_seconds", "message",
            ]
            writer.writerow(headers)
            for record in records:
                file_data = record.get("file") or {}
                process = record.get("process") or {}
                timeline = record.get("_forensic_timeline") or {}
                writer.writerow([
                    record.get("event_id"), record.get("@timestamp"),
                    (record.get("host") or {}).get("name"),
                    (record.get("host") or {}).get("ip"),
                    file_data.get("name"), file_data.get("path"),
                    _hash_text(file_data.get("hash")),
                    process.get("name"), process.get("command_line"),
                    timeline.get("latency_seconds"), record.get("message"),
                ])
            return output.getvalue()
        if "event_id" in first and "timestamp" in first:
            headers = [field["name"] for field in UNIFIED_RECORD_FIELDS]
            writer.writerow(headers)
            for record in records:
                writer.writerow([record.get(field) for field in headers])
            return output.getvalue()

    analysis = data.get("analysis") or {}
    writer.writerow(["section", "key", "count"])
    for section in ("by_source", "by_severity", "by_category", "by_quality"):
        for item in analysis.get(section) or []:
            writer.writerow([section, item.get("key"), item.get("count")])
    for item in analysis.get("periods") or []:
        writer.writerow(["periods", item.get("period"), item.get("events")])
    return output.getvalue()


@lru_cache(maxsize=1)
def _pdf_font_names() -> tuple[str, str]:
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont

    candidates = [
        (
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        ),
        ("C:/Windows/Fonts/tahoma.ttf", "C:/Windows/Fonts/tahomabd.ttf"),
        ("C:/Windows/Fonts/arial.ttf", "C:/Windows/Fonts/arialbd.ttf"),
        (
            "/usr/share/fonts/truetype/noto/NotoNaskhArabic-Regular.ttf",
            "/usr/share/fonts/truetype/noto/NotoNaskhArabic-Bold.ttf",
        ),
    ]
    for regular, bold in candidates:
        if Path(regular).is_file():
            pdfmetrics.registerFont(TTFont("SIME-Sans", regular))
            pdfmetrics.registerFont(TTFont("SIME-Sans-Bold", bold if Path(bold).is_file() else regular))
            return "SIME-Sans", "SIME-Sans-Bold"
    return "Helvetica", "Helvetica-Bold"


def _rtl(value: Any) -> str:
    text = "" if value is None else str(value)
    if not text:
        return ""
    if not any("\u0600" <= char <= "\u06FF" for char in text):
        return text
    try:
        import arabic_reshaper
        from bidi.algorithm import get_display

        return get_display(arabic_reshaper.reshape(text))
    except Exception:
        return text


def _short(value: Any, limit: int = 80) -> str:
    text = "" if value is None else str(value)
    return text if len(text) <= limit else f"{text[: limit - 1]}…"


def _p2_table_row(record: dict[str, Any]) -> list[str]:
    mitre = record.get("mitre") or {}
    techniques = [
        " / ".join(part for part in (item.get("id"), item.get("name")) if part)
        for item in mitre.get("techniques") or []
    ]
    return [
        _short(record.get("event_id"), 18),
        _short(record.get("@timestamp"), 19),
        _short((record.get("source") or {}).get("ip")),
        _short((record.get("destination") or {}).get("ip")),
        _short((record.get("rule") or {}).get("name") or (record.get("rule") or {}).get("id"), 28),
        _short(" | ".join(mitre.get("tactics") or []), 28),
        _short(" | ".join(techniques), 38),
        _short(record.get("message"), 55),
    ]


def _p3_table_row(record: dict[str, Any]) -> list[str]:
    file_data = record.get("file") or {}
    process = record.get("process") or {}
    timeline = record.get("_forensic_timeline") or {}
    return [
        _short(record.get("event_id"), 18),
        _short(record.get("@timestamp"), 19),
        _short((record.get("host") or {}).get("name"), 18),
        _short(file_data.get("name"), 22),
        _short(_hash_text(file_data.get("hash")), 18),
        _short(process.get("name"), 18),
        _short(timeline.get("latency_seconds")),
        _short(record.get("message"), 55),
    ]


def _unified_table_row(record: dict[str, Any]) -> list[str]:
    return [
        _short(record.get("timestamp"), 19),
        _short(record.get("source_type"), 14),
        _short(record.get("hostname"), 18),
        _short(record.get("source_ip"), 15),
        _short(record.get("severity_label") or record.get("severity"), 10),
        _short(record.get("rule_id"), 12),
        _short(record.get("message"), 70),
    ]


def _has_table_value(value: object) -> bool:
    text = str(value).strip().casefold() if value is not None else ""
    return text not in {"", "—", "-", "none", "null", "n/a", "غير متوفر"}


def _drop_empty_columns(
    headers: list[str], rows: list[list[str]]
) -> tuple[list[str], list[list[str]]]:
    """لا تعرض عموداً فارغاً في كل الصفوف — يقلل ضجيج الجداول في التحليل."""
    if not rows:
        return headers, rows
    keep = [
        index
        for index in range(len(headers))
        if any(
            _has_table_value(row[index] if index < len(row) else "")
            for row in rows
        )
    ]
    if not keep:
        keep = [0]
    return (
        [headers[index] for index in keep],
        [[row[index] if index < len(row) else "" for index in keep] for row in rows],
    )


def _table_rows(data: dict[str, Any], limit: int) -> tuple[list[str], list[list[str]]]:
    report_type = data.get("report_type")
    records = (data.get("records") or [])[:limit]
    if report_type == "p2":
        headers = ["الحدث", "الوقت", "المصدر", "الوجهة", "القاعدة", "التكتيك", "التقنية", "الرسالة"]
        rows = [_p2_table_row(record) for record in records]
    elif report_type == "p3":
        headers = ["الحدث", "الوقت", "الجهاز", "الملف", "SHA256", "العملية", "التأخير", "الرسالة"]
        rows = [_p3_table_row(record) for record in records]
    else:
        headers = ["الوقت", "المصدر", "المضيف", "IP المصدر", "الخطورة", "القاعدة", "الرسالة"]
        rows = [_unified_table_row(record) for record in records]
    return _drop_empty_columns(headers, rows)


def render_report_pdf(data: dict[str, Any]) -> bytes:
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.platypus import (
            PageBreak,
            Paragraph,
            SimpleDocTemplate,
            Spacer,
            Table,
            TableStyle,
        )
    except ImportError as exc:
        raise RuntimeError("مكتبة reportlab غير مثبّتة — أعد بناء صورة الـ API.") from exc

    font, bold = _pdf_font_names()
    ink = colors.HexColor("#0b131e")
    muted = colors.HexColor("#5a6b80")
    accent = colors.HexColor("#0098c4")
    soft = colors.HexColor("#eef2f7")
    border = colors.HexColor("#d5dfeb")

    styles = {
        "title": ParagraphStyle(
            "title", fontName=bold, fontSize=22, leading=30, alignment=2,
            textColor=ink, wordWrap="RTL",
        ),
        "subtitle": ParagraphStyle(
            "subtitle", fontName=font, fontSize=11, leading=18, alignment=2,
            textColor=muted, wordWrap="RTL",
        ),
        "h1": ParagraphStyle(
            "h1", fontName=bold, fontSize=14, leading=20, alignment=2,
            textColor=ink, spaceBefore=8, spaceAfter=6, wordWrap="RTL",
        ),
        "body": ParagraphStyle(
            "body", fontName=font, fontSize=9, leading=15, alignment=2,
            textColor=ink, wordWrap="RTL",
        ),
        "cell": ParagraphStyle(
            "cell", fontName=font, fontSize=7.5, leading=10.5, alignment=2,
            textColor=ink, wordWrap="RTL",
        ),
        "head": ParagraphStyle(
            "head", fontName=bold, fontSize=7.5, leading=10.5, alignment=2,
            textColor=colors.white, wordWrap="RTL",
        ),
        "kpi": ParagraphStyle(
            "kpi", fontName=font, fontSize=8, leading=11, alignment=2,
            textColor=muted, wordWrap="RTL",
        ),
        "kpi_value": ParagraphStyle(
            "kpi_value", fontName=bold, fontSize=17, leading=20, alignment=2,
            textColor=ink, wordWrap="RTL",
        ),
        "note": ParagraphStyle(
            "note", fontName=font, fontSize=8, leading=13, alignment=2,
            textColor=muted, wordWrap="RTL",
        ),
    }

    available = A4[0] - 28 * mm

    def table(headers: list[str], rows: list[list[Any]], fractions: list[float]) -> Table:
        body = [[Paragraph(_rtl(header), styles["head"]) for header in headers]]
        for row in rows:
            body.append([Paragraph(_rtl(value), styles["cell"]) for value in row])
        widths = [available * fraction for fraction in fractions]
        result = Table(body, colWidths=widths, repeatRows=1)
        result.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), ink),
                    ("GRID", (0, 0), (-1, -1), 0.25, border),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, soft]),
                    ("LEFTPADDING", (0, 0), (-1, -1), 3),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 3),
                    ("TOPPADDING", (0, 0), (-1, -1), 2),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
                ]
            )
        )
        return result

    def distribution(title: str, items: list[dict[str, Any]]) -> list[Any]:
        rows = [[item.get("key", ""), item.get("count", 0)] for item in items] or [["لا توجد بيانات", 0]]
        return [Paragraph(_rtl(title), styles["h1"]), table(["البند", "العدد"], rows, [0.78, 0.22]), Spacer(1, 5)]

    def list_table(title: str, items: list[dict[str, Any]], key_label: str) -> list[Any]:
        rows = [[item.get("key", ""), item.get("count", 0)] for item in items] or [["لا توجد بيانات", 0]]
        return [Paragraph(_rtl(title), styles["h1"]), table([key_label, "العدد"], rows, [0.78, 0.22]), Spacer(1, 5)]

    def kpi_table(analysis: dict[str, Any]) -> Table:
        totals = analysis.get("totals") or {}
        cells = [
            (totals.get("events", 0), "الأحداث"),
            (totals.get("alerts", 0), "التنبيهات"),
            (totals.get("hosts", 0), "المضيفون"),
            (totals.get("source_ips", 0), "عناوين المصدر"),
            (totals.get("rules", 0), "القواعد"),
        ]
        body = [
            [
                [
                    Paragraph(f"<b>{value}</b>", styles["kpi_value"]),
                    Paragraph(_rtl(label), styles["kpi"]),
                ]
                for value, label in cells
            ]
        ]
        result = Table(body, colWidths=[available / len(cells)] * len(cells))
        result.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), soft),
                    ("BOX", (0, 0), (-1, -1), 0.5, border),
                    ("INNERGRID", (0, 0), (-1, -1), 0.25, border),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("TOPPADDING", (0, 0), (-1, -1), 8),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                ]
            )
        )
        return result

    buffer = io.BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=14 * mm,
        leftMargin=14 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title=data.get("title", "SIME Report"),
        author="SIME",
    )

    story: list[Any] = []
    story.append(Spacer(1, 24 * mm))
    story.append(Paragraph(_rtl("منصة SIME — مركز العمليات الأمنية"), styles["subtitle"]))
    story.append(Paragraph(_rtl(data.get("title", "تقرير")), styles["title"]))
    story.append(Spacer(1, 8 * mm))
    story.append(
        Paragraph(
            _rtl("تقرير موحّد للسجلات والأحداث ومخرجات التسليم إلى المشاريع 1 و2 و3."),
            styles["body"],
        )
    )
    story.append(Spacer(1, 10 * mm))
    time_range = data.get("time_range") or {}
    story.append(
        table(
            ["البند", "القيمة"],
            [
                ["نوع التقرير", data.get("title")],
                ["مستوى التفصيل", (data.get("granularity") or {}).get("label")],
                ["من", time_range.get("from")],
                ["إلى", time_range.get("to")],
                ["تاريخ الإنشاء", data.get("generated_at")],
                ["معرّف التصدير", data.get("export_id")],
                ["عدد السجلات في التقرير", len(data.get("records") or [])],
                ["عدد التنبيهات في التقرير", len(data.get("alerts") or [])],
            ],
            [0.32, 0.68],
        )
    )
    story.append(PageBreak())

    story.append(Paragraph(_rtl("فهرس المحتويات"), styles["h1"]))
    for item in data.get("index") or []:
        story.append(Paragraph(_rtl(f"{item['no']}. {item['title']}"), styles["body"]))
    story.append(Spacer(1, 6))
    story.append(
        Paragraph(
            _rtl("هذا الفهرس هو نفسه المستخدم في عرض PowerPoint، لتبقى كل الصيغ متطابقة الترتيب."),
            styles["note"],
        )
    )
    story.append(PageBreak())

    analysis = data.get("analysis") or {}
    story.append(Paragraph(_rtl("1. الملخص التنفيذي والمؤشرات"), styles["h1"]))
    story.append(kpi_table(analysis))
    story.append(Spacer(1, 6))
    story.extend(distribution("2. التوزيع حسب المصدر", analysis.get("by_source") or []))
    story.extend(distribution("3. التوزيع حسب الخطورة", analysis.get("by_severity") or []))
    story.extend(distribution("4. جودة المعالجة", analysis.get("by_quality") or []))

    story.append(Paragraph(_rtl("5. التحليل الزمني المفهرس"), styles["h1"]))
    period_rows = [
        [
            bucket.get("period"),
            bucket.get("events", 0),
            bucket.get("alerts", 0),
            ", ".join(
                f"{source}: {count}"
                for source, count in list((bucket.get("by_source") or {}).items())[:2]
            )
            or "—",
        ]
        for bucket in (analysis.get("periods") or [])[:80]
    ] or [["لا توجد بيانات", 0, 0, "—"]]
    story.append(table(["الفترة", "الأحداث", "التنبيهات", "أعلى المصادر"], period_rows, [0.30, 0.14, 0.16, 0.40]))
    story.append(Spacer(1, 6))

    story.append(Paragraph(_rtl("6. أعلى المضيفين وعناوين IP والقواعد"), styles["h1"]))
    story.append(table(["أعلى المضيفين", "العدد"], [[item.get("key"), item.get("count")] for item in (analysis.get("top_hosts") or [])] or [["لا توجد بيانات", 0]], [0.78, 0.22]))
    story.append(Spacer(1, 4))
    story.append(table(["أعلى عناوين المصدر", "العدد"], [[item.get("key"), item.get("count")] for item in (analysis.get("top_source_ips") or [])] or [["لا توجد بيانات", 0]], [0.78, 0.22]))
    story.append(Spacer(1, 4))
    story.append(table(["أعلى القواعد", "العدد"], [[item.get("key"), item.get("count")] for item in (analysis.get("top_rules") or [])] or [["لا توجد بيانات", 0]], [0.78, 0.22]))
    story.append(Spacer(1, 6))

    story.append(Paragraph(_rtl("7. التنبيهات الأمنية"), styles["h1"]))
    story.append(table(["الخطورة", "العدد"], [[item.get("key"), item.get("count")] for item in (analysis.get("alerts_by_severity") or [])] or [["لا توجد بيانات", 0]], [0.78, 0.22]))
    story.append(Spacer(1, 4))
    alert_rows = [
        [
            _short(alert.get("alert_id"), 18),
            _short(alert.get("title"), 36),
            alert.get("severity"),
            alert.get("risk_score"),
            alert.get("status"),
            _short(alert.get("first_seen"), 19),
        ]
        for alert in (data.get("alerts") or [])[:120]
    ] or [["لا توجد بيانات", "", "", "", "", ""]]
    story.append(table(["التنبيه", "العنوان", "الخطورة", "المخاطر", "الحالة", "أول ظهور"], alert_rows, [0.18, 0.32, 0.10, 0.10, 0.14, 0.16]))
    story.append(Spacer(1, 6))

    story.append(Paragraph(_rtl("8. نموذج السجل الموحّد"), styles["h1"]))
    form_rows = [
        [field["label"], field["name"], field["type"], "نعم" if field["required"] else "لا"]
        for field in data.get("record_form") or []
    ]
    story.append(table(["الحقل", "الاسم", "النوع", "مطلوب"], form_rows, [0.30, 0.28, 0.20, 0.22]))
    story.append(Spacer(1, 6))

    story.append(Paragraph(_rtl("9. حالة التسليم إلى المشاريع 1 و2 و3"), styles["h1"]))
    handoff_rows = [
        [
            item.get("consumer"),
            item.get("resource") or "events",
            item.get("name"),
            item.get("format"),
            "نشط" if item.get("is_active") else "معطّل",
            item.get("last_status"),
            _short(item.get("last_delivery_at"), 19),
        ]
        for item in analysis.get("handoff") or []
    ] or [["لا توجد اشتراكات", "", "", "", "", "", ""]]
    story.append(table(["المستهلك", "المورد", "الاشتراك", "الصيغة", "الحالة", "آخر حالة", "آخر تسليم"], handoff_rows, [0.11, 0.10, 0.22, 0.08, 0.09, 0.14, 0.26]))
    story.append(Spacer(1, 6))

    if data.get("report_type") == "p2":
        mitre = analysis.get("mitre") or {}
        story.append(Paragraph(_rtl("10. تكتيكات وتقنيات MITRE ATT&CK"), styles["h1"]))
        story.append(table(["التكتيك", "العدد"], [[item.get("key"), item.get("count")] for item in (mitre.get("tactics") or [])] or [["لا توجد بيانات", 0]], [0.78, 0.22]))
        story.append(Spacer(1, 4))
        story.append(table(["التقنية", "العدد"], [[item.get("key"), item.get("count")] for item in (mitre.get("techniques") or [])] or [["لا توجد بيانات", 0]], [0.78, 0.22]))
        story.append(Spacer(1, 6))
    if data.get("report_type") == "p3":
        forensics = analysis.get("forensics") or {}
        story.append(Paragraph(_rtl("10. الملفات والعمليات والتسلسل الجنائي"), styles["h1"]))
        story.append(table(["الملف", "العدد"], [[item.get("key"), item.get("count")] for item in (forensics.get("files") or [])] or [["لا توجد بيانات", 0]], [0.78, 0.22]))
        story.append(Spacer(1, 4))
        story.append(table(["العملية", "العدد"], [[item.get("key"), item.get("count")] for item in (forensics.get("processes") or [])] or [["لا توجد بيانات", 0]], [0.78, 0.22]))
        story.append(Spacer(1, 4))
        story.append(
            Paragraph(
                _rtl(
                    f"متوسط تأخير الاستقبال: {forensics.get('average_latency_seconds')} ثانية — "
                    f"أقصى تأخير: {forensics.get('max_latency_seconds')} ثانية"
                ),
                styles["note"],
            )
        )
        story.append(Spacer(1, 6))

    headers, rows = _table_rows(data, 250)
    story.append(Paragraph(_rtl("11. السجلات التفصيلية"), styles["h1"]))
    story.append(table(headers, rows or [["لا توجد سجلات"] + [""] * (len(headers) - 1)], [1 / len(headers)] * len(headers)))
    if data.get("truncated", {}).get("events"):
        story.append(Paragraph(_rtl("تم اقتطاع السجلات إلى الحد الأقصى للعرض في PDF."), styles["note"]))
    story.append(Spacer(1, 6))

    story.append(Paragraph(_rtl("12. تفاصيل التنبيهات"), styles["h1"]))
    story.append(table(["التنبيه", "العنوان", "الخطورة", "المخاطر", "الحالة", "التكرار"], [[
        _short(alert.get("alert_id"), 16),
        _short(alert.get("title"), 38),
        alert.get("severity"),
        alert.get("risk_score"),
        alert.get("status"),
        alert.get("occurrence_count"),
    ] for alert in (data.get("alerts") or [])[:200]] or [["لا توجد بيانات", "", "", "", "", ""]], [0.18, 0.34, 0.10, 0.10, 0.14, 0.14]))

    def footer(canvas: Any, doc: Any) -> None:
        canvas.saveState()
        canvas.setFont(font, 7.5)
        canvas.setFillColor(muted)
        canvas.drawRightString(A4[0] - 14 * mm, 9 * mm, _rtl(f"SIME — {data.get('short_title', 'تقرير')} — سري"))
        canvas.drawString(14 * mm, 9 * mm, f"{doc.page}")
        canvas.setStrokeColor(accent)
        canvas.setLineWidth(0.6)
        canvas.line(14 * mm, 13 * mm, A4[0] - 14 * mm, 13 * mm)
        canvas.restoreState()

    document.build(story, onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()


def _pptx_set_rtl(paragraph: Any) -> None:
    paragraph._p.get_or_add_pPr().set("rtl", "1")


def render_report_pptx(data: dict[str, Any]) -> bytes:
    try:
        from pptx import Presentation
        from pptx.dml.color import RGBColor
        from pptx.enum.shapes import MSO_SHAPE
        from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
        from pptx.util import Inches, Pt
    except ImportError as exc:
        raise RuntimeError("مكتبة python-pptx غير مثبّتة — أعد بناء صورة الـ API.") from exc

    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank = prs.slide_layouts[6]
    ink = RGBColor(0x07, 0x0D, 0x16)
    surface = RGBColor(0x13, 0x1E, 0x2E)
    surface2 = RGBColor(0x1A, 0x27, 0x38)
    text = RGBColor(0xFF, 0xFF, 0xFF)
    muted = RGBColor(0x8A, 0x99, 0xAD)
    accent = RGBColor(0x00, 0xE5, 0xFF)
    neon = RGBColor(0x14, 0xF1, 0x95)

    def set_background(slide: Any) -> None:
        fill = slide.background.fill
        fill.solid()
        fill.fore_color.rgb = ink

    def add_text(
        slide: Any,
        left: float,
        top: float,
        width: float,
        height: float,
        value: str,
        size: int = 14,
        color: RGBColor = text,
        bold: bool = False,
        align: Any = PP_ALIGN.RIGHT,
    ) -> Any:
        box = slide.shapes.add_textbox(Inches(left), Inches(top), Inches(width), Inches(height))
        frame = box.text_frame
        frame.clear()
        frame.word_wrap = True
        frame.vertical_anchor = MSO_ANCHOR.TOP
        lines = str(value or "").split("\n")
        for index, line in enumerate(lines):
            paragraph = frame.paragraphs[0] if index == 0 else frame.add_paragraph()
            paragraph.alignment = align
            _pptx_set_rtl(paragraph)
            run = paragraph.add_run()
            run.text = line
            run.font.name = "Arial"
            run.font.size = Pt(size)
            run.font.bold = bold
            run.font.color.rgb = color
        return box

    def add_header(slide: Any, title: str, subtitle: str = "") -> None:
        set_background(slide)
        bar = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, prs.slide_width, Inches(0.09))
        bar.fill.solid()
        bar.fill.fore_color.rgb = accent
        bar.line.fill.background()
        add_text(slide, 0.6, 0.35, 12.1, 0.8, title, 24, text, True)
        if subtitle:
            add_text(slide, 0.6, 1.08, 12.1, 0.5, subtitle, 12, muted)
        line = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.6), Inches(1.55), Inches(12.1), Inches(0.015))
        line.fill.solid()
        line.fill.fore_color.rgb = surface2
        line.line.fill.background()

    def add_footer(slide: Any) -> None:
        add_text(slide, 0.6, 7.08, 8.5, 0.3, "SIME — تقرير موحّد — سري", 8, muted)
        add_text(slide, 11.8, 7.08, 1.0, 0.3, data.get("short_title", "تقرير"), 8, accent, True)

    def new_slide(title: str, subtitle: str = "") -> Any:
        slide = prs.slides.add_slide(blank)
        add_header(slide, title, subtitle)
        add_footer(slide)
        return slide

    def add_table(
        slide: Any,
        headers: list[str],
        rows: list[list[Any]],
        top: float = 1.8,
        left: float = 0.6,
        width: float = 12.1,
        font_size: int = 10,
        row_height: float = 0.36,
        column_widths: list[float] | None = None,
    ) -> None:
        rows = rows or [["لا توجد بيانات"] + [""] * (len(headers) - 1)]
        frame = slide.shapes.add_table(
            len(rows) + 1,
            len(headers),
            Inches(left),
            Inches(top),
            Inches(width),
            Inches(0.4 + row_height * len(rows)),
        )
        table = frame.table
        if column_widths:
            for index, fraction in enumerate(column_widths):
                table.columns[index].width = Inches(width * fraction)
        for index, header in enumerate(headers):
            cell = table.cell(0, index)
            cell.fill.solid()
            cell.fill.fore_color.rgb = surface2
            paragraph = cell.text_frame.paragraphs[0]
            paragraph.alignment = PP_ALIGN.RIGHT
            _pptx_set_rtl(paragraph)
            run = paragraph.add_run()
            run.text = header
            run.font.name = "Arial"
            run.font.size = Pt(font_size)
            run.font.bold = True
            run.font.color.rgb = accent
        for row_index, row in enumerate(rows, start=1):
            table.rows[row_index].height = Inches(row_height)
            for column_index, value in enumerate(row):
                cell = table.cell(row_index, column_index)
                cell.fill.solid()
                cell.fill.fore_color.rgb = surface if row_index % 2 else ink
                paragraph = cell.text_frame.paragraphs[0]
                paragraph.alignment = PP_ALIGN.RIGHT
                _pptx_set_rtl(paragraph)
                run = paragraph.add_run()
                run.text = str(value if value is not None else "")
                run.font.name = "Arial"
                run.font.size = Pt(font_size - 1)
                run.font.color.rgb = text

    def kpi_slide() -> None:
        slide = new_slide("الملخص التنفيذي والمؤشرات", "أرقام نطاق التقرير كاملة قبل الدخول في التفاصيل")
        totals = (data.get("analysis") or {}).get("totals") or {}
        items = [
            ("الأحداث", totals.get("events", 0), accent),
            ("التنبيهات", totals.get("alerts", 0), neon),
            ("المضيفون", totals.get("hosts", 0), text),
            ("عناوين المصدر", totals.get("source_ips", 0), text),
            ("القواعد", totals.get("rules", 0), text),
        ]
        for index, (label, value, color) in enumerate(items):
            left = 0.6 + index * 2.45
            card = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(left), Inches(2.1), Inches(2.2), Inches(1.8))
            card.fill.solid()
            card.fill.fore_color.rgb = surface
            card.line.color.rgb = surface2
            add_text(slide, left + 0.15, 2.35, 1.9, 0.7, str(value), 30, color, True)
            add_text(slide, left + 0.15, 3.12, 1.9, 0.4, label, 12, muted)
        add_text(
            slide,
            0.6,
            4.35,
            12.1,
            1.6,
            "هذه المؤشرات محسوبة من نفس نموذج السجل الموحّد، وتظهر بنفس الترتيب في PDF و CSV.",
            12,
            muted,
        )

    def distribution_slide(title: str, items: list[dict[str, Any]], subtitle: str = "") -> None:
        slide = new_slide(title, subtitle)
        rows = [[item.get("key"), item.get("count")] for item in items]
        add_table(slide, ["البند", "العدد"], rows, column_widths=[0.75, 0.25])

    def list_slide(title: str, items: list[dict[str, Any]], key_label: str, subtitle: str = "") -> None:
        slide = new_slide(title, subtitle)
        rows = [[item.get("key"), item.get("count")] for item in items]
        add_table(slide, [key_label, "العدد"], rows, column_widths=[0.75, 0.25])

    title_slide = prs.slides.add_slide(blank)
    set_background(title_slide)
    accent_bar = title_slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, Inches(0.16), prs.slide_height)
    accent_bar.fill.solid()
    accent_bar.fill.fore_color.rgb = accent
    accent_bar.line.fill.background()
    add_text(title_slide, 1.1, 1.8, 11.2, 0.6, "منصة SIME — مركز العمليات الأمنية", 16, accent, True)
    add_text(title_slide, 1.1, 2.5, 11.2, 1.4, data.get("title", "تقرير"), 40, text, True)
    add_text(title_slide, 1.1, 4.0, 11.2, 1.1, "تقرير موحّد للسجلات والأحداث ومخرجات التسليم إلى المشاريع 1 و2 و3", 15, muted)
    time_range = data.get("time_range") or {}
    add_text(title_slide, 1.1, 5.4, 11.2, 0.9, f"{time_range.get('from')}  ←  {time_range.get('to')}", 12, text)
    add_text(title_slide, 1.1, 6.2, 11.2, 0.5, f"معرّف التصدير: {data.get('export_id')}", 10, muted)

    index_slide = new_slide("فهرس المحتويات", "نفس الترتيب في PDF و PowerPoint")
    for index, item in enumerate(data.get("index") or []):
        column = index // 6
        row = index % 6
        add_text(
            index_slide,
            0.8 + column * 6.1,
            1.9 + row * 0.78,
            5.8,
            0.6,
            f"{item['no']}. {item['title']}",
            14,
            text,
        )

    kpi_slide()
    analysis = data.get("analysis") or {}
    distribution_slide("التوزيع حسب المصدر", analysis.get("by_source") or [], "عائلات المصادر الثمانية")
    distribution_slide("التوزيع حسب الخطورة", analysis.get("by_severity") or [], "severity labels")
    distribution_slide("جودة المعالجة", analysis.get("by_quality") or [], "complete / partial / unparsed")

    period_slide = new_slide("التحليل الزمني المفهرس", f"مستوى التفصيل: {(data.get('granularity') or {}).get('label')}")
    period_rows = [
        [
            bucket.get("period"),
            bucket.get("events", 0),
            bucket.get("alerts", 0),
            ", ".join(
                f"{source}: {count}"
                for source, count in list((bucket.get("by_source") or {}).items())[:2]
            )
            or "—",
        ]
        for bucket in (analysis.get("periods") or [])[:16]
    ]
    add_table(period_slide, ["الفترة", "الأحداث", "التنبيهات", "أعلى المصادر"], period_rows, column_widths=[0.28, 0.14, 0.16, 0.42], font_size=10)

    list_slide("أعلى المضيفين", analysis.get("top_hosts") or [], "المضيف")
    list_slide("أعلى عناوين المصدر", analysis.get("top_source_ips") or [], "عنوان IP")
    list_slide("أعلى القواعد", analysis.get("top_rules") or [], "القاعدة")

    alert_slide = new_slide("التنبيهات الأمنية", "توزيع الخطورة وأعلى التنبيهات مخاطرة")
    add_table(
        alert_slide,
        ["الخطورة", "العدد"],
        [[item.get("key"), item.get("count")] for item in (analysis.get("alerts_by_severity") or [])],
        top=1.8,
        width=5.6,
        column_widths=[0.7, 0.3],
        font_size=10,
    )
    add_table(
        alert_slide,
        ["التنبيه", "العنوان", "المخاطر", "الحالة"],
        [
            [
                _short(alert.get("alert_id"), 16),
                _short(alert.get("title"), 32),
                alert.get("risk_score"),
                alert.get("status"),
            ]
            for alert in (data.get("alerts") or [])[:10]
        ],
        top=1.8,
        left=6.4,
        width=6.3,
        column_widths=[0.25, 0.45, 0.12, 0.18],
        font_size=9,
    )

    form_slide = new_slide("نموذج السجل الموحّد", "الحقول التي يراها الآخرون بنفس الأسماء والترتيب")
    add_table(
        form_slide,
        ["الحقل", "الاسم", "النوع", "مطلوب"],
        [
            [field["label"], field["name"], field["type"], "نعم" if field["required"] else "لا"]
            for field in (data.get("record_form") or [])
        ],
        column_widths=[0.34, 0.30, 0.18, 0.18],
        font_size=9,
        row_height=0.31,
    )

    handoff_slide = new_slide("حالة التسليم إلى المشاريع 1 و2 و3", "مخرجات التسليم كما تظهر في التقرير")
    add_table(
        handoff_slide,
        ["المستهلك", "المورد", "الاشتراك", "الصيغة", "الحالة", "آخر تسليم"],
        [
            [
                item.get("consumer"),
                item.get("resource") or "events",
                item.get("name"),
                item.get("format"),
                "نشط" if item.get("is_active") else "معطّل",
                _short(item.get("last_delivery_at"), 19),
            ]
            for item in (analysis.get("handoff") or [])[:6]
        ],
        column_widths=[0.11, 0.10, 0.25, 0.08, 0.09, 0.37],
        font_size=9,
    )

    if data.get("report_type") == "p2":
        mitre = analysis.get("mitre") or {}
        mitre_slide = new_slide("تكتيكات وتقنيات MITRE ATT&CK", "مخرجات المنصة 2 — صيد التهديدات")
        add_table(
            mitre_slide,
            ["التكتيك", "العدد"],
            [[item.get("key"), item.get("count")] for item in (mitre.get("tactics") or [])],
            top=1.8,
            width=5.8,
            column_widths=[0.75, 0.25],
            font_size=10,
        )
        add_table(
            mitre_slide,
            ["التقنية", "العدد"],
            [[item.get("key"), item.get("count")] for item in (mitre.get("techniques") or [])],
            top=1.8,
            left=6.6,
            width=6.1,
            column_widths=[0.78, 0.22],
            font_size=9,
        )

    if data.get("report_type") == "p3":
        forensics = analysis.get("forensics") or {}
        forensic_slide = new_slide("الملفات والعمليات والتسلسل الجنائي", "مخرجات المنصة 3 — التحليل الجنائي")
        add_table(
            forensic_slide,
            ["الملف", "العدد"],
            [[item.get("key"), item.get("count")] for item in (forensics.get("files") or [])],
            top=1.8,
            width=5.8,
            column_widths=[0.75, 0.25],
            font_size=9,
        )
        add_table(
            forensic_slide,
            ["العملية", "العدد"],
            [[item.get("key"), item.get("count")] for item in (forensics.get("processes") or [])],
            top=1.8,
            left=6.6,
            width=6.1,
            column_widths=[0.75, 0.25],
            font_size=9,
        )
        add_text(
            forensic_slide,
            0.6,
            6.1,
            12.1,
            0.6,
            f"متوسط تأخير الاستقبال: {forensics.get('average_latency_seconds')} ثانية — أقصى تأخير: {forensics.get('max_latency_seconds')} ثانية",
            11,
            muted,
        )

    headers, rows = _table_rows(data, 50)
    chunk = 10
    for page, start in enumerate(range(0, len(rows), chunk), start=1):
        slide = new_slide(f"السجلات التفصيلية ({page})", f"نموذج موحّد — أول {start + 1} إلى {min(start + chunk, len(rows))}")
        add_table(
            slide,
            headers,
            rows[start : start + chunk],
            column_widths=[1 / len(headers)] * len(headers),
            font_size=8,
            row_height=0.42,
        )
    if not rows:
        slide = new_slide("السجلات التفصيلية", "لا توجد سجلات في النطاق")
        add_text(slide, 0.8, 2.2, 12.0, 1.0, "لا توجد سجلات لعرضها في هذا النطاق الزمني.", 16, muted)

    alert_rows = [
        [
            _short(alert.get("alert_id"), 16),
            _short(alert.get("title"), 36),
            alert.get("severity"),
            alert.get("risk_score"),
            alert.get("status"),
            alert.get("occurrence_count"),
        ]
        for alert in (data.get("alerts") or [])[:30]
    ]
    for page, start in enumerate(range(0, len(alert_rows), 10), start=1):
        slide = new_slide(f"تفاصيل التنبيهات ({page})", "التنبيهات الأمنية ضمن النطاق")
        add_table(
            slide,
            ["التنبيه", "العنوان", "الخطورة", "المخاطر", "الحالة", "التكرار"],
            alert_rows[start : start + 10],
            column_widths=[0.18, 0.36, 0.10, 0.10, 0.14, 0.12],
            font_size=9,
        )

    closing = prs.slides.add_slide(blank)
    set_background(closing)
    add_text(closing, 1.1, 2.6, 11.0, 1.0, "نهاية التقرير", 36, accent, True)
    add_text(closing, 1.1, 3.7, 11.0, 1.0, "كل الصيغ تشترك في نفس النموذج والفهرس — والنسخة الاحتياطية تحفظ الأصل.", 14, muted)

    buffer = io.BytesIO()
    prs.save(buffer)
    return buffer.getvalue()


def _build_backup_payload(
    time_from: datetime,
    time_to: datetime,
    events: list[NormalizedEvent],
    alerts: list[AlertState],
) -> dict[str, Any]:
    export_id = str(uuid.uuid4())
    return {
        "schema": SCHEMA_VERSION,
        "_type": "meta",
        "platform": "SIME",
        "version": PLATFORM_VERSION,
        "export_id": export_id,
        "generated_at": datetime.now(UTC).isoformat(),
        "generated_by": "sime-backup",
        "time_range": {"from": time_from.isoformat(), "to": time_to.isoformat()},
        "event_count": len(events),
        "alert_count": len(alerts),
        "record_form": UNIFIED_RECORD_FIELDS,
    }


async def full_backup_service(
    session: AsyncSession,
    *,
    time_from: datetime,
    time_to: datetime,
) -> tuple[str, str]:
    events, _ = await _fetch_events(
        session,
        time_from=time_from,
        time_to=time_to,
        limit=MAX_EXPORT_EVENTS,
    )
    alerts, _ = await _fetch_alerts(
        session,
        time_from=time_from,
        time_to=time_to,
        limit=MAX_EXPORT_ALERTS,
    )
    meta = _build_backup_payload(time_from, time_to, events, alerts)
    lines = [json.dumps(meta, ensure_ascii=False, separators=(",", ":"), default=str)]
    for event in events:
        record = _event_full(event)
        record["_type"] = "event"
        lines.append(json.dumps(record, ensure_ascii=False, separators=(",", ":"), default=str))
    for alert in alerts:
        record = _alert_unified(alert)
        record["_type"] = "alert"
        lines.append(json.dumps(record, ensure_ascii=False, separators=(",", ":"), default=str))
    content = "\n".join(lines) + "\n"
    return content, f"sime-backup-{meta['export_id'][:8]}.ndjson"


async def backup_archive_service(
    session: AsyncSession,
    *,
    time_from: datetime,
    time_to: datetime,
) -> tuple[bytes, str, dict[str, Any]]:
    events, _ = await _fetch_events(
        session,
        time_from=time_from,
        time_to=time_to,
        limit=MAX_EXPORT_EVENTS,
    )
    alerts, _ = await _fetch_alerts(
        session,
        time_from=time_from,
        time_to=time_to,
        limit=MAX_EXPORT_ALERTS,
    )
    meta = _build_backup_payload(time_from, time_to, events, alerts)
    event_lines = [
        json.dumps({**_event_full(event), "_type": "event"}, ensure_ascii=False, separators=(",", ":"), default=str)
        for event in events
    ]
    alert_lines = [
        json.dumps({**_alert_unified(alert), "_type": "alert"}, ensure_ascii=False, separators=(",", ":"), default=str)
        for alert in alerts
    ]
    manifest = {
        **meta,
        "files": {
            "events.ndjson": len(event_lines),
            "alerts.ndjson": len(alert_lines),
            "manifest.json": 1,
            "README.txt": 1,
        },
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2, default=str))
        archive.writestr("events.ndjson", "\n".join(event_lines) + ("\n" if event_lines else ""))
        archive.writestr("alerts.ndjson", "\n".join(alert_lines) + ("\n" if alert_lines else ""))
        archive.writestr(
            "README.txt",
            "SIME Backup\n"
            "===========\n"
            "events.ndjson : الأحداث الموحّدة كاملة (payload).\n"
            "alerts.ndjson : التنبيهات وحالتها.\n"
            "manifest.json : البيانات الوصفية والنطاق الزمني ونموذج السجل.\n",
        )
    filename = f"sime-backup-{meta['export_id'][:8]}.zip"
    return buffer.getvalue(), filename, manifest


def _backup_dir() -> Path:
    return get_settings().repo_root / "backups"


async def save_backup_service(
    session: AsyncSession,
    *,
    time_from: datetime,
    time_to: datetime,
) -> dict[str, Any]:
    content, filename, manifest = await backup_archive_service(
        session,
        time_from=time_from,
        time_to=time_to,
    )
    target = _backup_dir() / filename
    await asyncio.to_thread(target.parent.mkdir, parents=True, exist_ok=True)
    await asyncio.to_thread(target.write_bytes, content)
    return {
        "filename": filename,
        "path": f"backups/{filename}",
        "size_bytes": len(content),
        "created_at": datetime.now(UTC).isoformat(),
        "event_count": manifest.get("event_count", 0),
        "alert_count": manifest.get("alert_count", 0),
        "export_id": manifest.get("export_id"),
    }


def list_saved_backups_service() -> list[dict[str, Any]]:
    directory = _backup_dir()
    if not directory.is_dir():
        return []
    items = []
    for path in directory.glob("sime-backup-*.zip"):
        stat = path.stat()
        items.append(
            {
                "filename": path.name,
                "path": f"backups/{path.name}",
                "size_bytes": stat.st_size,
                "modified_at": datetime.fromtimestamp(stat.st_mtime, UTC).isoformat(),
            }
        )
    return sorted(items, key=lambda item: item["modified_at"], reverse=True)
