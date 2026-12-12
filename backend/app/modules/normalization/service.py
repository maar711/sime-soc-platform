"""التوحيد — تحويل سجل خام من أي عائلة إلى حدث ECS موحّد.

الطبقة التي تعرف **معنى** الحقول لا صيغتها. تقرأ ملفات تعيين YAML من
`normalization/mappings/*.yml` (مثبّتة في الحاوية للقراءة) وتحوّل سطراً
خاماً إلى شكل `normalized-event.v1` القابل للتسليم.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any

import yaml

from app.core.config import get_settings
from app.core.logging import get_logger
from app.modules.normalization import wazuh

logger = get_logger(__name__)

# عائلات المصادر الثماني — المرادف YAML لكل عائلة.
# DNS/DHCP/VPN عائلات مستقلة لأنها خدمات مصدر لا مجرد أحداث داخل جدار الحماية:
# الفصل يجعلها قابلة للتصفية والتقارير والصحة دون خلطها بأحداث الفلترة.
_SOURCE_FAMILIES = {
    "windows": "windows",
    "linux": "linux",
    "network_device": "network_device",
    "firewall": "firewall",
    "web_server": "web_server",
    "application": "application",
    "dns": "dns",
    "dhcp": "dhcp",
    "vpn": "vpn",
}

# إغلاق التخزين المؤقت لملفات التعيين.
_MAPPINGS_CACHE: dict[str, dict[str, Any]] = {}


def _load_mapping(source_type: str) -> dict[str, Any] | None:
    """يقرأ ملف التعيين لعائلة المصدر — مع تخزين مؤقت (يُعاد تحميل في dev)."""
    key = _SOURCE_FAMILIES.get(source_type)
    if key is None:
        return None

    path = get_settings().normalization_dir / "mappings" / f"{key}.yml"
    if key in _MAPPINGS_CACHE and _MAPPINGS_CACHE[key].get("_path") == str(path):
        return _MAPPINGS_CACHE[key]

    if not path.exists():
        logger.error("mapping_missing", source_type=source_type, path=str(path))
        raise FileNotFoundError(f"Required normalization mapping is missing: {path}")

    with path.open(encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    data["_path"] = str(path)
    _MAPPINGS_CACHE[key] = data
    return data


def _infer_source_family(original: str, declared: str) -> str:
    """يصحّح عائلة المصدر عندما يكون السجل لخدمة DNS/DHCP/VPN واضحة.

    أجهزة OPNsense/FortiGate ترسل سجلات VPN وDHCP وDNS ضمن Syslog الجدار
    أو جهاز الشبكة. بدون هذا التصحيح تبقى هذه الأحداث مخفية داخل
    `firewall`/`network_device` ولا تظهر كمصادر مستقلة. التصحيح محافظ:
    لا يُطبَّق إلا على عائلتي الشبكة/الجدار، ولا يكتفي بكلمة عامة مثل DNS
    بل يشترط بصمة استعلام/إيجار/جلسة واضحة.
    """
    if declared not in {"network_device", "firewall", "dns", "dhcp", "vpn"}:
        return declared
    text = original.casefold()

    vpn_markers = (
        "openvpn", "wireguard", "ipsec", "strongswan", "charon", "anyconnect",
        "ike_sa", "child_sa", "vpn session", "vpn tunnel",
    )
    if any(marker in text for marker in vpn_markers):
        return "vpn"

    dhcp_markers = (
        "dhcpack", "dhcpdiscover", "dhcprequest", "dhcpnak", "dhcpdecline",
        "dhcpd", "dhcp4_lease", "dhcp6_lease", "dhcpv6", "kea-dhcp",
        "dhcp lease", "lease alloc",
    )
    if any(marker in text for marker in dhcp_markers):
        return "dhcp"

    dns_query_markers = (
        "named[", "unbound[", "dnsmasq", "coredns", "query:", "servfail",
        "nxdomain", "dns query", "dns lookup", "domain name system",
    )
    if any(marker in text for marker in dns_query_markers):
        return "dns"

    return declared


def _normalize_time(value: Any) -> str | None:
    """يحوّل وقتاً من أي شكل إلى ISO8601 UTC."""
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, (int, float)):
        dt = datetime.fromtimestamp(value, tz=UTC)
    elif isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        # صيغ شائعة:
        try:
            # ISO عادي
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            # logfile Time: [22/Mar/2026:09:14:03 +0000]
            m = re.search(
                r"\[(\d{2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-]\d{4})\]",
                s,
            )
            if m:
                months = {
                    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
                    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
                }
                day, mon, year, hh, mm, ss, tz = m.groups()
                tz_offset = int(tz[:3]) * 60 + int(tz[3:5]) * (1 if tz[0] == "+" else -1)
                dt = datetime(
                    int(year), months[mon], int(day), int(hh), int(mm), int(ss),
                    tzinfo=UTC,
                ) - __import__("datetime").timedelta(minutes=tz_offset)
            else:
                # الأقل: نعتبره ISO قصير
                try:
                    dt = datetime.fromisoformat(s)
                except ValueError:
                    logger.debug("unparseable_time", raw=value)
                    return None
    else:
        return None

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


_SYSLOG_RFC5424_HEADER = re.compile(r"^<\d{1,3}>\d\s+(\S+)\s+(\S+)\s+")
_SYSLOG_ISO_HEADER = re.compile(r"^(\d{4}-\d{2}-\d{2}T\S+)\s+(\S+)\s+")
_SYSLOG_RFC3164_HEADER = re.compile(r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(\S+)\s+")


def _extract_syslog_host(text: str) -> str | None:
    """يستخرج اسم المضيف من ترويسة Syslog عند غياب حقل صريح."""
    value = text.strip()
    match = _SYSLOG_RFC5424_HEADER.match(value)
    if match:
        return match.group(2)
    match = _SYSLOG_ISO_HEADER.match(value)
    if match:
        return match.group(2)
    match = _SYSLOG_RFC3164_HEADER.match(value)
    if match:
        host = match.group(1)
        if "[" not in host and ":" not in host and host != "-":
            return host
    return None


def _set_nested(obj: dict[str, Any], path: str, value: Any) -> None:
    """يطبّق مساراً منقوطاً مثل `source.ip` على كائن."""
    parts = path.split(".")
    cur = obj
    for part in parts[:-1]:
        nxt = cur.get(part)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[part] = nxt
        cur = nxt
    cur[parts[-1]] = value


def _apply_captures(
    event: dict[str, Any],
    captures: dict[str, str],
    groups: tuple[str, ...],
    source_line: str,
) -> list[str]:
    """يطبّق تعيين المجموعات الملتقطة على الحقول ECS — ويعيد الحقول المسقطة؟ لا، يعيد الحقول المستخرجة الناجحة."""
    dropped = []
    for field, group_idx in captures.items():
        try:
            idx = int(group_idx) - 1
            value = groups[idx] if idx < len(groups) else None
        except (ValueError, IndexError):
            # ليس رقماً — تعبير خاص مثل `line` (السطر كاملاً) أو `proto_guess`
            if group_idx in ("line", "login_status", "scan_target", "error_detail", "proto_guess"):
                value = _special_capture(group_idx, groups, source_line)
            else:
                dropped.append(field)
                continue
        if value is not None:
            if field in {
                "source.port",
                "destination.port",
                "process.pid",
                "file.size",
                "rule.level",
            }:
                try:
                    value = int(value)
                except (TypeError, ValueError):
                    dropped.append(field)
                    continue
            _set_nested(event, field, value)
    return dropped


def _special_capture(kind: str, groups: tuple[str, ...], source_line: str) -> str | None:
    if kind == "line":
        return source_line
    if kind == "login_status":
        return "logged_in" if "success" in source_line else "login_failed"
    if kind == "scan_target":
        m = re.search(r'"\S+? (\S+) HTTP', source_line)
        return m.group(1) if m else source_line
    if kind == "error_detail":
        return source_line
    if kind == "proto_guess":
        # ليس متاحاً من المجموعات هنا — نحسبه من النمط
        return "tcp" if "proto=6" in source_line else None
    return None


def _json_path(value: Any, path: str) -> Any:
    """يستخرج مساراً منقوطاً من كائن JSON."""
    cur = value
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
    return cur


def _normalize_application(
    raw: dict[str, Any],
) -> tuple[dict[str, Any], list[str]]:
    """البنية الخاصة بسجلات JSON العامة — نعيّن الحقول من كائن بـ field_map."""
    mapping = _load_mapping("application") or {}
    field_map = mapping.get("field_map", {})
    outcome_map = mapping.get("outcome_map", {})
    sev_map = mapping.get("severity_by_log_level", {})

    event: dict[str, Any] = {"event": {"category": ["application"]}}
    dropped: list[str] = []

    for raw_key, ecs_path in field_map.items():
        value = raw.get(raw_key)
        if value is None:
            continue
        if ecs_path == "event.outcome":
            value = outcome_map.get(str(value).lower(), "unknown")
        elif ecs_path == "event.severity":
            value = sev_map.get(str(value).upper(), 4)
        elif ecs_path == "@timestamp":
            value = _normalize_time(value)
        _set_nested(event, ecs_path, value)

    # مصدر غير معروف في labels
    if raw.get("app"):
        event.setdefault("labels", {})["app"] = raw["app"]
    if raw.get("level"):
        event["log"] = {"level": raw["level"]}
        event["event"]["severity"] = sev_map.get(
            str(raw["level"]).upper(),
            mapping.get("default", {}).get("severity", 4),
        )

    return event, dropped


def _normalize_windows(original: str, event: dict[str, Any]) -> bool:
    """Decode JSON or the flattened key/value line emitted by the Windows agent."""
    mapping = _load_mapping("windows")
    if mapping is None:
        raise FileNotFoundError("Required Windows normalization mapping is missing")
    fields: dict[str, Any] = {}
    if original.strip().startswith("{"):
        try:
            decoded = json.loads(original)
        except json.JSONDecodeError:
            return False
        if not isinstance(decoded, dict):
            return False
        fields = decoded
        wazuh_data = decoded.get("data")
        windows_event = wazuh_data.get("win") if isinstance(wazuh_data, dict) else None
        if isinstance(windows_event, dict):
            system = windows_event.get("system")
            system = system if isinstance(system, dict) else {}
            event_data = windows_event.get("eventdata")
            if isinstance(event_data, dict):
                event_data = {
                    key[:1].upper() + key[1:]: value for key, value in event_data.items()
                }
            else:
                event_data = {}
            fields = {
                "EventID": system.get("eventID") or system.get("eventId"),
                "Channel": system.get("channel"),
                "Computer": system.get("computer"),
                "Provider": system.get("providerName"),
                "TimeCreated": system.get("systemTime") or decoded.get("timestamp"),
                "Data": event_data,
                "Message": decoded.get("full_log") or decoded.get("message"),
            }
    else:
        timestamp = re.match(r"^\[([^\]]+)\]", original)
        if timestamp:
            fields["Timestamp"] = timestamp.group(1)
        fields.update(
            {
                key: value.strip('"')
                for key, value in re.findall(
                    r"\b(EventID|Channel|Computer|User|SourceIP)=([^\s]+)",
                    original,
                )
            }
        )

    parsed = bool(fields)
    data = fields.get("Data")
    if not isinstance(data, dict):
        data = {}

    raw_event_id = fields.get("EventID", fields.get("EventId", fields.get("event_id")))
    event_id = str(raw_event_id).split("-")[0] if raw_event_id is not None else ""
    event_map = mapping.get("event_type_by_id", {})
    details = event_map.get(event_id)
    if details is None:
        try:
            details = event_map.get(int(event_id))
        except ValueError:
            details = None
    details = details or mapping.get("default", {})

    category = details.get("category", ["windows"])
    event_type = details.get("type", [])
    event_value = event.setdefault("event", {})
    event_value.update(
        {
            "category": category if isinstance(category, list) else [category],
            "type": event_type if isinstance(event_type, list) else [event_type],
            "outcome": details.get("outcome", "unknown"),
            "severity": int(details.get("severity", 6)),
        }
    )
    if details.get("action"):
        event_value["action"] = details["action"]

    user_fields = mapping.get("user_field_by_id", {})
    user_field = user_fields.get(event_id)
    if user_field is None:
        try:
            user_field = user_fields.get(int(event_id))
        except ValueError:
            user_field = None
    user_name = (
        data.get(user_field)
        if user_field
        else None
    ) or fields.get("User") or fields.get("TargetUserName") or data.get("TargetUserName")
    if user_name:
        _set_nested(event, "user.name", user_name)

    hostname = fields.get("Computer") or fields.get("ComputerName")
    if hostname:
        _set_nested(event, "host.hostname", hostname)
    channel = fields.get("Channel")
    if channel:
        _set_nested(event, "log.level", channel)
    source_ip = (
        fields.get("SourceIP")
        or fields.get("Source_IP")
        or fields.get("IpAddress")
        or data.get("IpAddress")
    )
    if source_ip and source_ip != "-":
        _set_nested(event, "source.ip", source_ip)

    provider = str(fields.get("Provider") or "")
    provider_lower = provider.lower()
    message = str(fields.get("Message") or "")
    combined_windows_provider = f"{provider_lower} {message.lower()}"
    if any(token in combined_windows_provider for token in ("dns", "domain name system")):
        if any(token in combined_windows_provider for token in ("servfail", "nxdomain", "failed", "timeout")):
            event["event"]["action"] = "dns_resolution_failed"
            event["event"]["category"] = ["network"]
            event["event"]["outcome"] = "failure"
            event["event"]["severity"] = 6
        else:
            event["event"]["action"] = "dns_query"
            event["event"]["category"] = ["network"]
            event["event"]["outcome"] = "success"
            event["event"]["severity"] = 3
    elif any(token in combined_windows_provider for token in ("dhcp", "dhcpv")):
        if any(token in combined_windows_provider for token in ("nak", "decline", "denied", "failed", "unauthorized")):
            event["event"]["action"] = "dhcp_assignment_failed"
            event["event"]["category"] = ["network"]
            event["event"]["outcome"] = "failure"
            event["event"]["severity"] = 7
        else:
            event["event"]["action"] = "dhcp_lease"
            event["event"]["category"] = ["network"]
            event["event"]["outcome"] = "success"
            event["event"]["severity"] = 4
    elif any(token in combined_windows_provider for token in ("vpn", "ras", "ike", "ipsec", "wireguard", "openvpn")):
        if any(token in combined_windows_provider for token in ("failed", "rejected", "denied", "disconnected")):
            event["event"]["action"] = "vpn_session_failed"
            event["event"]["category"] = ["authentication", "network"]
            event["event"]["outcome"] = "failure"
            event["event"]["severity"] = 8
        elif any(token in combined_windows_provider for token in ("connected", "established", "authenticated")):
            event["event"]["action"] = "vpn_session_started"
            event["event"]["category"] = ["authentication", "network"]
            event["event"]["outcome"] = "success"
            event["event"]["severity"] = 5

    timestamp = _normalize_time(fields.get("Timestamp") or fields.get("TimeCreated"))
    if timestamp:
        event["@timestamp"] = timestamp
    if event_id:
        event.setdefault("labels", {})["windows_event_id"] = event_id
    return parsed


def _agent_envelope(document: dict[str, Any] | None) -> dict[str, Any] | None:
    """Recognize the JSON envelope produced by the SIME endpoint agent."""
    if not isinstance(document, dict):
        return None
    if not isinstance(document.get("_sime"), dict):
        return None
    return document


def _apply_agent_envelope(envelope: dict[str, Any], event: dict[str, Any]) -> bool:
    """Overlay pre-decoded agent fields and report whether decoding succeeded."""
    raw_meta = envelope.get("_sime")
    meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
    message = envelope.get("message")
    if isinstance(message, str) and message.strip():
        event["message"] = message
    elif not event.get("message"):
        event["message"] = str(meta.get("raw") or "")

    for key in (
        "@timestamp",
        "user",
        "source",
        "destination",
        "network",
        "host",
        "process",
        "file",
        "dns",
    ):
        value = envelope.get(key)
        if value is None:
            continue
        if key == "@timestamp":
            normalized = _normalize_time(value)
            if normalized:
                event[key] = normalized
            continue
        if isinstance(value, dict):
            target = event.setdefault(key, {})
            target.update({field: item for field, item in value.items() if item is not None})

    body = envelope.get("event")
    if isinstance(body, dict):
        target = event.setdefault("event", {})
        for key, value in body.items():
            if value is None:
                continue
            if key in {"category", "type"}:
                if isinstance(value, list) and value:
                    target[key] = value
            elif key == "severity":
                try:
                    target["severity"] = max(1, min(15, int(value)))
                except (TypeError, ValueError):
                    continue
            else:
                target[key] = value

    labels = envelope.get("labels")
    if isinstance(labels, dict):
        event.setdefault("labels", {}).update(
            {str(key): value for key, value in labels.items() if value is not None}
        )

    decoder = str(meta.get("decoder") or "").strip()
    if decoder:
        event.setdefault("labels", {})["sime_decoder"] = decoder
        event.setdefault("log", {}).setdefault("logger", decoder)
    return bool(meta.get("decoded"))


def normalize_raw_to_event(
    raw: dict[str, Any],
    event_id: str,
    *,
    now: datetime | None = None,
) -> tuple[dict[str, Any] | None, list[str]]:
    """التحويل الأساسي: سجل خام ← حدث ECS موحّد.

    يُعيد (حدث, قائمة الحقول المسقطة). عند فشل التطبيع التام يعيد (None, ...).
    """
    source_type = raw.get("source_type") or "unknown"
    if source_type not in _SOURCE_FAMILIES:
        # عائلة غير معروفة — نحفظ كـ application عامة
        source_type = "application"

    original = raw.get("original", "")
    now_ts = now or datetime.now(UTC)
    processed_at = now_ts.astimezone(UTC).isoformat().replace("+00:00", "Z")

    # العمود الفقري للحدث الموحّد:
    original_text = original if isinstance(original, str) else ""
    declared_source_type = source_type
    json_input = (
        raw.get("original_format") == "json"
        or original_text.lstrip().startswith("{")
    )
    decoded_json: dict[str, Any] | None = None
    agent_envelope: dict[str, Any] | None = None
    wazuh_document: dict[str, Any] | None = None
    parse_ok = False
    if json_input:
        try:
            decoded = json.loads(original_text)
        except json.JSONDecodeError:
            return None, []
        if not isinstance(decoded, dict):
            return None, []
        decoded_json = decoded
        parse_ok = True

        envelope = _agent_envelope(decoded)
        if envelope is not None:
            agent_envelope = envelope
            raw_meta = envelope.get("_sime")
            meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
            raw_line = str(meta.get("raw") or envelope.get("message") or "")
            if raw_line:
                original_text = raw_line
            if original_text.lstrip().startswith("{"):
                try:
                    nested = json.loads(original_text)
                except json.JSONDecodeError:
                    nested = None
                if isinstance(nested, dict):
                    decoded_json = nested
            parse_ok = bool(meta.get("decoded")) or parse_ok
        elif wazuh.is_wazuh_document(decoded):
            wazuh_document = decoded
            wazuh_line = wazuh.original_text(decoded)
            if wazuh_line:
                original_text = wazuh_line
            parse_ok = True

    if declared_source_type in {"network_device", "firewall", "dns", "dhcp", "vpn"}:
        source_type = _infer_source_family(original_text, declared_source_type)

    wazuh_timestamp = (
        wazuh.event_time(wazuh_document) if wazuh_document is not None else None
    )
    event_timestamp = (
        _normalize_time(wazuh_timestamp)
        or _normalize_time(raw.get("collected_at") or raw.get("received_at"))
        or processed_at
    )

    event: dict[str, Any] = {
        "event_id": event_id,
        "event_version": "1.0",
        "@timestamp": event_timestamp,
        "ingest_timestamp": _normalize_time(raw.get("received_at")) or processed_at,
        "processed_at": processed_at,
        "event": {"kind": "event", "category": [], "type": [], "severity": 5, "severity_label": "medium"},
        "message": original_text or original,
        "collector": {
            "id": raw.get("collector_id") or "unknown",
            "type": raw.get("collector_type") or "unknown",
            "source_type": source_type,
        },
        "pipeline": {
            "parse_ok": False,
            "normalization_ok": True,
            "validation_status": "partial",
            "dropped_fields": [],
            "enrichments": [],
            "quality_score": 40,
            "stages": ["collected"],
        },
    }

    if source_type != declared_source_type:
        event.setdefault("labels", {})["original_source_type"] = declared_source_type
        event.setdefault("soc", {})["detected_source_type"] = source_type

    # المرجع الخام:
    if raw.get("raw_id"):
        event["raw_ref"] = raw["raw_id"]
    if raw.get("source_name"):
        event["source"] = {"name": raw["source_name"]}
    if raw.get("source_hostname"):
        event.setdefault("host", {})["hostname"] = raw["source_hostname"]
    else:
        host = event.setdefault("host", {})
        if not host.get("hostname"):
            syslog_host = _extract_syslog_host(original_text)
            if syslog_host:
                host["hostname"] = syslog_host
    # Syslog/network-device records often have no ``source_ip`` at all. Only
    # touch the event source when an IP exists; indexing ``raw["source_ip"]``
    # unconditionally raised KeyError and made every syslog record retry forever.
    source_ip = raw.get("source_ip")
    if source_ip and (not event.get("source") or "ip" not in event["source"]):
        event.setdefault("source", {})["ip"] = source_ip

    dropped: list[str] = []

    if source_type == "windows" and isinstance(original, str):
        parse_ok = _normalize_windows(original, event) or parse_ok
        action = str(event["event"].get("action") or "")
        detected_windows_family = (
            "dns"
            if action.startswith("dns_")
            else "dhcp"
            if action.startswith("dhcp_")
            else "vpn"
            if action.startswith("vpn_")
            else None
        )
        if detected_windows_family:
            event["collector"]["source_type"] = detected_windows_family
            event.setdefault("labels", {})["original_source_type"] = "windows"
            event.setdefault("soc", {})["detected_source_type"] = detected_windows_family

    # ── عائلة خاصة (JSON تطبيق) ──
    if source_type == "application" and decoded_json is not None:
        obj = decoded_json
        app_event, app_dropped = _normalize_application(obj)
        if isinstance(app_event.get("event"), dict):
            event["event"].update(app_event["event"])
        event.update({key: value for key, value in app_event.items() if key != "event"})
        dropped.extend(app_dropped)

    # ── العائلات النصية (Linux/Firewall/Web/DB/Network) ──
    mapping = _load_mapping(source_type)
    if mapping and isinstance(original_text, str):
        patterns = mapping.get("patterns", [])
        matched = False
        for p in patterns:
            regex = p.get("regex")
            if not regex:
                continue
            m = re.search(regex, original_text)
            if not m:
                continue
            matched = True
            parse_ok = True
            # البنية النصية الموحّدة من المخطط
            ev = {
                "category": p.get("event", {}).get("category", ["unknown"]),
                "type": p.get("event", {}).get("type", ["info"]),
                "action": p.get("event", {}).get("action", "unknown"),
                "outcome": p.get("event", {}).get("outcome", "unknown"),
                "severity": int(p.get("event", {}).get("severity", 5)),
            }
            event["event"].update(ev)
            if p.get("event", {}).get("message"):
                event["message"] = p["event"]["message"]
            dropped += _apply_captures(event, p.get("captures", {}), m.groups(), original_text)
            break

        if not matched and source_type not in {"application", "windows"}:
            # لا نمط طابق — نحفظ كحدث عام بالخطورة الافتراضية
            event["event"].update({"category": [source_type], "outcome": "unknown", "severity": 4})
            # الحفاظ على كل شيء: لا إسقاط، نحتفظ بالسطر في message

    # فشل التوفيق صريح للسجلات من VMware/VMnet8 عبر Syslog:
    # لا نترك SSH failed أو FIM بدونهما داخل network_device.
    if source_type == "network_device" and isinstance(original_text, str):
        ssh_match = re.search(
            r"sshd\[\d+\].*Failed password for (?:invalid user )?(\S+) "
            r"from ([0-9a-fA-F:.]+) port (\d+) ssh2",
            original_text,
        )
        if ssh_match:
            event["event"].update({
                "category": ["authentication"],
                "type": ["start", "denied"],
                "action": "authentication_failure",
                "outcome": "failure",
                "severity": 8,
            })
            _set_nested(event, "user.name", ssh_match.group(1))
            _set_nested(event, "source.ip", ssh_match.group(2))
            parse_ok = True
            dropped = [field for field in dropped if field]

    # Pre-decoded agent fields and Wazuh's own rule/agent/data analysis win
    # over the generic family defaults when they are present.
    if agent_envelope is not None:
        parse_ok = _apply_agent_envelope(agent_envelope, event) or parse_ok
    if wazuh_document is not None:
        wazuh.apply(wazuh_document, event)

    # دار التعيين: event.severity_label و risk_score
    try:
        sev = max(1, min(15, int(event["event"].get("severity", 5))))
    except (TypeError, ValueError):
        sev = 5
    event["event"]["severity"] = sev
    event["event"]["severity_label"] = _severity_label(sev)

    # pipeline
    event["pipeline"]["parse_ok"] = parse_ok
    event["pipeline"]["normalization_ok"] = True
    event["pipeline"]["validation_status"] = (
        "valid" if parse_ok and not dropped else "partial"
    )
    event["pipeline"]["dropped_fields"] = dropped
    event["pipeline"]["quality_score"] = max(
        0, (100 if parse_ok else 40) - len(dropped) * 2
    )
    if parse_ok:
        event["pipeline"]["stages"].append("decoded")
    event["pipeline"]["stages"].append("normalized")

    return event, dropped


def _severity_label(level: int) -> str:
    """تعيين مستوى القاعدة 1-15 إلى تسمية خطورة."""
    if level <= 3:
        return "info"
    if level <= 6:
        return "low"
    if level <= 9:
        return "medium"
    if level <= 12:
        return "high"
    return "critical"
