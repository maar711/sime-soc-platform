"""Decode Wazuh JSON archive records without losing Wazuh's own analysis.

Wazuh has already run its decoders and rules before writing an archive record.
Re-parsing only the raw line throws away the most valuable fields: the rule
level, the rule description, the MITRE mapping, the agent identity, and the
structured ``data``/``syscheck``/``vulnerability`` payloads. This module maps
those fields into the platform event before the family-specific mapping runs,
so the platform consumes Wazuh's analysis instead of guessing it again.

Nothing here writes to Wazuh or relies on its API; it only reads the archive
record shape.
"""

from __future__ import annotations

from typing import Any

_TOP_LEVEL_DATA_KEYS = ("syscheck", "vulnerability", "sca", "rootcheck")

_COMPLIANCE_KEYS = (
    "pci_dss",
    "gdpr",
    "hipaa",
    "nist_800_53",
    "tsc",
    "cis",
    "pci_dss_3_2_1",
    "pci_dss_4_0",
)


def is_wazuh_document(document: Any) -> bool:
    """True for a Wazuh archive/alert record rather than an arbitrary JSON log."""
    if not isinstance(document, dict):
        return False
    has_wazuh_hint = any(
        key in document
        for key in ("agent", "location", "full_log", "manager", "decoder")
    ) or any(key in document for key in _TOP_LEVEL_DATA_KEYS)
    rule = document.get("rule")
    if isinstance(rule, dict):
        return has_wazuh_hint or any(
            key in rule for key in ("level", "description", "groups", "mitre")
        )
    return isinstance(document.get("agent"), dict) and has_wazuh_hint


def original_text(document: dict[str, Any]) -> str:
    """Return the log line Wazuh decoded, not the JSON envelope around it."""
    for key in ("full_log", "message"):
        value = document.get(key)
        if isinstance(value, str) and value.strip():
            return value
    rule = document.get("rule")
    if isinstance(rule, dict):
        description = rule.get("description")
        if isinstance(description, str) and description.strip():
            return description.strip()
    return ""


def event_time(document: dict[str, Any]) -> Any:
    """Return the best timestamp value; the caller normalizes it to ISO-8601."""
    candidates: list[Any] = [document.get("timestamp"), document.get("@timestamp")]
    win = _nested(document, "data", "win", "system", "systemTime")
    candidates.append(win)
    syscheck = document.get("syscheck")
    if isinstance(syscheck, dict):
        candidates.append(syscheck.get("mtime_after"))
    for candidate in candidates:
        if candidate not in (None, ""):
            return candidate
    return None


def apply(document: dict[str, Any], event: dict[str, Any]) -> None:
    """Overlay Wazuh's structured analysis onto a normalized event."""
    if not isinstance(document, dict):
        return
    _apply_rule(document, event)
    _apply_agent(document, event)
    _apply_location_and_decoder(document, event)
    _apply_data(document, event)
    _apply_syscheck(document, event)
    _apply_vulnerability(document, event)
    _apply_sca(document, event)


def _apply_rule(document: dict[str, Any], event: dict[str, Any]) -> None:
    rule = document.get("rule")
    if not isinstance(rule, dict):
        return

    rule_id = _string(rule.get("id"))
    level = _integer(rule.get("level"))
    name = _string(rule.get("description")) or _string(rule.get("name"))
    groups = _string_list(rule.get("groups")) or _string_list(rule.get("group"))
    mitre = _mitre(rule.get("mitre"))

    target = event.setdefault("rule", {})
    if rule_id:
        target["id"] = rule_id
    if name:
        target["name"] = name
    if level is not None:
        target["level"] = max(0, min(15, level))
        event.setdefault("event", {})["severity"] = max(1, min(15, level))
    if groups:
        target["groups"] = groups
    if mitre:
        target["mitre"] = mitre
    compliance = {
        key: _string_list(rule.get(key))
        for key in _COMPLIANCE_KEYS
        if _string_list(rule.get(key))
    }
    if compliance:
        target["compliance"] = compliance
    target["source_engine"] = "wazuh"

    if level is not None and name and not event.get("message"):
        event["message"] = name
    _infer_event_from_groups(event, groups)


def _infer_event_from_groups(event: dict[str, Any], groups: list[str]) -> None:
    event_body = event.setdefault("event", {})
    if event_body.get("action") not in (None, "", "unknown"):
        return
    group_set = {group.casefold() for group in groups}

    if group_set & {"authentication_failed", "authentication_failure", "auth_failed"}:
        event_body.update(
            {
                "action": "authentication_failure",
                "category": ["authentication"],
                "type": ["start", "denied"],
                "outcome": "failure",
            }
        )
    elif group_set & {"authentication_success", "auth_success"}:
        event_body.update(
            {
                "action": "authentication_success",
                "category": ["authentication"],
                "type": ["start", "allowed"],
                "outcome": "success",
            }
        )


def _apply_agent(document: dict[str, Any], event: dict[str, Any]) -> None:
    agent = document.get("agent")
    if not isinstance(agent, dict):
        return

    name = _string(agent.get("name"))
    agent_id = _string(agent.get("id"))
    ip = _string(agent.get("ip"))
    if name:
        host = event.setdefault("host", {})
        host.setdefault("hostname", name)
    labels = event.setdefault("labels", {})
    if agent_id:
        labels["wazuh_agent_id"] = agent_id
    if name:
        labels["wazuh_agent_name"] = name
    if ip and ip not in {"any", "0.0.0.0"}:
        labels["wazuh_agent_ip"] = ip

    manager = document.get("manager")
    if isinstance(manager, dict):
        version = _string(manager.get("version"))
        if version:
            collector = event.setdefault("collector", {})
            collector.setdefault("version", version)


def _apply_location_and_decoder(document: dict[str, Any], event: dict[str, Any]) -> None:
    location = _string(document.get("location"))
    log = event.setdefault("log", {})
    log.setdefault("origin", "wazuh_agent")
    labels = event.setdefault("labels", {})
    if location:
        labels["wazuh_location"] = location
        if location.startswith("/var/log/"):
            log.setdefault("file", {})["path"] = location

    decoder = document.get("decoder")
    decoder_name = ""
    if isinstance(decoder, dict):
        decoder_name = _string(decoder.get("name"))
    elif isinstance(decoder, str):
        decoder_name = decoder.strip()
    if decoder_name:
        log.setdefault("logger", decoder_name)
        labels["wazuh_decoder"] = decoder_name


def _apply_data(document: dict[str, Any], event: dict[str, Any]) -> None:
    data = document.get("data")
    if not isinstance(data, dict):
        return

    _apply_audit(data.get("audit"), event)

    srcip = _first_string(data, "srcip", "src_ip", "srcIp")
    dstip = _first_string(data, "dstip", "dst_ip", "dstIp")
    srcport = _first_integer(data, "srcport", "src_port", "srcPort")
    dstport = _first_integer(data, "dstport", "dst_port", "dstPort")
    protocol = _first_string(data, "protocol", "proto")
    user_name = _first_string(data, "srcuser", "src_user", "user", "dstuser")

    if srcip:
        event.setdefault("source", {}).setdefault("ip", srcip)
    if srcport is not None:
        event.setdefault("source", {}).setdefault("port", srcport)
    if dstip:
        event.setdefault("destination", {}).setdefault("ip", dstip)
    if dstport is not None:
        event.setdefault("destination", {}).setdefault("port", dstport)
    if protocol:
        event.setdefault("network", {}).setdefault("protocol", protocol)
    if user_name:
        event.setdefault("user", {}).setdefault("name", user_name)

    event_body = event.setdefault("event", {})
    action = _first_string(data, "action")
    if action and event_body.get("action") in (None, "", "unknown"):
        event_body["action"] = action.casefold().replace(" ", "_")

    labels = event.setdefault("labels", {})
    for source_key, label_key in (
        ("url", "url"),
        ("status", "status"),
        ("id", "wazuh_data_id"),
        ("extra_data", "extra_data"),
    ):
        value = _string(data.get(source_key))
        if value:
            labels[label_key] = value


def _apply_audit(audit: Any, event: dict[str, Any]) -> None:
    if not isinstance(audit, dict):
        return

    uid = _first_string(audit, "uid", "auid", "euid")
    user_name = _first_string(audit, "acct", "uname")
    pid = _first_integer(audit, "pid")
    command = _first_string(audit, "command", "cmd")
    executable = _first_string(audit, "exe")
    comm = _first_string(audit, "comm")
    path = _first_string(audit, "path", "name", "directory", "file")
    success = _first_string(audit, "success")
    audit_type = _first_string(audit, "type")
    syscall = _first_string(audit, "syscall")
    key = _first_string(audit, "key")

    if uid:
        event.setdefault("user", {}).setdefault("id", uid)
    if user_name:
        event.setdefault("user", {}).setdefault("name", user_name)
    if pid is not None:
        event.setdefault("process", {})["pid"] = pid
    if comm:
        event.setdefault("process", {}).setdefault("name", comm)
    if executable:
        event.setdefault("process", {}).setdefault("executable", executable)
    if command:
        event.setdefault("process", {}).setdefault("command_line", command)
    if path:
        event.setdefault("file", {})["path"] = path

    event_body = event.setdefault("event", {})
    if event_body.get("action") in (None, "", "unknown"):
        if audit_type and audit_type.casefold() == "user_auth" and success == "yes":
            event_body.update(
                {
                    "action": "authentication_success",
                    "category": ["authentication"],
                    "outcome": "success",
                }
            )
        elif success == "no":
            event_body.update(
                {
                    "action": "syscall_denied",
                    "category": ["process"],
                    "outcome": "failure",
                }
            )
        elif syscall:
            event_body.update(
                {
                    "action": "syscall_executed",
                    "category": ["process"],
                    "outcome": "success",
                }
            )

    labels = event.setdefault("labels", {})
    for label_key, value in (
        ("audit_type", audit_type),
        ("audit_syscall", syscall),
        ("audit_key", key),
        ("audit_success", success),
    ):
        if value:
            labels[label_key] = value


def _apply_syscheck(document: dict[str, Any], event: dict[str, Any]) -> None:
    syscheck = document.get("syscheck")
    if not isinstance(syscheck, dict):
        data = document.get("data")
        syscheck = data.get("syscheck") if isinstance(data, dict) else None
    if not isinstance(syscheck, dict):
        return

    change = _string(syscheck.get("event")).casefold()
    if change not in {"added", "modified", "deleted"}:
        return

    path = _string(syscheck.get("path"))
    size = _integer(syscheck.get("size_after"))
    if size is None:
        size = _integer(syscheck.get("size_before"))
    hashes = {
        name: _string(syscheck.get(f"{name}_after")) or _string(syscheck.get(f"{name}_before"))
        for name in ("md5", "sha1", "sha256")
    }
    hashes = {name: value for name, value in hashes.items() if value}

    file_info = event.setdefault("file", {})
    if path:
        file_info["path"] = path
        file_info["name"] = path.replace("\\", "/").rsplit("/", 1)[-1]
    if size is not None:
        file_info["size"] = size
    if hashes:
        file_info["hash"] = hashes

    event_body = event.setdefault("event", {})
    event_body.update(
        {
            "action": f"file_{change}",
            "category": ["file"],
            "type": ["change"],
            "outcome": "success",
        }
    )
    if not _rule_has_level(event):
        event_body["severity"] = 7 if change != "deleted" else 8

    user_name = _first_string(syscheck, "uname_after", "uname_before")
    uid = _first_string(syscheck, "uid_after", "uid_before")
    if user_name:
        event.setdefault("user", {}).setdefault("name", user_name)
    if uid:
        event.setdefault("user", {}).setdefault("id", uid)

    labels = event.setdefault("labels", {})
    labels["syscheck_event"] = change
    for label_key, value in (
        ("syscheck_mode", _first_string(syscheck, "mode")),
        ("syscheck_perm", _first_string(syscheck, "perm_after")),
        ("syscheck_mtime", _first_string(syscheck, "mtime_after")),
    ):
        if value:
            labels[label_key] = value


def _apply_vulnerability(document: dict[str, Any], event: dict[str, Any]) -> None:
    vulnerability = document.get("vulnerability")
    if not isinstance(vulnerability, dict):
        data = document.get("data")
        vulnerability = data.get("vulnerability") if isinstance(data, dict) else None
    if not isinstance(vulnerability, dict):
        return

    severity = _string(vulnerability.get("severity")).casefold()
    severity_level = {
        "critical": 13,
        "high": 10,
        "medium": 7,
        "low": 4,
    }.get(severity)

    event_body = event.setdefault("event", {})
    event_body.update(
        {
            "action": "vulnerability_detected",
            "category": ["vulnerability"],
            "type": ["info"],
            "outcome": "success",
        }
    )
    if severity_level is not None and not _rule_has_level(event):
        event_body["severity"] = severity_level

    package = vulnerability.get("package")
    package = package if isinstance(package, dict) else {}
    labels = event.setdefault("labels", {})
    for label_key, value in (
        ("vulnerability_severity", severity),
        ("vulnerability_cve", _string(vulnerability.get("cve"))),
        ("vulnerability_package", _string(package.get("name")) or _string(vulnerability.get("package"))),
        ("vulnerability_version", _string(package.get("version")) or _string(vulnerability.get("version"))),
        ("vulnerability_published", _string(vulnerability.get("published"))),
    ):
        if value:
            labels[label_key] = value


def _apply_sca(document: dict[str, Any], event: dict[str, Any]) -> None:
    sca = document.get("sca")
    if not isinstance(sca, dict):
        data = document.get("data")
        sca = data.get("sca") if isinstance(data, dict) else None
    if not isinstance(sca, dict):
        return

    check = sca.get("check")
    check = check if isinstance(check, dict) else {}
    result = _string(check.get("result")) or _string(sca.get("result"))
    passed = result.casefold() in {"passed", "pass", "ok"}

    event_body = event.setdefault("event", {})
    event_body.update(
        {
            "action": "sca_check_passed" if passed else "sca_check_failed",
            "category": ["configuration"],
            "type": ["info"],
            "outcome": "success" if passed else "failure",
        }
    )
    if not _rule_has_level(event):
        event_body["severity"] = 4 if passed else 8

    labels = event.setdefault("labels", {})
    for label_key, value in (
        ("sca_check_id", _string(check.get("id"))),
        ("sca_check_title", _string(check.get("title"))),
        ("sca_policy", _string(sca.get("policy"))),
    ):
        if value:
            labels[label_key] = value


def _rule_has_level(event: dict[str, Any]) -> bool:
    rule = event.get("rule")
    return isinstance(rule, dict) and rule.get("level") is not None


def _mitre(value: Any) -> dict[str, list[str]]:
    if not isinstance(value, dict):
        return {}
    result: dict[str, list[str]] = {}
    for key in ("id", "tactic", "technique"):
        items = _string_list(value.get(key))
        if items:
            result[key] = items
    return result


def _string(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value).strip()


def _integer(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        items = [item.strip() for item in value.split(",")]
    elif isinstance(value, (list, tuple, set)):
        items = [_string(item) for item in value]
    else:
        return []
    return [item for item in items if item]


def _nested(document: dict[str, Any], *keys: str) -> Any:
    current: Any = document
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def _first_string(mapping: dict[str, Any], *keys: str) -> str:
    for key in keys:
        value = _string(mapping.get(key))
        if value:
            return value
    return ""


def _first_integer(mapping: dict[str, Any], *keys: str) -> int | None:
    for key in keys:
        value = _integer(mapping.get(key))
        if value is not None:
            return value
    return None
