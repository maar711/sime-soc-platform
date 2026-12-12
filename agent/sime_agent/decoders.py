"""Local pre-decoders for the SIME endpoint agent.

Wazuh agents run their decoders before shipping an event, so rules and the
platform receive named fields instead of an opaque line. The SIME agent does
the same here: it recognizes the common Linux, web, network, and audit formats
on the endpoint and wraps each line in a small JSON envelope with ECS-aligned
fields. The platform can then consume decoded fields directly and only fall
back to its regex mappings for unknown formats.

Every line is still preserved verbatim in ``_sime.raw``.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any

_SYSLOG_RFC5424 = re.compile(
    r"^<\d{1,3}>\d\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\[[^\]]*\]|-)\s*(.*)$"
)
_SYSLOG_ISO = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\S+)\s+(\S+)\s+([\w./-]+)(?:\[(\d+)\])?:\s*(.*)$"
)
_SYSLOG_RFC3164 = re.compile(
    r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+"
    r"([\w./-]+)(?:\[(\d+)\])?:\s*(.*)$"
)
_LEADING_TIMESTAMP = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?"
    r"(?:Z|[+-]\d{2}:?\d{2})?)\s+(.*)$"
)
_KEY_VALUE = re.compile(r'([A-Za-z_][\w.-]*)=("[^"]*"|\S+)')

_SSH_FAILED = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) "
    r"port (?P<port>\d+) ssh2"
)
_SSH_ACCEPTED = re.compile(
    r"Accepted (?P<method>password|publickey) for (?P<user>\S+) from (?P<ip>\S+) "
    r"port (?P<port>\d+) ssh2"
)
_SSH_INVALID = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_SSH_SESSION_END = re.compile(
    r"(?:Connection closed by|Disconnected from) (?:authenticating user )?"
    r"(?P<user>\S+)? ?(?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)"
)
_SUDO = re.compile(
    r"(?P<user>\S+)\s*:\s*(?:TTY=\S+\s*;\s*)?(?:PWD=\S+\s*;\s*)?"
    r"(?:USER=(?P<target>\S+)\s*;\s*)?COMMAND=(?P<command>.+)"
)
_USERADD = re.compile(r"new user: name=(?P<name>[^,\s]+), UID=(?P<uid>\d+)")
_USERDEL = re.compile(r"delete user ['\"]?(?P<name>[^'\"\s]+)")
_GROUPADD = re.compile(r"new group: name=(?P<name>[^,\s]+), GID=(?P<gid>\d+)")
_GROUP_MOD = re.compile(r"(?:add|remove) ['\"]?(?P<user>[^'\"]+)['\"]? to group ['\"]?(?P<group>[^'\"]+)")

_NGINX_ACCESS = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+) (?P<proto>\S+)" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-) "(?P<referrer>[^"]*)" "(?P<ua>[^"]*)"'
)
_NGINX_ERROR = re.compile(
    r"\[(?P<level>error|crit|alert|emerg)\]\s+\d+#\d+:\s+(?:\*\d+\s+)?(?P<detail>.+)"
)
_APACHE_ERROR = re.compile(
    r"^\[[^\]]+\]\s+\[(?P<level>\w+)\]\s+(?:\[pid \d+\]\s+)?"
    r"(?:\[client (?P<ip>[0-9a-fA-F:.]+)(?::\d+)?\]\s+)?(?P<detail>.+)"
)
_ASA = re.compile(r"^%ASA-(?P<level>\d)-(?P<code>\d+):\s*(?P<message>.*)$")
_POSTGRES = re.compile(
    r"^(?P<time>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?(?: \w+)?) "
    r"\[(?P<pid>\d+)\] (?P<user>[^@\s]+)@(?P<db>\S+) "
    r"(?P<level>[A-Z]+):\s*(?P<detail>.*)$"
)
_MYSQL = re.compile(
    r"^(?P<time>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})\s+"
    r"\[(?P<level>\w+)\]\s*(?P<detail>.*)$"
)


def decode_line(
    line: str,
    source_type: str,
    *,
    default_host: str | None = None,
) -> str:
    """Return a JSON envelope for a log line, or the original JSON line."""
    raw = line.rstrip("\r\n")
    if not raw.strip():
        return raw

    stripped = raw.lstrip()
    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            return raw

    fields: dict[str, Any] = {}
    rest, program = _parse_syslog_header(raw, fields, default_host)
    decoder, decoded = _decode_dedicated(rest, program, fields)
    if not decoded:
        decoder = "syslog" if program or fields else "raw"
        decoded = bool(fields)
    return _envelope(raw, source_type, decoder, decoded, fields)


def _parse_syslog_header(
    line: str,
    fields: dict[str, Any],
    default_host: str | None,
) -> tuple[str, str]:
    match = _SYSLOG_RFC5424.match(line)
    if match:
        timestamp, host, program, pid, _msgid, _structured, rest = match.groups()
        _set_timestamp(fields, timestamp)
        _set_host(fields, host, default_host)
        _set_program(fields, program, pid)
        return rest, program

    match = _SYSLOG_ISO.match(line)
    if match:
        timestamp, host, program, pid, rest = match.groups()
        _set_timestamp(fields, timestamp)
        _set_host(fields, host, default_host)
        _set_program(fields, program, pid)
        return rest, program

    match = _SYSLOG_RFC3164.match(line)
    if match:
        stamp, host, program, pid, rest = match.groups()
        _set_timestamp(fields, _rfc3164_to_iso(stamp))
        _set_host(fields, host, default_host)
        _set_program(fields, program, pid)
        return rest, program

    match = _LEADING_TIMESTAMP.match(line)
    if match:
        timestamp, rest = match.groups()
        _set_timestamp(fields, timestamp)
        if default_host:
            _set_host(fields, "", default_host)
        return rest, ""

    return line, ""


def _decode_dedicated(
    text: str,
    program: str,
    fields: dict[str, Any],
) -> tuple[str, bool]:
    lowered = text.casefold()
    program_key = program.casefold().rsplit("/", 1)[-1]

    if program_key.startswith("sshd") or "sshd[" in lowered:
        decoded = _decode_sshd(text, fields)
        if decoded:
            return "sshd", True

    if program_key.startswith("sudo") or text.startswith("sudo:"):
        decoded = _decode_sudo(text, fields)
        if decoded:
            return "sudo", True

    if program_key in {"useradd", "usermod", "userdel", "groupadd", "groupdel", "groupmod"}:
        decoded = _decode_account(text, fields, program_key)
        if decoded:
            return "account", True

    if ("HTTP/" in text or _NGINX_ACCESS.match(text)) and _decode_nginx_access(
        text, fields
    ):
        return "nginx_access", True

    if (
        program_key in {"nginx", "httpd"}
        or ("open()" in text and "failed" in lowered)
    ) and _decode_nginx_error(text, fields):
        return "nginx_error", True

    if (
        program_key in {"apache2", "httpd"}
        or ("[client " in text and "[" in text and "]" in text)
    ) and _decode_apache_error(text, fields):
        return "apache_error", True

    if text.startswith("type=") and "audit(" in text and _decode_auditd(text, fields):
        return "auditd", True

    if ("devname=" in text or "logid=" in text) and _decode_fortigate(text, fields):
        return "fortigate", True

    if text.startswith("%ASA-") and _decode_cisco_asa(text, fields):
        return "cisco_asa", True

    if program_key.startswith("postgres") and _decode_postgres(text, fields):
        return "postgresql", True

    if program_key.startswith(("mysqld", "mariadb")) and _decode_mysql(text, fields):
        return "mysql", True

    return "", False


def _decode_sshd(text: str, fields: dict[str, Any]) -> bool:
    match = _SSH_FAILED.search(text)
    if match:
        invalid = "invalid user" in text.casefold()
        _set_user(fields, match.group("user"))
        _set_source(fields, match.group("ip"), match.group("port"))
        _set_event(
            fields,
            action="authentication_failure",
            category=["authentication"],
            event_type=["start", "denied"],
            outcome="failure",
            severity=8 if invalid else 7,
        )
        if invalid:
            _set_label(fields, "invalid_user", "true")
        return True

    match = _SSH_ACCEPTED.search(text)
    if match:
        _set_user(fields, match.group("user"))
        _set_source(fields, match.group("ip"), match.group("port"))
        _set_event(
            fields,
            action="logon_success",
            category=["authentication"],
            event_type=["start", "allowed"],
            outcome="success",
            severity=4,
        )
        _set_label(fields, "auth_method", match.group("method"))
        return True

    match = _SSH_INVALID.search(text)
    if match:
        _set_user(fields, match.group("user"))
        _set_source(fields, match.group("ip"), match.group("port"))
        _set_event(
            fields,
            action="authentication_failure",
            category=["authentication"],
            event_type=["start", "denied"],
            outcome="failure",
            severity=6,
        )
        _set_label(fields, "invalid_user", "true")
        return True

    match = _SSH_SESSION_END.search(text)
    if match:
        if match.group("user"):
            _set_user(fields, match.group("user"))
        _set_source(fields, match.group("ip"), match.group("port"))
        _set_event(
            fields,
            action="session_closed",
            category=["authentication"],
            event_type=["end"],
            outcome="unknown",
            severity=3,
        )
        return True

    return False


def _decode_sudo(text: str, fields: dict[str, Any]) -> bool:
    match = _SUDO.search(text)
    if not match:
        return False
    _set_user(fields, match.group("user"))
    _set_nested(fields, "process.command_line", match.group("command").strip())
    _set_event(
        fields,
        action="command_executed",
        category=["process"],
        event_type=["info", "allowed"],
        outcome="success",
        severity=6,
    )
    if match.group("target"):
        _set_label(fields, "target_user", match.group("target"))
    return True


def _decode_account(text: str, fields: dict[str, Any], program: str) -> bool:
    match = _USERADD.search(text)
    if match:
        _set_user(fields, match.group("name"))
        _set_nested(fields, "user.id", match.group("uid"))
        _set_event(
            fields,
            action="user_account_created",
            category=["account"],
            event_type=["creation", "allowed"],
            outcome="success",
            severity=9,
        )
        return True

    match = _USERDEL.search(text)
    if match:
        _set_user(fields, match.group("name"))
        _set_event(
            fields,
            action="user_account_deleted",
            category=["account"],
            event_type=["deletion", "allowed"],
            outcome="success",
            severity=8,
        )
        return True

    match = _GROUPADD.search(text)
    if match:
        _set_event(
            fields,
            action="group_created",
            category=["iam"],
            event_type=["creation", "allowed"],
            outcome="success",
            severity=7,
        )
        _set_label(fields, "group_name", match.group("name"))
        _set_label(fields, "group_id", match.group("gid"))
        return True

    match = _GROUP_MOD.search(text)
    if match:
        _set_user(fields, match.group("user"))
        _set_event(
            fields,
            action="group_membership_changed",
            category=["iam"],
            event_type=["change", "allowed"],
            outcome="success",
            severity=7,
        )
        _set_label(fields, "group_name", match.group("group"))
        return True

    if program in {"usermod", "groupmod"}:
        _set_event(
            fields,
            action="account_modified",
            category=["account"],
            event_type=["change", "allowed"],
            outcome="success",
            severity=6,
        )
        return True
    return False


def _decode_nginx_access(text: str, fields: dict[str, Any]) -> bool:
    match = _NGINX_ACCESS.match(text)
    if not match:
        return False
    status = int(match.group("status"))
    path = match.group("path")
    user = match.group("user")
    if user and user != "-":
        _set_user(fields, user)
    _set_source(fields, match.group("ip"), None)
    _set_nested(fields, "network.protocol", match.group("proto").replace("HTTP/", "http/"))
    _set_timestamp(fields, _clf_to_iso(match.group("time")))
    _set_label(fields, "http_method", match.group("method"))
    _set_label(fields, "http_path", path)
    _set_label(fields, "http_status_code", str(status))
    if match.group("bytes") != "-":
        _set_label(fields, "http_bytes", match.group("bytes"))
    if match.group("referrer"):
        _set_label(fields, "http_referrer", match.group("referrer"))
    if match.group("ua"):
        _set_label(fields, "user_agent", match.group("ua"))

    lowered = path.casefold()
    if any(token in lowered for token in ("%27", "'", "union select", "or 1=1", "drop table")):
        _set_event(
            fields,
            action="sqli_attempt",
            category=["web"],
            event_type=["denied", "intrusion_detection"],
            outcome="failure",
            severity=10,
        )
    elif any(token in lowered for token in ("<script>", "%3cscript", "javascript:", "onerror=")):
        _set_event(
            fields,
            action="xss_attempt",
            category=["web"],
            event_type=["denied", "intrusion_detection"],
            outcome="failure",
            severity=9,
        )
    elif status >= 500:
        _set_event(
            fields,
            action="http_server_error",
            category=["web"],
            event_type=["error"],
            outcome="failure",
            severity=6,
        )
    elif status in {401, 403}:
        _set_event(
            fields,
            action="http_denied",
            category=["web"],
            event_type=["denied"],
            outcome="failure",
            severity=6,
        )
    elif status == 404:
        _set_event(
            fields,
            action="http_404_scan",
            category=["web"],
            event_type=["denied", "info"],
            outcome="failure",
            severity=5,
        )
    else:
        _set_event(
            fields,
            action="http_request",
            category=["web"],
            event_type=["access", "info"],
            outcome="success",
            severity=4,
        )
    return True


def _decode_nginx_error(text: str, fields: dict[str, Any]) -> bool:
    match = _NGINX_ERROR.search(text)
    if not match:
        return False
    _set_event(
        fields,
        action="http_server_error",
        category=["web"],
        event_type=["error"],
        outcome="failure",
        severity=6,
    )
    _set_label(fields, "error_level", match.group("level"))
    _set_label(fields, "error_detail", match.group("detail")[:500])
    return True


def _decode_apache_error(text: str, fields: dict[str, Any]) -> bool:
    match = _APACHE_ERROR.match(text)
    if not match:
        return False
    if match.group("ip"):
        _set_source(fields, match.group("ip"), None)
    _set_event(
        fields,
        action="http_server_error",
        category=["web"],
        event_type=["error"],
        outcome="failure",
        severity=6,
    )
    _set_label(fields, "error_level", match.group("level"))
    _set_label(fields, "error_detail", match.group("detail")[:500])
    return True


def _decode_auditd(text: str, fields: dict[str, Any]) -> bool:
    values = _key_values(text)
    audit_type = values.get("type", "").upper()
    if not audit_type:
        return False
    success = values.get("success", "").casefold()
    uid = values.get("auid") or values.get("uid")
    if uid and uid != "4294967295":
        _set_nested(fields, "user.id", uid)
    if values.get("acct"):
        _set_user(fields, values["acct"])
    if values.get("pid"):
        _set_nested(fields, "process.pid", values["pid"])
    if values.get("comm"):
        _set_nested(fields, "process.name", values["comm"])
    if values.get("exe"):
        _set_nested(fields, "process.executable", values["exe"])
    if values.get("a0"):
        command = " ".join(
            values[key] for key in ("a0", "a1", "a2", "a3") if values.get(key)
        )
        _set_nested(fields, "process.command_line", command)
    if values.get("name"):
        _set_nested(fields, "file.path", values["name"])

    if audit_type == "USER_AUTH" or audit_type == "USER_LOGIN":
        _set_event(
            fields,
            action="authentication_success" if success == "yes" else "authentication_failure",
            category=["authentication"],
            event_type=["start"],
            outcome="success" if success == "yes" else "failure",
            severity=4 if success == "yes" else 8,
        )
        if values.get("addr"):
            _set_source(fields, values["addr"], values.get("terminal"))
    elif audit_type == "EXECVE":
        _set_event(
            fields,
            action="command_executed",
            category=["process"],
            event_type=["start"],
            outcome="success" if success != "no" else "failure",
            severity=6,
        )
    else:
        _set_event(
            fields,
            action="syscall_executed" if success != "no" else "syscall_denied",
            category=["process"],
            event_type=["info"],
            outcome="success" if success != "no" else "failure",
            severity=6 if success != "no" else 8,
        )
    _set_label(fields, "audit_type", audit_type)
    for key in ("syscall", "key", "success"):
        if values.get(key):
            _set_label(fields, f"audit_{key}", values[key])
    return True


def _decode_fortigate(text: str, fields: dict[str, Any]) -> bool:
    values = _key_values(text)
    if not values:
        return False
    if values.get("devname"):
        _set_label(fields, "device_name", values["devname"])
    if values.get("devid"):
        _set_label(fields, "device_id", values["devid"])
    if values.get("logid"):
        _set_label(fields, "fortigate_log_id", values["logid"])
    if values.get("policyid"):
        _set_label(fields, "policy_id", values["policyid"])
    if values.get("user"):
        _set_user(fields, values["user"])
    if values.get("srcip"):
        _set_source(fields, values["srcip"], values.get("srcport"))
    if values.get("dstip"):
        _set_nested(fields, "destination.ip", values["dstip"])
    if values.get("dstport"):
        _set_nested(fields, "destination.port", _to_int(values["dstport"]))
    if values.get("proto"):
        _set_nested(fields, "network.protocol", _protocol(values["proto"]))

    action = values.get("action", "").casefold()
    log_type = values.get("type", "").casefold()
    subtype = values.get("subtype", "").casefold()
    status = values.get("status", values.get("result", "")).casefold()
    failed = status in {"failed", "deny", "denied", "error"} or action == "deny"

    if log_type == "vpn" or "vpn" in subtype:
        _set_event(
            fields,
            action="vpn_session_failed" if failed else "vpn_session_started",
            category=["authentication", "network"],
            event_type=["start"],
            outcome="failure" if failed else "success",
            severity=8 if failed else 5,
        )
    elif log_type == "event" and ("admin" in subtype or "login" in subtype):
        _set_event(
            fields,
            action="authentication_failure" if failed else "authentication_success",
            category=["authentication"],
            event_type=["start"],
            outcome="failure" if failed else "success",
            severity=8 if failed else 4,
        )
    elif action == "deny":
        _set_event(
            fields,
            action="firewall_deny",
            category=["network"],
            event_type=["denied", "connection"],
            outcome="failure",
            severity=5,
        )
    elif action == "allow":
        _set_event(
            fields,
            action="firewall_allow",
            category=["network"],
            event_type=["allowed", "connection"],
            outcome="success",
            severity=3,
        )
    else:
        _set_event(
            fields,
            action="firewall_event",
            category=["network"],
            event_type=["info"],
            outcome="unknown",
            severity=4,
        )
    return True


def _decode_cisco_asa(text: str, fields: dict[str, Any]) -> bool:
    match = _ASA.match(text)
    if not match:
        return False
    level = int(match.group("level"))
    message = match.group("message")
    lowered = message.casefold()
    src = re.search(r"src \S+?:(?P<ip>[0-9a-fA-F:.]+)/(?P<port>\d+)", message)
    dst = re.search(r"dst \S+?:(?P<ip>[0-9a-fA-F:.]+)/(?P<port>\d+)", message)
    if src:
        _set_source(fields, src.group("ip"), src.group("port"))
    if dst:
        _set_nested(fields, "destination.ip", dst.group("ip"))
        _set_nested(fields, "destination.port", _to_int(dst.group("port")))
    if "deny" in lowered or "denied" in lowered:
        action, outcome, severity = "firewall_deny", "failure", max(5, level)
        event_type = ["denied", "connection"]
    elif "built" in lowered or "permit" in lowered or "allowed" in lowered:
        action, outcome, severity = "firewall_allow", "success", 3
        event_type = ["allowed", "connection"]
    else:
        action, outcome, severity = "firewall_event", "unknown", max(4, level)
        event_type = ["info"]
    _set_event(
        fields,
        action=action,
        category=["network"],
        event_type=event_type,
        outcome=outcome,
        severity=severity,
    )
    _set_label(fields, "asa_code", match.group("code"))
    _set_label(fields, "asa_level", match.group("level"))
    return True


def _decode_postgres(text: str, fields: dict[str, Any]) -> bool:
    match = _POSTGRES.match(text)
    if not match:
        return False
    level = match.group("level")
    _set_timestamp(fields, _postgres_time(match.group("time")))
    _set_nested(fields, "process.pid", match.group("pid"))
    _set_user(fields, match.group("user"))
    _set_nested(fields, "log.logger", "postgresql")
    _set_label(fields, "database", match.group("db"))
    severity = {"LOG": 3, "WARNING": 6, "ERROR": 9, "FATAL": 13, "PANIC": 15}.get(level, 5)
    _set_event(
        fields,
        action="database_error" if severity >= 9 else "database_log",
        category=["database"],
        event_type=["error"] if severity >= 9 else ["info"],
        outcome="failure" if severity >= 9 else "success",
        severity=severity,
    )
    return True


def _decode_mysql(text: str, fields: dict[str, Any]) -> bool:
    match = _MYSQL.match(text)
    if not match:
        return False
    level = match.group("level").upper()
    _set_timestamp(fields, match.group("time"))
    _set_nested(fields, "log.logger", "mysql")
    severity = {"NOTE": 3, "WARNING": 6, "ERROR": 9}.get(level, 5)
    _set_event(
        fields,
        action="database_error" if severity >= 9 else "database_log",
        category=["database"],
        event_type=["error"] if severity >= 9 else ["info"],
        outcome="failure" if severity >= 9 else "success",
        severity=severity,
    )
    return True


def _envelope(
    raw: str,
    source_type: str,
    decoder: str,
    decoded: bool,
    fields: dict[str, Any],
) -> str:
    message = fields.pop("message", None)
    envelope: dict[str, Any] = {
        "_sime": {
            "agent": "1.0",
            "decoded": decoded,
            "decoder": decoder,
            "raw": raw,
            "source_type": source_type,
        },
        "message": message if isinstance(message, str) and message.strip() else raw,
    }
    for key in (
        "@timestamp",
        "event",
        "user",
        "source",
        "destination",
        "network",
        "process",
        "file",
        "host",
        "labels",
    ):
        value = fields.get(key)
        if value:
            envelope[key] = value
    return json.dumps(envelope, ensure_ascii=False, separators=(",", ":"))


def _set_event(
    fields: dict[str, Any],
    *,
    action: str,
    category: list[str],
    event_type: list[str],
    outcome: str,
    severity: int,
) -> None:
    fields["event"] = {
        "category": category,
        "type": event_type,
        "action": action,
        "outcome": outcome,
        "severity": severity,
    }


def _set_user(fields: dict[str, Any], name: Any) -> None:
    value = _clean(name)
    if value:
        _set_nested(fields, "user.name", value)


def _set_source(fields: dict[str, Any], ip: Any, port: Any) -> None:
    address = _clean(ip)
    if address and address != "-":
        _set_nested(fields, "source.ip", address)
    port_value = _to_int(port)
    if port_value is not None and port_value > 0:
        _set_nested(fields, "source.port", port_value)


def _set_host(fields: dict[str, Any], host: str, default_host: str | None) -> None:
    value = _clean(host)
    if value and value != "-":
        _set_nested(fields, "host.hostname", value)
    elif default_host:
        _set_nested(fields, "host.hostname", default_host)


def _set_program(fields: dict[str, Any], program: str, pid: Any) -> None:
    name = _clean(program)
    if name and name != "-":
        _set_nested(fields, "log.logger", name)
    pid_value = _to_int(pid)
    if pid_value is not None and pid_value > 0:
        _set_nested(fields, "process.pid", pid_value)


def _set_timestamp(fields: dict[str, Any], value: Any) -> None:
    text = _clean(value)
    if not text:
        return
    _set_nested(fields, "@timestamp", text)


def _set_label(fields: dict[str, Any], key: str, value: Any) -> None:
    text = _clean(value)
    if text:
        labels = fields.setdefault("labels", {})
        labels[key] = text


def _set_nested(fields: dict[str, Any], path: str, value: Any) -> None:
    if value is None or value == "":
        return
    parts = path.split(".")
    current = fields
    for part in parts[:-1]:
        next_value = current.get(part)
        if not isinstance(next_value, dict):
            next_value = {}
            current[part] = next_value
        current = next_value
    current[parts[-1]] = value


def _key_values(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for key, value in _KEY_VALUE.findall(text):
        values[key] = value.strip('"')
    return values


def _clean(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip().strip('"')


def _to_int(value: Any) -> int | None:
    if value is None:
        return None
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return None


def _protocol(value: str) -> str:
    return {"6": "tcp", "17": "udp", "1": "icmp"}.get(value.strip(), value.strip())


def _clf_to_iso(value: str) -> str:
    try:
        parsed = datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return value
    return parsed.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _postgres_time(value: str) -> str:
    text = value.strip()
    if text.endswith(" UTC"):
        text = text[: -len(" UTC")] + "+00:00"
    return text.replace(" ", "T", 1)


def _rfc3164_to_iso(value: str) -> str:
    now = datetime.now(UTC)
    try:
        parsed = datetime.strptime(  # noqa: DTZ007 - tz is attached below
            f"{now.year} {value}", "%Y %b %d %H:%M:%S"
        )
    except ValueError:
        return value
    if parsed.month - now.month > 6:
        parsed = parsed.replace(year=now.year - 1)
    return parsed.replace(tzinfo=UTC).isoformat().replace("+00:00", "Z")
