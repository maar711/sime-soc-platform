import json

from jsonschema import Draft202012Validator

from app.core.config import get_settings
from app.modules.ingestion.service import build_raw_envelope
from app.modules.normalization.service import normalize_raw_to_event
from app.modules.rules import wazuh_detection_rule


def _schema_errors(event: dict) -> list[str]:
    schema_path = get_settings().repo_root / "schemas" / "normalized-event.v1.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    return [error.message for error in Draft202012Validator(schema).iter_errors(event)]


def test_wazuh_linux_archive_uses_full_log_rule_and_timestamp() -> None:
    shot = "Dec  5 10:00:00 ubuntu-lab sshd[1234]: Failed password for invalid user soc from 192.0.2.55 port 4321 ssh2"
    line = json.dumps(
        {
            "timestamp": "2026-12-05T10:00:00.000Z",
            "agent": {"id": "001", "name": "ubuntu-lab", "ip": "192.168.20.20"},
            "manager": {"version": "4.9.2"},
            "location": "/var/log/auth.log",
            "decoder": {"name": "sshd"},
            "rule": {
                "id": "5710",
                "level": 10,
                "description": "sshd: Attempt to login using a non-existent user",
                "groups": ["syslog", "sshd", "authentication_failed"],
                "mitre": {
                    "id": ["T1110"],
                    "tactic": ["Credential Access"],
                    "technique": ["Brute Force"],
                },
            },
            "full_log": shot,
        }
    )
    raw = build_raw_envelope(
        line,
        source_type="linux",
        collector_type="wazuh_agent",
        original_format="json",
        source_name="ubuntu-lab",
        source_hostname="ubuntu-lab",
        source_ip="192.168.20.20",
    )

    event, _ = normalize_raw_to_event(raw, "evt-wazuh-linux")

    assert event is not None
    assert event["@timestamp"] == "2026-12-05T10:00:00Z"
    assert event["message"] == shot
    assert event["host"]["hostname"] == "ubuntu-lab"
    assert event["user"]["name"] == "soc"
    assert event["source"]["ip"] == "192.0.2.55"
    assert event["event"]["action"] == "authentication_failure"
    assert event["event"]["outcome"] == "failure"
    assert event["event"]["severity"] == 10
    assert event["event"]["severity_label"] == "high"
    assert event["rule"]["id"] == "5710"
    assert event["rule"]["level"] == 10
    assert event["rule"]["source_engine"] == "wazuh"
    assert event["rule"]["mitre"]["id"] == ["T1110"]
    assert event["log"]["origin"] == "wazuh_agent"
    assert event["log"]["logger"] == "sshd"
    assert event["labels"]["wazuh_agent_id"] == "001"
    assert not _schema_errors(event)


def test_wazuh_fim_record_becomes_a_file_event() -> None:
    line = json.dumps(
        {
            "timestamp": "2026-12-05T11:00:00.000Z",
            "agent": {"id": "002", "name": "web-01", "ip": "192.168.20.30"},
            "rule": {
                "id": "550",
                "level": 7,
                "description": "File modified",
                "groups": ["syscheck"],
            },
            "syscheck": {
                "event": "modified",
                "path": "/etc/passwd",
                "size_after": "1234",
                "sha256_after": "abc123",
                "uname_after": "root",
                "uid_after": "0",
                "mode": "realtime",
            },
        }
    )
    raw = build_raw_envelope(
        line,
        source_type="application",
        collector_type="wazuh_agent",
        original_format="json",
    )

    event, _ = normalize_raw_to_event(raw, "evt-wazuh-fim")

    assert event is not None
    assert event["event"]["action"] == "file_modified"
    assert event["event"]["category"] == ["file"]
    assert event["event"]["severity"] == 7
    assert event["file"]["path"] == "/etc/passwd"
    assert event["file"]["name"] == "passwd"
    assert event["file"]["size"] == 1234
    assert event["file"]["hash"]["sha256"] == "abc123"
    assert event["user"]["name"] == "root"
    assert event["rule"]["id"] == "550"
    assert not _schema_errors(event)


def test_wazuh_vulnerability_record_keeps_cve_and_severity() -> None:
    line = json.dumps(
        {
            "timestamp": "2026-12-05T12:00:00.000Z",
            "agent": {"id": "003", "name": "db-01"},
            "rule": {
                "id": "23503",
                "level": 10,
                "description": "CVE-2026-0001 affects package openssl",
                "groups": ["vulnerability-detector"],
            },
            "vulnerability": {
                "severity": "High",
                "cve": "CVE-2026-0001",
                "package": {"name": "openssl", "version": "3.0.1"},
            },
        }
    )
    raw = build_raw_envelope(
        line,
        source_type="application",
        collector_type="wazuh_agent",
        original_format="json",
    )

    event, _ = normalize_raw_to_event(raw, "evt-wazuh-cve")

    assert event is not None
    assert event["event"]["action"] == "vulnerability_detected"
    assert event["event"]["category"] == ["vulnerability"]
    assert event["event"]["severity"] == 10
    assert event["labels"]["vulnerability_cve"] == "CVE-2026-0001"
    assert event["labels"]["vulnerability_package"] == "openssl"
    assert not _schema_errors(event)


def test_sime_agent_envelope_fields_override_generic_mapping() -> None:
    raw_line = (
        "Dec  5 10:00:00 ubuntu-lab sshd[1234]: Failed password for invalid user soc "
        "from 192.0.2.55 port 4321 ssh2"
    )
    envelope = {
        "_sime": {
            "agent": "1.0",
            "decoded": True,
            "decoder": "sshd",
            "raw": raw_line,
            "source_type": "linux",
        },
        "@timestamp": "2026-12-05T10:00:00Z",
        "message": raw_line,
        "event": {
            "category": ["authentication"],
            "type": ["start", "denied"],
            "action": "authentication_failure",
            "outcome": "failure",
            "severity": 8,
        },
        "user": {"name": "soc"},
        "source": {"ip": "192.0.2.55", "port": 4321},
        "host": {"hostname": "ubuntu-lab"},
        "labels": {"invalid_user": "true"},
    }
    raw = build_raw_envelope(
        json.dumps(envelope),
        source_type="linux",
        collector_type="api_push",
        original_format="json",
    )

    event, _ = normalize_raw_to_event(raw, "evt-agent-envelope")

    assert event is not None
    assert event["@timestamp"] == "2026-12-05T10:00:00Z"
    assert event["message"] == raw_line
    assert event["event"]["action"] == "authentication_failure"
    assert event["event"]["outcome"] == "failure"
    assert event["event"]["severity"] == 8
    assert event["user"]["name"] == "soc"
    assert event["source"]["ip"] == "192.0.2.55"
    assert event["source"]["port"] == 4321
    assert event["host"]["hostname"] == "ubuntu-lab"
    assert event["labels"]["sime_decoder"] == "sshd"
    assert event["labels"]["invalid_user"] == "true"
    assert not _schema_errors(event)


def test_only_wazuh_detections_at_or_above_threshold_become_alerts() -> None:
    event = {
        "rule": {
            "id": "5710",
            "level": 10,
            "name": "sshd brute force",
            "source_engine": "wazuh",
            "groups": ["sshd", "authentication_failed"],
            "mitre": {"id": ["T1110"]},
        }
    }
    rule = wazuh_detection_rule(event)
    assert rule is not None
    assert rule["id"] == "5710"
    assert rule["level"] == 10
    assert rule["severity"] == "high"
    assert rule["mitre"]["id"] == ["T1110"]

    quiet = {
        "rule": {
            "id": "1002",
            "level": 6,
            "name": "informational",
            "source_engine": "wazuh",
        }
    }
    assert wazuh_detection_rule(quiet) is None
