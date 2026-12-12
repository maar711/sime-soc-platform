import json
from datetime import UTC, datetime

import pytest
from jsonschema import Draft202012Validator

from app.core.config import get_settings
from app.modules.ingestion.service import build_raw_envelope
from app.modules.normalization.service import normalize_raw_to_event


def test_application_json_normalizes_to_published_event_schema() -> None:
    line = json.dumps(
        {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": "INFO",
            "logger": "soc.validation",
            "message": "SOC_SMOKE_TEST",
            "app": "soc-platform",
            "status": "success",
        }
    )
    raw = build_raw_envelope(
        line,
        source_type="application",
        collector_id="manual-validation",
        source_name="manual-smoke-test",
        original_format="json",
    )

    event, _ = normalize_raw_to_event(raw, "evt-smoke-test")
    assert event is not None

    schema_path = get_settings().repo_root / "schemas" / "normalized-event.v1.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    errors = list(Draft202012Validator(schema).iter_errors(event))

    assert not errors, [error.message for error in errors]
    assert event["event"]["category"] == ["application"]
    assert event["event"]["severity_label"] == "info"


def test_wazuh_windows_archive_preserves_and_normalizes_event_fields() -> None:
    line = json.dumps(
        {
            "timestamp": "2026-04-04T10:12:13.000Z",
            "agent": {"name": "windows-lab", "ip": "192.168.200.94"},
            "location": "EventChannel",
            "data": {
                "win": {
                    "system": {
                        "eventID": "4625",
                        "channel": "Security",
                        "computer": "windows-lab",
                        "providerName": "Microsoft-Windows-Security-Auditing",
                        "systemTime": "2026-04-04T10:12:12.000Z",
                    },
                    "eventdata": {
                        "targetUserName": "soc-test",
                        "ipAddress": "192.0.2.45",
                    },
                }
            },
        }
    )
    raw = build_raw_envelope(
        line,
        source_type="windows",
        collector_type="wazuh_agent",
        original_format="json",
    )

    event, _ = normalize_raw_to_event(raw, "evt-wazuh-windows")

    assert event is not None
    assert event["message"] == line
    assert event["@timestamp"] == "2026-04-04T10:12:12Z"
    assert event["host"]["hostname"] == "windows-lab"
    assert event["user"]["name"] == "soc-test"
    assert event["source"]["ip"] == "192.0.2.45"
    assert event["event"]["action"] == "logon_failed"
    assert event["event"]["outcome"] == "failure"
    schema_path = get_settings().repo_root / "schemas" / "normalized-event.v1.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    errors = list(Draft202012Validator(schema).iter_errors(event))
    assert not errors, [error.message for error in errors]


@pytest.mark.parametrize(
    ("source_type", "line", "category", "action"),
    [
        (
            "windows",
            "[2026-11-13T18:45:00Z] EventID=4625 Channel=Security "
            "Computer=WS-01 User=soc_test SourceIP=203.0.113.10",
            ["authentication"],
            "logon_failed",
        ),
        (
            "linux",
            "Nov 13 18:45:00 host sshd[1234]: Failed password for soc_test "
            "from 203.0.113.11 port 43122 ssh2",
            ["authentication"],
            "authentication_failure",
        ),
        (
            "network_device",
            "SW-01:%SYS-5-CONFIG_I: Configured from console by soc_test",
            ["configuration"],
            "device_config_changed",
        ),
        (
            "firewall",
            'devname="FGT-A" logid="0000000013" type="traffic" action="deny" '
            'srcip=10.0.0.1 srcport=51512 dstip=192.0.2.10 dstport=443 '
            'dstintf="wan1" proto=6 policyid=42',
            ["network"],
            "firewall_rule",
        ),
        (
            "web_server",
            '203.0.113.12 - - [13/Nov/2026:18:45:00 +0000] '
            '"GET / HTTP/1.1" 200 123 "-" "curl/8.0"',
            ["web"],
            "http_request",
        ),
        (
            "application",
            json.dumps(
                {
                    "timestamp": "2026-11-13T18:45:00Z",
                    "level": "INFO",
                    "message": "SOC_NORMALIZATION_TEST",
                    "status": "success",
                }
            ),
            ["application"],
            None,
        ),
        (
            "network_device",
            "DNS lookup failed for internal.example: SERVFAIL NXDOMAIN timeout",
            ["network"],
            "dns_resolution_failed",
        ),
        (
            "network_device",
            "DHCP dhcpd: NAK unauthorized request for 10.10.20.25 MAC=00:11:22:33:44:55",
            ["network"],
            "dhcp_assignment_failed",
        ),
        (
            "network_device",
            "OpenVPN user=analyst authentication failed; VPN session rejected",
            ["authentication", "network"],
            "vpn_session_failed",
        ),
        (
            "network_device",
            "sshd[1234]: Failed password for invalid user vm_admin from 192.168.20.44 port 54321 ssh2",
            ["authentication"],
            "authentication_failure",
        ),
        (
            "network_device",
            "<134>1 2026-11-21T00:40:00Z 192.168.20.20 sshd[7799] - - - Failed password "
            "for invalid user vm_final from 192.168.20.44 port 54323 ssh2",
            ["authentication"],
            "authentication_failure",
        ),
        (
            "network_device",
            "opnsense firewall deny src=192.168.20.44 dst=10.10.20.5 dstport=3389",
            ["network"],
            "firewall_deny",
        ),
        (
            "windows",
            json.dumps({
                "Timestamp": "2026-11-20T18:00:00Z",
                "EventID": "1014",
                "Channel": "System",
                "Computer": "DESKTOP-SP4OM91",
                "Provider": "Microsoft-Windows-DNS-Client",
                "Message": "DNS lookup failed with SERVFAIL",
            }),
            ["network"],
            "dns_resolution_failed",
        ),
        (
            "windows",
            json.dumps({
                "Timestamp": "2026-11-20T18:00:00Z",
                "EventID": "20253",
                "Channel": "System",
                "Computer": "DESKTOP-SP4OM91",
                "Provider": "Microsoft-Windows-RasSstp",
                "Message": "VPN session failed and was rejected",
            }),
            ["authentication", "network"],
            "vpn_session_failed",
        ),
    ],
)
def test_source_family_decoders_produce_schema_valid_events(
    source_type: str,
    line: str,
    category: list[str],
    action: str | None,
) -> None:
    raw = build_raw_envelope(
        line,
        source_type=source_type,
        collector_id="manual-validation",
        source_name="manual-smoke-test",
    )

    event, _ = normalize_raw_to_event(raw, f"evt-{source_type}-smoke-test")
    assert event is not None

    schema_path = get_settings().repo_root / "schemas" / "normalized-event.v1.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    errors = list(Draft202012Validator(schema).iter_errors(event))

    assert not errors, [error.message for error in errors]
    assert event["event"]["category"] == category
    if action:
        assert event["event"]["action"] == action
