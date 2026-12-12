from app.modules.normalization.service import normalize_raw_to_event


def _raw(source_type: str, original: str) -> dict:
    return {
        "raw_id": "raw-source-family-test",
        "source_type": source_type,
        "original": original,
        "original_format": "plain",
        "received_at": "2026-12-04T00:00:00Z",
        "collector_id": "test-collector",
        "collector_type": "syslog_ng",
    }


def test_dns_source_is_normalized_as_a_first_class_family() -> None:
    event, _ = normalize_raw_to_event(
        _raw(
            "dns",
            "client 10.0.0.5#53211 (example.com): query: example.com IN A + (10.0.0.53)",
        ),
        "evt-dns",
    )

    assert event is not None
    assert event["collector"]["source_type"] == "dns"
    assert event["event"]["action"] == "dns_query"
    assert event["dns"]["question"]["name"] == "example.com"
    assert event["source"]["ip"] == "10.0.0.5"


def test_dhcp_source_is_normalized_as_a_first_class_family() -> None:
    event, _ = normalize_raw_to_event(
        _raw("dhcp", "DHCPACK on 192.168.1.50 to 00:11:22:33:44:55 via eth0"),
        "evt-dhcp",
    )

    assert event is not None
    assert event["collector"]["source_type"] == "dhcp"
    assert event["event"]["action"] == "dhcp_lease"
    assert event["destination"]["ip"] == "192.168.1.50"
    assert event["labels"]["device_mac"] == "00:11:22:33:44:55"


def test_vpn_source_is_normalized_as_a_first_class_family() -> None:
    event, _ = normalize_raw_to_event(
        _raw(
            "vpn",
            "openvpn[1234]: 10.0.0.5:52344 peer connection established",
        ),
        "evt-vpn",
    )

    assert event is not None
    assert event["collector"]["source_type"] == "vpn"
    assert event["event"]["action"] == "vpn_session_started"
    assert event["source"]["ip"] == "10.0.0.5"


def test_syslog_header_supplies_the_hostname_when_no_explicit_field_exists() -> None:
    event, _ = normalize_raw_to_event(
        _raw(
            "dns",
            "2026-12-05T17:20:00+00:00 dns-server named[123]: "
            "client 192.168.101.50#53211 (example.com): query: example.com IN A",
        ),
        "evt-syslog-host",
    )

    assert event is not None
    assert event["collector"]["source_type"] == "dns"
    assert event["host"]["hostname"] == "dns-server"


def test_windows_dns_event_is_promoted_to_the_dns_family() -> None:
    import json

    event, _ = normalize_raw_to_event(
        _raw(
            "windows",
            json.dumps(
                {
                    "Timestamp": "2026-12-05T10:00:00Z",
                    "EventID": "256",
                    "Channel": "Microsoft-Windows-DNS-Server/Audit",
                    "Computer": "dc01.soc.local",
                    "Provider": "Microsoft-Windows-DNS-Server",
                    "Message": "DNS query received for example.com",
                }
            ),
        ),
        "evt-windows-dns",
    )

    assert event is not None
    assert event["collector"]["source_type"] == "dns"
    assert event["labels"]["original_source_type"] == "windows"
    assert event["event"]["action"] == "dns_query"


def test_windows_dhcp_and_vpn_events_are_promoted_to_their_families() -> None:
    import json

    dhcp, _ = normalize_raw_to_event(
        _raw(
            "windows",
            json.dumps(
                {
                    "Timestamp": "2026-12-05T10:00:00Z",
                    "EventID": "10",
                    "Channel": "Microsoft-Windows-DHCP-Server/Operational",
                    "Computer": "dc01.soc.local",
                    "Provider": "Microsoft-Windows-DHCP-Server",
                    "Message": "DHCP lease assigned",
                }
            ),
        ),
        "evt-windows-dhcp",
    )
    vpn, _ = normalize_raw_to_event(
        _raw(
            "windows",
            json.dumps(
                {
                    "Timestamp": "2026-12-05T10:00:00Z",
                    "EventID": "20253",
                    "Channel": "Microsoft-Windows-RemoteAccess/Operational",
                    "Computer": "dc01.soc.local",
                    "Provider": "Microsoft-Windows-RasSstp",
                    "Message": "VPN session failed and was rejected",
                }
            ),
        ),
        "evt-windows-vpn",
    )

    assert dhcp is not None and dhcp["collector"]["source_type"] == "dhcp"
    assert dhcp["event"]["action"] == "dhcp_lease"
    assert vpn is not None and vpn["collector"]["source_type"] == "vpn"
    assert vpn["event"]["action"] == "vpn_session_failed"


def test_firewall_log_with_dns_fingerprint_is_reclassified_without_losing_origin() -> None:
    event, _ = normalize_raw_to_event(
        _raw(
            "firewall",
            "named[123]: client 10.0.0.5#53211: query: example.com IN A",
        ),
        "evt-reclassified-dns",
    )

    assert event is not None
    assert event["collector"]["source_type"] == "dns"
    assert event["labels"]["original_source_type"] == "firewall"
    assert event["soc"]["detected_source_type"] == "dns"
