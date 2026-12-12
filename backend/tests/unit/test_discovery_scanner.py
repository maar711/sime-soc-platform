from __future__ import annotations

from app.modules.discovery import scanner


def test_classify_web_server_by_hostname() -> None:
    device, source_type, method = scanner.classify_host({22, 80}, "web01.soc.local")
    assert (device, source_type) == ("web_server", "web_server")
    assert method == "install_sime_agent_or_filebeat"


def test_classify_network_device_before_linux_ports() -> None:
    device, source_type, _ = scanner.classify_host({22, 80}, "core-sw01")
    assert (device, source_type) == ("network_device", "network_device")


def test_classify_dns_and_windows_priority() -> None:
    dns = scanner.classify_host({53}, "dns01.soc.local")
    assert (dns[0], dns[1]) == ("dns", "dns")

    domain_controller = scanner.classify_host({53, 445, 3389}, "dc01.soc.local")
    assert (domain_controller[0], domain_controller[1]) == ("windows", "windows")


def test_classify_vpn_and_mikrotik() -> None:
    vpn = scanner.classify_host({1194}, "vpn01")
    assert (vpn[0], vpn[1]) == ("vpn", "vpn")

    mikrotik = scanner.classify_host({8291}, "edge-router")
    assert (mikrotik[0], mikrotik[1]) == ("mikrotik", "network_device")


def test_platform_ip_override_is_advertised(monkeypatch) -> None:
    monkeypatch.setenv("SIME_PLATFORM_IP", "192.168.200.122")
    assert scanner.detect_local_ip("192.168.200.1") == "192.168.200.122"


def test_invalid_platform_ip_override_is_ignored(monkeypatch) -> None:
    monkeypatch.setenv("SIME_PLATFORM_IP", "not-an-ip")
    detected = scanner.detect_local_ip("192.168.200.1")
    assert detected is None or detected != "not-an-ip"
