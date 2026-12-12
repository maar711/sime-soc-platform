"""ملفات تعريف المنافذ لكل عائلة مصدر.

المستخدم يضيف المستضيف/الجهاز فقط. المنصة تعرف المنافذ والبروتوكولات
المعتادة لكل عائلة، تعرضها له، تختبر الاتصال بها، وتختار أفضل منفذ متاح.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.core.constants import CollectorType, SourceProtocol, SourceType


@dataclass(frozen=True)
class PortProfile:
    port: int
    protocol: str
    collector_type: str
    service: str
    priority: int


_PROFILES: dict[str, tuple[PortProfile, ...]] = {
    SourceType.WINDOWS.value: (
        PortProfile(8081, SourceProtocol.TCP.value, CollectorType.API_PUSH.value, "SIME agent ingest", 1),
        PortProfile(1514, SourceProtocol.TCP.value, CollectorType.WAZUH_AGENT.value, "Wazuh Agent", 2),
    ),
    SourceType.LINUX.value: (
        PortProfile(8081, SourceProtocol.TCP.value, CollectorType.API_PUSH.value, "SIME agent ingest", 1),
        PortProfile(1514, SourceProtocol.TCP.value, CollectorType.WAZUH_AGENT.value, "Wazuh Agent", 2),
        PortProfile(601, SourceProtocol.TCP.value, CollectorType.SYSLOG_NG.value, "Syslog-ng TCP", 3),
        PortProfile(514, SourceProtocol.UDP.value, CollectorType.SYSLOG_NG.value, "Syslog UDP", 4),
    ),
    SourceType.NETWORK_DEVICE.value: (
        PortProfile(514, SourceProtocol.UDP.value, CollectorType.SYSLOG_NG.value, "Syslog UDP", 1),
        PortProfile(601, SourceProtocol.TCP.value, CollectorType.SYSLOG_NG.value, "Syslog-ng TCP", 2),
        PortProfile(6514, SourceProtocol.TLS.value, CollectorType.SYSLOG_NG.value, "Syslog TLS", 3),
    ),
    SourceType.FIREWALL.value: (
        PortProfile(514, SourceProtocol.UDP.value, CollectorType.SYSLOG_NG.value, "Syslog UDP", 1),
        PortProfile(601, SourceProtocol.TCP.value, CollectorType.SYSLOG_NG.value, "Syslog-ng TCP", 2),
        PortProfile(6514, SourceProtocol.TLS.value, CollectorType.SYSLOG_NG.value, "Syslog TLS", 3),
    ),
    SourceType.WEB_SERVER.value: (
        PortProfile(601, SourceProtocol.TCP.value, CollectorType.SYSLOG_NG.value, "Syslog-ng TCP", 1),
        PortProfile(514, SourceProtocol.UDP.value, CollectorType.SYSLOG_NG.value, "Syslog UDP", 2),
        PortProfile(8081, SourceProtocol.TCP.value, CollectorType.API_PUSH.value, "SIME agent ingest", 3),
        PortProfile(1514, SourceProtocol.TCP.value, CollectorType.WAZUH_AGENT.value, "Wazuh Agent", 4),
    ),
    SourceType.APPLICATION.value: (
        PortProfile(601, SourceProtocol.TCP.value, CollectorType.SYSLOG_NG.value, "Syslog-ng TCP", 1),
        PortProfile(514, SourceProtocol.UDP.value, CollectorType.SYSLOG_NG.value, "Syslog UDP", 2),
        PortProfile(8081, SourceProtocol.TCP.value, CollectorType.API_PUSH.value, "SIME agent ingest", 3),
    ),
    # خدمات DNS/DHCP/VPN: عائلات مستقلة، وتُجمع غالباً عبر Syslog أو وكيل.
    SourceType.DNS.value: (
        PortProfile(514, SourceProtocol.UDP.value, CollectorType.SYSLOG_NG.value, "Syslog UDP", 1),
        PortProfile(601, SourceProtocol.TCP.value, CollectorType.SYSLOG_NG.value, "Syslog-ng TCP", 2),
        PortProfile(8081, SourceProtocol.TCP.value, CollectorType.API_PUSH.value, "SIME agent ingest", 3),
    ),
    SourceType.DHCP.value: (
        PortProfile(514, SourceProtocol.UDP.value, CollectorType.SYSLOG_NG.value, "Syslog UDP", 1),
        PortProfile(601, SourceProtocol.TCP.value, CollectorType.SYSLOG_NG.value, "Syslog-ng TCP", 2),
        PortProfile(8081, SourceProtocol.TCP.value, CollectorType.API_PUSH.value, "SIME agent ingest", 3),
    ),
    SourceType.VPN.value: (
        PortProfile(514, SourceProtocol.UDP.value, CollectorType.SYSLOG_NG.value, "Syslog UDP", 1),
        PortProfile(601, SourceProtocol.TCP.value, CollectorType.SYSLOG_NG.value, "Syslog-ng TCP", 2),
        PortProfile(6514, SourceProtocol.TLS.value, CollectorType.SYSLOG_NG.value, "Syslog TLS", 3),
    ),
    SourceType.UNKNOWN.value: (
        PortProfile(514, SourceProtocol.UDP.value, CollectorType.SYSLOG_NG.value, "Syslog UDP", 1),
        PortProfile(601, SourceProtocol.TCP.value, CollectorType.SYSLOG_NG.value, "Syslog-ng TCP", 2),
        PortProfile(8081, SourceProtocol.TCP.value, CollectorType.API_PUSH.value, "SIME agent ingest", 3),
        PortProfile(1514, SourceProtocol.TCP.value, CollectorType.WAZUH_AGENT.value, "Wazuh Agent", 4),
    ),
}


# Management ports an operator can actually reach on the device. These are what
# prove a switch/router/firewall exists on the LAN. They are *not* collection
# ports: a network device sends syslog to the platform and does not listen on
# 514/601 itself, so probing those on the device would always report "closed".
_MANAGEMENT_PROFILES: dict[str, tuple[PortProfile, ...]] = {
    SourceType.NETWORK_DEVICE.value: (
        PortProfile(23, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "Telnet management", 1),
        PortProfile(80, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "HTTP management", 2),
        PortProfile(443, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "HTTPS management", 3),
        PortProfile(22, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "SSH management", 4),
        PortProfile(8291, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "MikroTik Winbox", 5),
        PortProfile(8728, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "MikroTik API", 6),
    ),
    SourceType.FIREWALL.value: (
        PortProfile(443, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "HTTPS management", 1),
        PortProfile(22, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "SSH management", 2),
        PortProfile(80, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "HTTP management", 3),
        PortProfile(23, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "Telnet management", 4),
    ),
    SourceType.VPN.value: (
        PortProfile(443, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "HTTPS management", 1),
        PortProfile(22, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "SSH management", 2),
        PortProfile(80, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "HTTP management", 3),
    ),
    SourceType.WINDOWS.value: (
        PortProfile(3389, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "RDP", 1),
        PortProfile(445, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "SMB", 2),
        PortProfile(135, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "MS RPC", 3),
    ),
    SourceType.LINUX.value: (
        PortProfile(22, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "SSH", 1),
    ),
    SourceType.WEB_SERVER.value: (
        PortProfile(80, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "HTTP", 1),
        PortProfile(443, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "HTTPS", 2),
        PortProfile(22, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "SSH", 3),
    ),
    SourceType.APPLICATION.value: (
        PortProfile(8000, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "HTTP API", 1),
        PortProfile(8080, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "HTTP alternate", 2),
        PortProfile(443, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "HTTPS", 3),
        PortProfile(80, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "HTTP", 4),
    ),
    SourceType.DNS.value: (
        PortProfile(53, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "DNS", 1),
        PortProfile(443, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "HTTPS management", 2),
        PortProfile(22, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "SSH", 3),
    ),
    SourceType.DHCP.value: (
        PortProfile(443, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "HTTPS management", 1),
        PortProfile(22, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "SSH", 2),
    ),
    SourceType.UNKNOWN.value: (
        PortProfile(22, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "SSH", 1),
        PortProfile(23, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "Telnet", 2),
        PortProfile(80, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "HTTP", 3),
        PortProfile(443, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "HTTPS", 4),
        PortProfile(445, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "SMB", 5),
        PortProfile(3389, SourceProtocol.TCP.value, CollectorType.MANUAL.value, "RDP", 6),
    ),
}


def profiles_for(source_type: str) -> tuple[PortProfile, ...]:
    return _PROFILES.get(source_type, _PROFILES[SourceType.UNKNOWN.value])


def management_profiles_for(source_type: str) -> tuple[PortProfile, ...]:
    """Reachability probes for the device's own management plane."""
    return _MANAGEMENT_PROFILES.get(
        source_type, _MANAGEMENT_PROFILES[SourceType.UNKNOWN.value]
    )


def recommended_profile(source_type: str) -> PortProfile:
    return profiles_for(source_type)[0]


def all_profiles() -> dict[str, list[dict[str, object]]]:
    return {
        source_type: [
            {
                "port": profile.port,
                "protocol": profile.protocol,
                "collector_type": profile.collector_type,
                "service": profile.service,
                "priority": profile.priority,
            }
            for profile in profiles
        ]
        for source_type, profiles in _PROFILES.items()
    }
