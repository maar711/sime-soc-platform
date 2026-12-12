"""Active LAN discovery for the assets a SOC is supposed to watch.

Why this exists
---------------

The rest of the platform is *push* oriented: endpoints run the SIME agent, and
network devices send syslog to the platform. That is correct for collection, but
it means an operator had no way to answer a simpler question first — *what is
actually on this LAN, and on which management ports is it reachable?* Without
that, a switch, router or firewall is never discovered, and the source
configuration screen only reports "unreachable" because it probes the wrong
side of the connection (the device's syslog port instead of the platform's
collector).

This module performs a bounded, read-only TCP-connect sweep of one IPv4 CIDR,
classifies every responsive host, and tells the operator how that host should be
collected: install the SIME agent, or configure it to push syslog to the
platform. It deliberately uses only the standard library and never sends
credentials.

Design rules
------------

* **Bounded.** A /23 is the largest range accepted by default; every probe has
  a short timeout and a global concurrency cap.
* **Read-only.** Only TCP ``connect()`` and an optional ICMP ping; no login, no
  writes, no SNMP writes.
* **Portable.** Works on Windows and Linux; no raw sockets, so it does not need
  administrator rights for the TCP half.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import os
import socket
import subprocess
import sys
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from app.modules.sources.profiles import recommended_profile

# Ports that identify a device's management plane. These are the ports an
# operator can actually reach on a switch/router/firewall; the device does not
# listen on its syslog port because it *sends* to the collector.
MANAGEMENT_PORTS: tuple[int, ...] = (
    21,   # FTP / some switches
    22,   # SSH
    23,   # Telnet — common on older ProCurve/Cisco switches
    53,   # DNS (TCP fallback / zone transfer)
    80,   # HTTP admin
    135,  # MS RPC
    139,  # NetBIOS
    443,  # HTTPS admin
    445,  # SMB — Windows
    1194, # OpenVPN TCP fallback
    3306, # MySQL
    3389, # RDP — Windows
    5432, # PostgreSQL
    6379, # Redis
    8080, # HTTP admin alternate
    8081, # SIME agent-ingest / alternate admin
    8291, # MikroTik Winbox
    8443, # HTTPS alternate
    8728, # MikroTik API
    8729, # MikroTik API over TLS
    9200, # Elasticsearch / search API
)

# Ports of a *collector*. Finding one open on a host means that host is itself a
# log receiver (or the platform), not that it is a network device.
COLLECTION_PORTS: tuple[int, ...] = (
    514,   # syslog (usually UDP, included for completeness)
    601,   # syslog-ng TCP
    1514,  # Wazuh agent
    5044,  # Beats / Winlogbeat
    6514,  # syslog TLS
)

DEFAULT_PORTS: tuple[int, ...] = tuple(
    dict.fromkeys(MANAGEMENT_PORTS + COLLECTION_PORTS)
)

PORT_SERVICES: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    53: "dns",
    80: "http",
    135: "msrpc",
    139: "netbios",
    443: "https",
    445: "smb",
    1194: "openvpn",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    6379: "redis",
    8000: "http-api",
    8080: "http-alt",
    8081: "http-alt",
    8291: "mikrotik-winbox",
    8443: "https-alt",
    8728: "mikrotik-api",
    8729: "mikrotik-api-tls",
    9200: "elasticsearch",
    514: "syslog",
    601: "syslog-tcp",
    1514: "wazuh-agent",
    5044: "beats",
    6514: "syslog-tls",
}

_SOURCE_TYPE_BY_DEVICE: dict[str, str] = {
    "windows": "windows",
    "linux_server": "linux",
    "mikrotik": "network_device",
    "network_device": "network_device",
    "firewall": "firewall",
    "web_server": "web_server",
    "dns": "dns",
    "dhcp": "dhcp",
    "vpn": "vpn",
    "syslog_collector": "application",
    "unknown": "unknown",
}

_COLLECTION_BY_SOURCE: dict[str, str] = {
    "windows": "install_sime_agent",
    "linux": "install_sime_agent_or_syslog",
    "network_device": "syslog_push",
    "firewall": "syslog_push",
    "dns": "syslog_push_or_agent",
    "dhcp": "syslog_push_or_agent",
    "vpn": "syslog_push_or_agent",
    "web_server": "install_sime_agent_or_filebeat",
    "application": "filebeat_or_syslog",
    "unknown": "manual",
}


@dataclass(slots=True)
class DiscoveredHost:
    """One responsive host and the evidence gathered about it."""

    ip: str
    hostname: str | None = None
    open_ports: list[int] = field(default_factory=list)
    device_type: str = "unknown"
    source_type: str = "unknown"
    collection_method: str = "manual"
    collector_port: int | None = None
    collector_protocol: str = "udp"
    collector_type: str = "manual"
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "hostname": self.hostname,
            "open_ports": sorted(self.open_ports),
            "services": {
                str(port): PORT_SERVICES.get(port, "unknown")
                for port in sorted(self.open_ports)
            },
            "device_type": self.device_type,
            "source_type": self.source_type,
            "collection_method": self.collection_method,
            "collector_port": self.collector_port,
            "collector_protocol": self.collector_protocol,
            "collector_type": self.collector_type,
            "notes": self.notes,
        }


@dataclass(slots=True)
class ScanReport:
    """Result of one sweep."""

    cidr: str
    hosts: list[DiscoveredHost]
    scanned_hosts: int
    open_ports_total: int
    duration_ms: int
    platform_syslog: dict[str, Any]
    truncated: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "cidr": self.cidr,
            "scanned_hosts": self.scanned_hosts,
            "discovered": len(self.hosts),
            "open_ports_total": self.open_ports_total,
            "duration_ms": self.duration_ms,
            "truncated": self.truncated,
            "platform_syslog": self.platform_syslog,
            "hosts": [host.as_dict() for host in self.hosts],
        }


def classify_host(open_ports: Iterable[int], hostname: str | None = None) -> tuple[str, str, str]:
    """Return ``(device_type, source_type, collection_method)`` from port evidence."""
    ports = set(open_ports)
    name = (hostname or "").lower()

    firewall_names = (
        "firewall", "fortigate", "forti", "pfsense", "opnsense", "asa-", "asa.",
        "palo", "sophos", "sonicwall", "checkpoint", "fw-", "fw.", "fw_",
    )
    vpn_names = ("vpn", "openvpn", "wireguard", "ipsec", "strongswan", "charon")
    dns_names = ("dns", "named", "bind9", "bind-", "unbound", "dnsmasq", "coredns")
    dhcp_names = ("dhcp", "kea")
    network_names = (
        "switch", "router", "cisco", "procurve", "aruba", "juniper",
        "core-sw", "core-rtr", "edge-switch", "lan-",
    )
    web_names = ("web", "nginx", "apache", "httpd", "iis", "www")

    if {8291, 8728, 8729} & ports or "mikrotik" in name:
        device = "mikrotik"
    elif ports & {445, 139, 135, 3389}:
        device = "windows"
    elif any(marker in name for marker in firewall_names):
        device = "firewall"
    elif any(marker in name for marker in vpn_names) or 1194 in ports:
        device = "vpn"
    elif any(marker in name for marker in dns_names) or (53 in ports and not ports & {445, 139}):
        device = "dns"
    elif any(marker in name for marker in dhcp_names):
        device = "dhcp"
    elif 23 in ports or any(marker in name for marker in network_names):
        device = "network_device"
    elif 22 in ports and (80 in ports or 443 in ports):
        device = "web_server" if any(marker in name for marker in web_names) else "linux_server"
    elif 22 in ports:
        device = "linux_server"
    elif 80 in ports or 443 in ports:
        device = "web_server"
    elif ports & set(COLLECTION_PORTS):
        device = "syslog_collector"
    else:
        device = "unknown"

    source_type = _SOURCE_TYPE_BY_DEVICE.get(device, "unknown")
    collection = _COLLECTION_BY_SOURCE.get(source_type, "manual")
    return device, source_type, collection


def _notes_for(host: DiscoveredHost, syslog_ip: str | None) -> list[str]:
    notes: list[str] = []
    ports = set(host.open_ports)
    if host.source_type in {"network_device", "firewall", "dns", "dhcp", "vpn"}:
        target = f"{syslog_ip}:514" if syslog_ip else "<platform-ip>:514"
        notes.append(
            f"هذا جهاز شبكة/خدمة: لا يستمع على منفذ السجل، بل يرسله. اضبطه ليرسل "
            f"syslog إلى {target} (UDP 514) أو 601/TCP."
        )
        if 23 in ports:
            notes.append("Telnet مفتوح — عادةً HP ProCurve/Cisco؛ استخدمه لتفعيل logging.")
        if {8291, 8728, 8729} & ports:
            notes.append("MikroTik: فعّل /system logging action=remote remote=<platform-ip>.")
        if host.source_type == "dns":
            notes.append("فعّل query logging في خادم DNS (BIND/Unbound/dnsmasq/Windows DNS).")
        if host.source_type == "dhcp":
            notes.append("فعّل DHCP lease/audit logging وأرسله إلى المنصة.")
        if host.source_type == "vpn":
            notes.append("فعّل session/auth logging في OpenVPN/IPsec/WireGuard وأرسله syslog.")
    elif host.source_type == "windows":
        notes.append("ثبّت SIME Endpoint Agent (يعمل كـ SYSTEM) لقراءة Security/Firewall/DNS/DHCP/VPN.")
    elif host.source_type == "linux":
        notes.append("ثبّت SIME Agent أو اضبط rsyslog/journald لإرسال السجلات إلى المنصة.")
    elif host.source_type == "web_server":
        notes.append("ثبّت SIME Agent أو Filebeat لقراءة access/error logs، أو أرسل syslog.")
    elif host.source_type == "unknown":
        notes.append("لم تُكتشف منافذ إدارة؛ قد يكون ICMP فقط أو جدار يمنع الفحص.")
    return notes


def detect_local_ip(target: str) -> str | None:
    """Best-effort local IPv4 used to reach ``target`` (no packet is sent).

    Prefer ``SIME_PLATFORM_IP`` when set. Inside Docker the interface used to
    reach the LAN is the bridge address (for example 172.22.0.1), which is not
    reachable by physical devices; the operator therefore advertises the host's
    LAN address explicitly.
    """
    configured = os.environ.get("SIME_PLATFORM_IP", "").strip()
    if configured:
        try:
            address = ipaddress.ip_address(configured)
        except ValueError:
            address = None
        if address is not None and address.version == 4:
            return str(address)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect((target, 9))
            return str(sock.getsockname()[0])
    except OSError:
        return None


def default_cidr() -> str:
    """$SIME_SCAN_CIDR if set, else the /24 around the primary outbound address."""
    configured = os.environ.get("SIME_SCAN_CIDR", "").strip()
    if configured:
        return configured
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            ip = str(sock.getsockname()[0])
        return str(ipaddress.ip_network(f"{ip}/24", strict=False))
    except OSError:
        return "127.0.0.0/24"


async def _probe_port(
    host: str,
    port: int,
    timeout: float,
    semaphore: asyncio.Semaphore,
) -> tuple[str, int, bool]:
    async with semaphore:
        writer: asyncio.StreamWriter | None = None
        try:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=timeout
            )
            return host, port, True
        except (TimeoutError, OSError):
            return host, port, False
        finally:
            if writer is not None:
                writer.close()
                with contextlib.suppress(OSError, TimeoutError):
                    await writer.wait_closed()


async def _resolve_name(host: str, timeout: float = 0.7) -> str | None:
    loop = asyncio.get_running_loop()
    try:
        name, _aliases, _addresses = await asyncio.wait_for(
            loop.run_in_executor(None, socket.gethostbyaddr, host), timeout=timeout
        )
        return str(name) if name else None
    except (OSError, TimeoutError):
        return None


def _ping_command(host: str, timeout: float) -> list[str]:
    if os.name == "nt":
        return ["ping", "-n", "1", "-w", str(max(1000, int(timeout * 1000))), host]
    return ["ping", "-c", "1", "-W", str(max(1, round(timeout))), host]


async def _probe_icmp(
    host: str,
    timeout: float,
    semaphore: asyncio.Semaphore,
) -> bool:
    async with semaphore:
        try:
            process = await asyncio.create_subprocess_exec(
                *_ping_command(host, timeout),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            returncode = await asyncio.wait_for(process.wait(), timeout=timeout + 2.5)
            return returncode == 0
        except (OSError, TimeoutError, subprocess.SubprocessError):
            return False


def _hosts_for(
    network: ipaddress.IPv4Network, limit: int
) -> tuple[list[str], bool]:
    hosts = [str(host) for host in network.hosts()]
    if len(hosts) > limit:
        return hosts[:limit], True
    return hosts, False


async def scan_network(
    cidr: str,
    *,
    ports: Sequence[int] | None = None,
    timeout: float = 0.6,
    concurrency: int = 256,
    include_icmp: bool = False,
    resolve_names: bool = True,
    max_hosts: int = 1024,
    syslog_ip: str | None = None,
) -> ScanReport:
    """Sweep ``cidr`` and return every responsive host with its open ports."""
    network = ipaddress.ip_network(cidr, strict=False)
    if network.version != 4:
        raise ValueError("only IPv4 ranges are supported")
    if network.prefixlen < 16:
        raise ValueError("refusing to scan a range wider than /16")

    targets = list(dict.fromkeys(int(port) for port in (ports or DEFAULT_PORTS)))
    if not targets:
        raise ValueError("ports must not be empty")
    for port in targets:
        if not 1 <= port <= 65535:
            raise ValueError(f"invalid port: {port}")

    hosts, truncated = _hosts_for(network, max_hosts)
    started = time.perf_counter()
    semaphore = asyncio.Semaphore(max(1, min(concurrency, 2048)))

    probes = await asyncio.gather(
        *(_probe_port(host, port, timeout, semaphore) for host in hosts for port in targets)
    )

    open_by_host: dict[str, set[int]] = {}
    for host, port, is_open in probes:
        if is_open:
            open_by_host.setdefault(host, set()).add(port)

    icmp_semaphore = asyncio.Semaphore(max(1, min(concurrency, 256)))
    responsive: set[str] = set(open_by_host)
    if include_icmp:
        silent = [host for host in hosts if host not in open_by_host]
        pongs = await asyncio.gather(
            *(_probe_icmp(host, timeout, icmp_semaphore) for host in silent)
        )
        responsive.update(host for host, alive in zip(silent, pongs, strict=True) if alive)

    discovered: list[DiscoveredHost] = []
    for host in sorted(responsive, key=ipaddress.ip_address):
        open_ports = sorted(open_by_host.get(host, set()))
        hostname = await _resolve_name(host) if resolve_names else None
        device_type, source_type, collection_method = classify_host(open_ports, hostname)
        profile = recommended_profile(source_type)
        item = DiscoveredHost(
            ip=host,
            hostname=hostname,
            open_ports=open_ports,
            device_type=device_type,
            source_type=source_type,
            collection_method=collection_method,
            collector_port=profile.port,
            collector_protocol=profile.protocol,
            collector_type=profile.collector_type,
        )
        item.notes = _notes_for(item, syslog_ip)
        discovered.append(item)

    platform_syslog: dict[str, Any] = {
        "host": syslog_ip,
        "udp_port": 514,
        "tcp_port": 601,
        "tls_port": 6514,
        "instruction": (
            f"وجّه الأجهزة إلى {syslog_ip or '<platform-ip>'}:514/UDP أو 601/TCP"
        ),
    }

    return ScanReport(
        cidr=str(network),
        hosts=discovered,
        scanned_hosts=len(hosts),
        open_ports_total=sum(len(item.open_ports) for item in discovered),
        duration_ms=int((time.perf_counter() - started) * 1000),
        platform_syslog=platform_syslog,
        truncated=truncated,
    )


def scan_network_sync(cidr: str, **kwargs: Any) -> ScanReport:
    """Blocking wrapper for scripts and tests."""
    return asyncio.run(scan_network(cidr, **kwargs))


def dumps(report: ScanReport) -> str:
    return json.dumps(report.as_dict(), ensure_ascii=False, indent=2)


if __name__ == "__main__":  # pragma: no cover - manual convenience
    target = sys.argv[1] if len(sys.argv) > 1 else default_cidr()
    print(dumps(scan_network_sync(target, include_icmp=True)))
