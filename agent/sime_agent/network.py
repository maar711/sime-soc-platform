"""Detect the network range the endpoint is actually using.

The heartbeat reports this so the platform can tell whether the device arrived
over Wi-Fi, wired Ethernet, a VPN tunnel, or a virtual adapter, and which CIDR
that interface belongs to. Classification is intentionally conservative: an
interface is only called ``wifi`` or ``ethernet`` when the OS description
supports it; everything else is ``vpn``, ``virtual``, ``loopback`` or ``other``.
"""

from __future__ import annotations

import ipaddress
import json
import os
import shutil
import subprocess
from datetime import UTC, datetime
from typing import Any

_WIFI_TOKENS = ("wi-fi", "wifi", "wireless", "wlan", "802.11")
_VPN_TOKENS = ("vpn", "wireguard", "ipsec", "openvpn", "proton", "tap-", "tun", "ppp")
_VIRTUAL_TOKENS = (
    "vmware",
    "vmnet",
    "virtual",
    "vbox",
    "virtualbox",
    "hyper-v",
    "vethernet",
    "docker",
    "bridge",
    "host-only",
)
_LOOPBACK_NAMES = {"lo", "lo0", "loopback", "loopback pseudo-interface 1"}
_ETHERNET_TOKENS = ("ethernet", "eth", "lan", "i219", "realtek", "intel(r) ethernet")

_KIND_RANK = {"ethernet": 0, "wifi": 1, "other": 2, "vpn": 3, "virtual": 4, "loopback": 5}


def classify_interface(
    name: str,
    description: str = "",
    *,
    media_type: str = "",
    physical_media_type: str = "",
) -> str:
    """Return one of ``wifi``, ``ethernet``, ``vpn``, ``virtual``, ``loopback``, ``other``."""
    combined = " ".join(
        part.lower()
        for part in (name, description, media_type, physical_media_type)
        if part
    )
    if name.strip().lower() in _LOOPBACK_NAMES or "loopback" in combined:
        return "loopback"
    if any(token in combined for token in _WIFI_TOKENS):
        return "wifi"
    if any(token in combined for token in _VPN_TOKENS):
        return "vpn"
    if any(token in combined for token in _VIRTUAL_TOKENS):
        return "virtual"
    if any(token in combined for token in _ETHERNET_TOKENS):
        return "ethernet"
    return "other"


def detect_network() -> dict[str, Any]:
    """Return ``{"primary": <interface>|None, "interfaces": [...], "detected_at": ...}``."""
    interfaces = _windows_interfaces() if os.name == "nt" else _linux_interfaces()
    normalized = [_normalize(item) for item in interfaces]
    usable = [item for item in normalized if item["kind"] != "loopback"]
    primary = _pick_primary(usable)
    return {
        "primary": primary,
        "interfaces": usable,
        "detected_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
    }


def _pick_primary(interfaces: list[dict[str, Any]]) -> dict[str, Any] | None:
    candidates = [
        item
        for item in interfaces
        if item.get("ip") and not item["ip"].startswith("169.254.")
    ]
    if not candidates:
        candidates = [item for item in interfaces if item.get("ip")]
    if not candidates:
        return None

    def score(item: dict[str, Any]) -> tuple[int, int, int]:
        has_gateway = 0 if item.get("gateway") else 1
        rank = _KIND_RANK.get(str(item.get("kind")), 9)
        is_private = 0 if item.get("scope") == "private" else 1
        return (has_gateway, rank, is_private)

    return min(candidates, key=score)


def summarize(network: dict[str, Any] | None) -> str:
    if not network:
        return "network unknown"
    primary = network.get("primary")
    if not primary:
        return "network unchanged (no usable interface)"
    return (
        f"{primary.get('kind', 'other')} {primary.get('cidr') or primary.get('ip')}"
        f" via {primary.get('name')}"
        + (f" gw {primary.get('gateway')}" if primary.get("gateway") else "")
    )


def _normalize(item: dict[str, Any]) -> dict[str, Any]:
    ip = str(item.get("ip") or "").strip()
    prefix = _to_int(item.get("prefix_length"))
    kind = classify_interface(
        str(item.get("name") or ""),
        str(item.get("description") or ""),
        media_type=str(item.get("media_type") or ""),
        physical_media_type=str(item.get("physical_media_type") or ""),
    )
    cidr, netmask, scope = _range_for(ip, prefix)
    return {
        "name": str(item.get("name") or "")[:128],
        "description": str(item.get("description") or "")[:256],
        "kind": kind,
        "ip": ip,
        "prefix_length": prefix,
        "cidr": cidr,
        "netmask": netmask,
        "gateway": _clean_gateway(item.get("gateway")),
        "mac": (str(item.get("mac") or "").strip() or None),
        "status": str(item.get("status") or "unknown")[:32],
        "scope": scope,
    }


def _range_for(ip: str, prefix: int | None) -> tuple[str | None, str | None, str]:
    if not ip:
        return None, None, "unknown"
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None, None, "unknown"
    scope = "private" if address.is_private else "public"
    if address.is_link_local:
        scope = "link_local"
    if address.is_loopback:
        scope = "loopback"
    if prefix is None or not 0 <= prefix <= 32:
        return None, None, scope
    try:
        network = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    except ValueError:
        return None, None, scope
    return str(network), str(network.netmask), scope


def _clean_gateway(value: Any) -> str | None:
    gateway = str(value or "").strip()
    if not gateway or gateway in {"0.0.0.0", "::", "::1"}:
        return None
    return gateway


def _to_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _windows_interfaces() -> list[dict[str, Any]]:
    command = [
        _powershell() or "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        (
            "$ErrorActionPreference='SilentlyContinue';"
            "$rows=@();"
            "$cfgs=@(Get-NetIPConfiguration | Where-Object { $_.NetAdapter.Status -eq 'Up' });"
            "foreach($cfg in $cfgs){"
            "$ad=$cfg.NetAdapter;"
            "foreach($addr in @($cfg.IPv4Address)){"
            "if(-not $addr){continue};"
            "$rows+=[pscustomobject]@{"
            "name=$cfg.InterfaceAlias;"
            "description=$ad.InterfaceDescription;"
            "ip=$addr.IPAddress;"
            "prefix_length=$addr.PrefixLength;"
            "gateway=($cfg.IPv4DefaultGateway.NextHop | Select-Object -First 1);"
            "mac=$ad.MacAddress;"
            "status=[string]$ad.Status;"
            "media_type=[string]$ad.MediaType;"
            "physical_media_type=[string]$ad.PhysicalMediaType"
            "}}};"
            "ConvertTo-Json -InputObject @($rows) -Depth 5 -Compress"
        ),
    ]
    return _run_json(command)


def _linux_interfaces() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    address = shutil.which("ip")
    if address:
        addr_data = _run_json([address, "-j", "addr", "show"])
        route_data = _run_json([address, "-j", "route", "show", "default"])
        gateways = {
            str(route.get("dev")): str(route.get("gateway"))
            for route in route_data
            if route.get("dev") and route.get("gateway")
        }
        for link in addr_data:
            name = str(link.get("ifname") or "")
            description = str(link.get("ifalias") or name)
            status = str(link.get("operstate") or "unknown")
            media_type = "wifi" if name.startswith("wl") else ""
            for info in link.get("addr_info") or []:
                if info.get("family") != "inet":
                    continue
                rows.append(
                    {
                        "name": name,
                        "description": description,
                        "ip": info.get("local"),
                        "prefix_length": info.get("prefixlen"),
                        "gateway": gateways.get(name),
                        "mac": link.get("address"),
                        "status": status,
                        "media_type": media_type,
                        "physical_media_type": "",
                    }
                )
    return rows


def _run_json(command: list[str]) -> list[dict[str, Any]]:
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    stdout = result.stdout.decode("utf-8-sig", "replace").strip()
    if not stdout:
        return []
    try:
        parsed = json.loads(stdout)
    except json.JSONDecodeError:
        return []
    if isinstance(parsed, dict):
        return [parsed]
    if isinstance(parsed, list):
        return [item for item in parsed if isinstance(item, dict)]
    return []


def _powershell() -> str | None:
    found = shutil.which("powershell") or shutil.which("powershell.exe")
    if found:
        return found
    system_root = os.environ.get("SystemRoot")
    if system_root:
        from pathlib import Path

        candidate = (
            Path(system_root)
            / "System32"
            / "WindowsPowerShell"
            / "v1.0"
            / "powershell.exe"
        )
        if candidate.is_file():
            return str(candidate)
    return None
