"""Find the SIME platform on the local network without being told its address.

Installation used to require passing ``--server http://<ip>:8081``. That forces
an operator to know the platform host address on every endpoint. This module
removes that step for the common case: the agent is on the same LAN as the
platform, so it probes the local subnets for the agent-ingest ``/healthz``
probe and adopts the first host that identifies itself as SIME.

Design rules:

* **Standard library only**, like the rest of the agent. No mDNS/zeroconf
  dependency, no pip.
* **No secrets cross the wire.** Discovery only reads the unauthenticated
  ``/healthz`` probe; it never asks the platform for the agent token.
* **Conservative identification.** A host is accepted only if its health probe
  carries the SIME service marker (or the legacy agent-ingest keys). A random
  web server on port 8081 will not be mistaken for the platform.
* **Bounded work.** Each interface is scanned as a /23 at most (the common
  branch-office mask, 510 hosts), in parallel, with short timeouts, so a
  discovery pass normally finishes in a few seconds.

Limitations: HTTP only, and discovery only sees the subnets the endpoint is
attached to. Use ``--server`` / ``SIME_SERVER_URL`` for HTTPS behind a proxy or
for a platform on a routed network.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import logging
import time
from collections.abc import Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Any

SERVICE_MARKER = "sime-agent-ingest"
HEALTH_PATH = "/healthz"
DEFAULT_PORTS: tuple[int, ...] = (8081, 8000)
DEFAULT_TIMEOUT = 0.25
DEFAULT_WORKERS = 64
MAX_HOSTS_PER_NETWORK = 510

_LOCAL_HOSTS = ("127.0.0.1",)
logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class DiscoveredServer:
    """A platform found during discovery."""

    url: str
    host: str
    port: int
    configured: bool
    method: str
    latency_ms: float

    def as_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "host": self.host,
            "port": self.port,
            "configured": self.configured,
            "method": self.method,
            "latency_ms": round(self.latency_ms, 1),
        }


def _is_platform(payload: Any) -> bool:
    """True when a ``/healthz`` body looks like the SIME agent-ingest app."""
    if not isinstance(payload, dict):
        return False
    if payload.get("service") == SERVICE_MARKER:
        return True
    # Servers deployed before the marker was added still return both keys.
    return "agent_ingest_configured" in payload and "agent_ingest_enabled" in payload


def probe(host: str, port: int, timeout: float = DEFAULT_TIMEOUT) -> DiscoveredServer | None:
    """Fetch ``/healthz`` from one host:port and identify the platform."""
    started = time.monotonic()
    connection = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        connection.request(
            "GET",
            HEALTH_PATH,
            headers={"Accept": "application/json", "User-Agent": "SIME-Agent/discovery"},
        )
        response = connection.getresponse()
        if response.status != 200:
            return None
        raw = response.read(64 * 1024)
    except (OSError, http.client.HTTPException):
        return None
    finally:
        connection.close()

    try:
        payload = json.loads(raw.decode("utf-8", "replace"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not _is_platform(payload):
        return None

    configured = bool(payload.get("agent_ingest_configured"))
    return DiscoveredServer(
        url=f"http://{host}:{port}",
        host=host,
        port=port,
        configured=configured,
        method="probe",
        latency_ms=(time.monotonic() - started) * 1000,
    )


def local_networks(interfaces: Iterable[dict[str, Any]] | None = None) -> list[ipaddress.IPv4Network]:
    """Return the /24-or-smaller IPv4 networks this endpoint is attached to."""
    if interfaces is None:
        try:
            from .network import detect_network

            interfaces = detect_network().get("interfaces") or []
        except Exception:  # noqa: BLE001 - discovery must never crash the agent
            return []

    networks: set[ipaddress.IPv4Network] = set()
    for item in interfaces:
        if not isinstance(item, dict):
            continue
        ip = str(item.get("ip") or "").strip()
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if address.version != 4 or address.is_loopback or address.is_link_local:
            continue
        cidr = str(item.get("cidr") or "").strip()
        try:
            network = (
                ipaddress.ip_network(cidr, strict=False)
                if cidr
                else ipaddress.ip_network(f"{ip}/24", strict=False)
            )
        except ValueError:
            network = ipaddress.ip_network(f"{ip}/24", strict=False)
        if network.version != 4 or network.prefixlen < 23:
            # Honour a /23 (510 hosts) but never scan a whole /16; clamp wider
            # interfaces to the /23 that contains this address.
            network = ipaddress.ip_network(f"{ip}/23", strict=False)
        networks.add(network)
    return sorted(networks, key=str)


def _hosts(network: ipaddress.IPv4Network) -> list[str]:
    hosts = [str(host) for host in list(network.hosts())[:MAX_HOSTS_PER_NETWORK]]
    return hosts


def _scan(
    hosts: Sequence[str],
    port: int,
    timeout: float,
    workers: int,
) -> list[DiscoveredServer]:
    if not hosts:
        return []
    found: list[DiscoveredServer] = []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = {pool.submit(probe, host, port, timeout): host for host in hosts}
        for future in as_completed(futures):
            try:
                result = future.result()
            except Exception as exc:  # noqa: BLE001 - one bad host must not stop the scan
                logger.debug("discovery probe failed: %s", exc)
                continue
            if result is not None:
                found.append(result)
    return found


def _rank(servers: Iterable[DiscoveredServer]) -> list[DiscoveredServer]:
    # Prefer a platform whose agent intake is actually configured, then the
    # fastest response. A configured server is immediately usable.
    return sorted(servers, key=lambda item: (not item.configured, item.latency_ms))


def discover_server(
    *,
    networks: Iterable[str | ipaddress.IPv4Network] | None = None,
    ports: Iterable[int] | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    workers: int = DEFAULT_WORKERS,
    extra_hosts: Iterable[tuple[str, int]] | None = None,
) -> DiscoveredServer | None:
    """Locate the SIME platform, returning the best candidate or ``None``.

    ``networks=None`` scans the local interfaces; pass an empty iterable to
    disable subnet scanning. ``extra_hosts`` are probed first and are useful
    for explicit overrides and tests.
    """
    candidates: list[DiscoveredServer] = []
    resolved_ports = tuple(dict.fromkeys(int(port) for port in (ports or DEFAULT_PORTS)))
    seen: set[tuple[str, int]] = set()

    for host, port in extra_hosts or ():
        target = (str(host), int(port))
        if target in seen:
            continue
        seen.add(target)
        result = probe(target[0], target[1], timeout)
        if result is not None:
            candidates.append(result)

    for host in _LOCAL_HOSTS:
        for port in resolved_ports:
            target = (host, port)
            if target in seen:
                continue
            seen.add(target)
            result = probe(host, port, timeout)
            if result is not None:
                candidates.append(result)

    if candidates and any(item.configured for item in candidates):
        return _rank(candidates)[0]

    if networks is None:
        scan_networks = local_networks()
    else:
        scan_networks = []
        for entry in networks:
            try:
                scan_networks.append(
                    entry if isinstance(entry, ipaddress.IPv4Network) else ipaddress.ip_network(entry, strict=False)
                )
            except ValueError:
                continue

    for network in scan_networks:
        if network.version != 4:
            continue
        hosts = _hosts(network)
        for port in resolved_ports:
            candidates.extend(_scan(hosts, port, timeout, workers))
            if candidates and any(item.configured for item in candidates):
                return _rank(candidates)[0]

    return _rank(candidates)[0] if candidates else None
