"""Agent configuration: one JSON file plus a few environment overrides.

Design rules:

* The installer writes the file; operators edit one place.
* Environment variables win over the file, so containers and quick tests can
  override ``server_url``/``agent_id`` without rewriting disk state.
* CLI flags win over everything.
* Missing collector sections get OS-appropriate defaults, so a minimal config
  with only ``server_url`` and ``token`` already collects useful logs.
"""

from __future__ import annotations

import json
import os
import re
import socket
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_CANDIDATES = (
    Path("/etc/sime-agent/agent.json"),
    Path("/opt/sime-agent/agent.json"),
    Path("./agent.json"),
)

DEFAULT_POLL_SECONDS = 5.0
DEFAULT_BATCH_SIZE = 50
DEFAULT_HEARTBEAT_SECONDS = 60
DEFAULT_KEEPALIVE_SECONDS = 300
DEFAULT_REQUEST_TIMEOUT = 90.0
MAX_BATCH_SIZE = 500
MIN_POLL_SECONDS = 2.0
_VALID_AGENT_ID = re.compile(r"[^A-Za-z0-9_.-]+")

_AGENT_SOURCE_TYPES = frozenset(
    {
        "windows",
        "linux",
        "network_device",
        "firewall",
        "web_server",
        "application",
        "dns",
        "dhcp",
        "vpn",
    }
)

DEFAULT_WINDOWS_CHANNEL_SOURCE_TYPES: dict[str, str] = {
    "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall": "firewall",
    "Microsoft-Windows-Windows Firewall With Advanced Security/ConnectionSecurity": "firewall",
    "Microsoft-Windows-DNS-Server/Audit": "dns",
    "Microsoft-Windows-DNS-Server/Operational": "dns",
    "Microsoft-Windows-DNS-Client/Operational": "dns",
    "Microsoft-Windows-DHCP-Server/Operational": "dhcp",
    "Microsoft-Windows-DHCP-Server/Admin": "dhcp",
    "Microsoft-Windows-DHCPv6-Client/Operational": "dhcp",
    "Microsoft-Windows-RemoteAccess/Operational": "vpn",
    "Microsoft-Windows-VPN/Operational": "vpn",
    "Microsoft-Windows-TerminalServices-Gateway/Operational": "vpn",
    "Microsoft-Windows-RasClient/Operational": "vpn",
}

# Collected by default so a lone Windows host ships its firewall, DNS, DHCP and
# VPN activity in addition to Security/System/Application. Channels that do not
# exist on a given SKU are skipped at query time, not treated as fatal.
DEFAULT_WINDOWS_CHANNELS: tuple[str, ...] = (
    "Security",
    "System",
    "Application",
    "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
    "Microsoft-Windows-Windows Firewall With Advanced Security/ConnectionSecurity",
    "Microsoft-Windows-DNS-Client/Operational",
    "Microsoft-Windows-DNS-Server/Audit",
    "Microsoft-Windows-DNS-Server/Operational",
    "Microsoft-Windows-DHCPv6-Client/Operational",
    "Microsoft-Windows-DHCP-Server/Operational",
    "Microsoft-Windows-DHCP-Server/Admin",
    "Microsoft-Windows-VPN/Operational",
    "Microsoft-Windows-RemoteAccess/Operational",
    "Microsoft-Windows-Sysmon/Operational",
    "Microsoft-Windows-PowerShell/Operational",
    "Windows PowerShell",
    "Microsoft-Windows-Windows Defender/Operational",
    "Microsoft-Windows-TaskScheduler/Operational",
    "Microsoft-Windows-WMI-Activity/Operational",
)


class ConfigError(Exception):
    """Configuration is unusable — fail with an actionable message."""


def _is_windows() -> bool:
    return os.name == "nt"


def default_state_dir() -> Path:
    if _is_windows():
        base = os.environ.get("PROGRAMDATA") or os.environ.get("LOCALAPPDATA")
        if base:
            return Path(base) / "SIME" / "state"
        return Path.home() / "SIME" / "state"
    return Path("/var/lib/sime-agent")


def default_config_path() -> Path:
    if _is_windows():
        base = os.environ.get("PROGRAMDATA")
        if base:
            return Path(base) / "SIME" / "agent.json"
        return Path.home() / "SIME" / "agent.json"
    return DEFAULT_CONFIG_CANDIDATES[0]


def _sanitize_agent_id(value: str) -> str:
    cleaned = _VALID_AGENT_ID.sub("-", value).strip("-._").lower()
    return (cleaned or "sime-agent")[:64]


def default_agent_id() -> str:
    return _sanitize_agent_id(f"sime-{socket.gethostname()}")


def credentials_path(state_dir: Path) -> Path:
    """Where the per-agent enrollment token is cached (mode 600 on POSIX)."""
    return Path(state_dir) / "credentials.json"


def load_stored_token(state_dir: Path) -> str:
    """Read the token issued by the platform, if this host has enrolled before."""
    path = credentials_path(state_dir)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ""
    if not isinstance(data, dict):
        return ""
    return str(data.get("token") or "").strip()


def store_token(state_dir: Path, agent_id: str, token: str) -> Path:
    """Persist the enrolled token atomically so a restart keeps the identity."""
    path = credentials_path(state_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(
        {"agent_id": agent_id, "token": token},
        ensure_ascii=False,
        indent=2,
    )
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(payload + "\n", encoding="utf-8")
    try:
        os.chmod(temporary, 0o600)
    except OSError:
        pass
    os.replace(temporary, path)
    return path


@dataclass(slots=True)
class FileSourceConfig:
    path: str
    source_type: str
    source_name: str
    original_format: str = "plain"
    start_at: str = "end"
    decode: bool = True

    def resolved_path(self) -> Path:
        return Path(os.path.expandvars(os.path.expanduser(self.path)))


@dataclass(slots=True)
class WindowsConfig:
    enabled: bool = True
    channels: list[str] = field(default_factory=lambda: list(DEFAULT_WINDOWS_CHANNELS))
    channel_source_types: dict[str, str] = field(default_factory=dict)
    initial_lookback_hours: int = 24

    def source_type_for(self, channel: str) -> str:
        return self.channel_source_types.get(channel, "windows")


@dataclass(slots=True)
class JournaldConfig:
    enabled: bool = True
    units: list[str] = field(default_factory=list)
    initial_lookback_minutes: int = 60
    decode: bool = True


@dataclass(slots=True)
class FimConfig:
    """Lightweight file-integrity monitor comparable to Wazuh's syscheck."""

    enabled: bool = True
    paths: list[str] = field(default_factory=list)
    interval_seconds: int = 300
    max_file_size_bytes: int = 10_000_000
    max_files_per_scan: int = 5000


@dataclass(slots=True)
class AgentConfig:
    server_url: str
    token: str
    agent_id: str
    hostname: str
    state_dir: Path
    config_path: Path | None = None
    agent_name: str = "SIME-Agent"
    auto_discover: bool = False
    poll_interval_seconds: float = DEFAULT_POLL_SECONDS
    batch_size: int = DEFAULT_BATCH_SIZE
    heartbeat_interval_seconds: int = DEFAULT_HEARTBEAT_SECONDS
    keepalive_interval_seconds: int = DEFAULT_KEEPALIVE_SECONDS
    request_timeout_seconds: float = DEFAULT_REQUEST_TIMEOUT
    verify_tls: bool = True
    log_level: str = "INFO"
    windows: WindowsConfig = field(default_factory=WindowsConfig)
    journald: JournaldConfig = field(default_factory=JournaldConfig)
    fim: FimConfig = field(default_factory=FimConfig)
    files: list[FileSourceConfig] = field(default_factory=list)

    @property
    def batch_url(self) -> str:
        return f"{self.server_url}/api/v1/ingest/agent/batch"

    @property
    def heartbeat_url(self) -> str:
        return f"{self.server_url}/api/v1/ingest/agent/heartbeat"

    @property
    def enroll_url(self) -> str:
        return f"{self.server_url}/api/v1/ingest/agent/enroll"

    def redacted(self) -> dict[str, Any]:
        return {
            "server_url": self.server_url,
            "auto_discover": self.auto_discover,
            "token": "***" if self.token else "",
            "agent_id": self.agent_id,
            "hostname": self.hostname,
            "state_dir": str(self.state_dir),
            "poll_interval_seconds": self.poll_interval_seconds,
            "batch_size": self.batch_size,
            "heartbeat_interval_seconds": self.heartbeat_interval_seconds,
            "keepalive_interval_seconds": self.keepalive_interval_seconds,
            "verify_tls": self.verify_tls,
            "windows": {
                "enabled": self.windows.enabled,
                "channels": self.windows.channels,
                "channel_source_types": self.windows.channel_source_types,
            },
            "journald": {
                "enabled": self.journald.enabled,
                "units": self.journald.units,
                "decode": self.journald.decode,
            },
            "fim": {
                "enabled": self.fim.enabled,
                "paths": self.fim.paths,
                "interval_seconds": self.fim.interval_seconds,
            },
            "files": [
                {
                    "path": item.path,
                    "source_type": item.source_type,
                    "source_name": item.source_name,
                    "original_format": item.original_format,
                    "decode": item.decode,
                }
                for item in self.files
            ],
        }


def _first_existing(paths: list[str]) -> str | None:
    for candidate in paths:
        if Path(candidate).exists():
            return candidate
    return None


def _default_linux_files() -> list[FileSourceConfig]:
    files: list[FileSourceConfig] = []
    auth = _first_existing(["/var/log/auth.log", "/var/log/secure"])
    if auth:
        files.append(FileSourceConfig(auth, "linux", "auth"))
    syslog = _first_existing(["/var/log/syslog", "/var/log/messages"])
    if syslog:
        files.append(FileSourceConfig(syslog, "linux", "syslog"))

    nginx_access = _first_existing(["/var/log/nginx/access.log"])
    nginx_error = _first_existing(["/var/log/nginx/error.log"])
    if nginx_access:
        files.append(FileSourceConfig(nginx_access, "web_server", "nginx_access"))
    if nginx_error:
        files.append(FileSourceConfig(nginx_error, "web_server", "nginx_error"))

    apache_access = _first_existing(["/var/log/apache2/access.log"])
    apache_error = _first_existing(["/var/log/apache2/error.log"])
    if apache_access:
        files.append(FileSourceConfig(apache_access, "web_server", "apache_access"))
    if apache_error:
        files.append(FileSourceConfig(apache_error, "web_server", "apache_error"))

    seen = {Path(item.path) for item in files}
    service_sources = (
        (
            ["/var/log/named/query.log", "/var/log/named.log", "/var/log/unbound.log", "/var/log/dnsmasq.log", "/var/log/pihole.log"],
            "dns",
            "dns_service",
        ),
        (
            ["/var/log/dhcpd.log", "/var/log/kea-dhcp4.log", "/var/log/kea-dhcp6.log"],
            "dhcp",
            "dhcp_service",
        ),
        (
            ["/var/log/openvpn/openvpn.log", "/var/log/openvpn.log", "/var/log/charon.log", "/var/log/strongswan/charon.log", "/var/log/wireguard.log"],
            "vpn",
            "vpn_service",
        ),
    )
    for candidates, source_type, source_name in service_sources:
        found = _first_existing(candidates)
        if not found:
            continue
        path = Path(found)
        if path in seen:
            continue
        seen.add(path)
        files.append(FileSourceConfig(found, source_type, source_name))
    return files


def _default_fim_paths() -> list[str]:
    if _is_windows():
        root = os.environ.get("SystemRoot") or "C:\\Windows"
        return [str(Path(root) / "System32" / "drivers" / "etc")]
    return ["/etc", "/usr/bin", "/usr/sbin", "/bin", "/sbin"]


def _parse_file_sources(raw: Any, *, default_start: str = "end") -> list[FileSourceConfig]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ConfigError("'files' must be a list of objects")
    parsed: list[FileSourceConfig] = []
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ConfigError(f"files[{index}] must be an object")
        path = str(item.get("path") or "").strip()
        source_type = str(item.get("source_type") or "").strip()
        source_name = str(item.get("source_name") or "").strip()
        if not path or not source_type or not source_name:
            raise ConfigError(
                f"files[{index}] requires path, source_type and source_name"
            )
        start_at = str(item.get("start_at") or default_start).lower()
        if start_at not in {"end", "beginning"}:
            raise ConfigError(f"files[{index}].start_at must be 'end' or 'beginning'")
        parsed.append(
            FileSourceConfig(
                path=path,
                source_type=source_type,
                source_name=source_name,
                original_format=str(item.get("original_format") or "plain"),
                start_at=start_at,
                decode=_as_bool(item.get("decode"), True),
            )
        )
    return parsed


def _as_int(value: Any, name: str, *, minimum: int, maximum: int) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"{name} must be an integer") from exc
    if not minimum <= parsed <= maximum:
        raise ConfigError(f"{name} must be between {minimum} and {maximum}")
    return parsed


def _as_float(value: Any, name: str, *, minimum: float) -> float:
    try:
        parsed = float(value)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"{name} must be a number") from exc
    if parsed < minimum:
        raise ConfigError(f"{name} must be >= {minimum}")
    return parsed


def _as_bool(value: Any, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def load_config(
    path: str | None = None,
    *,
    server_url: str | None = None,
    token: str | None = None,
    agent_id: str | None = None,
    state_dir: str | None = None,
) -> AgentConfig:
    """Load JSON config, then apply env/CLI overrides, then validate."""
    config_path: Path | None
    if path:
        config_path = Path(path)
    elif os.environ.get("SIME_AGENT_CONFIG"):
        config_path = Path(os.environ["SIME_AGENT_CONFIG"])
    else:
        config_path = next(
            (candidate for candidate in DEFAULT_CONFIG_CANDIDATES if candidate.is_file()),
            None,
        )

    raw: dict[str, Any] = {}
    if config_path is not None:
        if not config_path.is_file():
            raise ConfigError(f"config file not found: {config_path}")
        try:
            loaded = json.loads(config_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ConfigError(f"config file is not valid JSON: {config_path}: {exc}") from exc
        if not isinstance(loaded, dict):
            raise ConfigError(f"config root must be an object: {config_path}")
        raw = loaded

    hostname = str(raw.get("hostname") or os.environ.get("SIME_AGENT_HOSTNAME") or socket.gethostname()).strip()
    if not hostname:
        raise ConfigError("hostname is empty")

    env_server = os.environ.get("SIME_SERVER_URL")
    env_token = os.environ.get("SIME_AGENT_TOKEN")
    env_agent_id = os.environ.get("SIME_AGENT_ID")
    env_state = os.environ.get("SIME_AGENT_STATE_DIR")

    raw_server = (
        server_url
        or env_server
        or str(raw.get("server_url") or "")
    ).strip().rstrip("/")
    # Zero-config default: with no server given at all, discover it on the LAN.
    # An operator who starts the agent before the platform should not have to
    # edit settings; discovery is retried until the platform answers.
    if not raw_server:
        raw_server = "auto"
    auto_discover = raw_server.lower() == "auto"
    resolved_server = "" if auto_discover else raw_server
    if not auto_discover and not resolved_server.startswith(("http://", "https://")):
        raise ConfigError("server_url must start with http:// or https:// (or be \"auto\")")

    resolved_token = (token if token is not None else env_token)
    if resolved_token is None:
        resolved_token = str(raw.get("token") or "")
    resolved_token = resolved_token.strip()

    raw_id = str(raw.get("agent_id") or "").strip()
    resolved_id = _sanitize_agent_id(agent_id or env_agent_id or raw_id or default_agent_id())

    raw_state = str(raw.get("state_dir") or "").strip()
    resolved_state = Path(
        os.path.expandvars(
            os.path.expanduser(state_dir or env_state or raw_state or str(default_state_dir()))
        )
    )

    if not resolved_token:
        resolved_token = load_stored_token(resolved_state)

    poll = _as_float(
        raw.get("poll_interval_seconds", DEFAULT_POLL_SECONDS),
        "poll_interval_seconds",
        minimum=MIN_POLL_SECONDS,
    )
    batch = _as_int(
        raw.get("batch_size", DEFAULT_BATCH_SIZE),
        "batch_size",
        minimum=1,
        maximum=MAX_BATCH_SIZE,
    )
    heartbeat = _as_int(
        raw.get("heartbeat_interval_seconds", DEFAULT_HEARTBEAT_SECONDS),
        "heartbeat_interval_seconds",
        minimum=10,
        maximum=3600,
    )
    keepalive = _as_int(
        raw.get("keepalive_interval_seconds", DEFAULT_KEEPALIVE_SECONDS),
        "keepalive_interval_seconds",
        minimum=0,
        maximum=86400,
    )
    timeout = _as_float(
        raw.get("request_timeout_seconds", DEFAULT_REQUEST_TIMEOUT),
        "request_timeout_seconds",
        minimum=1.0,
    )

    windows_raw = raw.get("windows") if isinstance(raw.get("windows"), dict) else {}
    channels_raw = windows_raw.get("channels")
    if channels_raw is None:
        channels = list(DEFAULT_WINDOWS_CHANNELS)
    elif isinstance(channels_raw, list):
        channels = [str(item).strip() for item in channels_raw if str(item).strip()]
    else:
        raise ConfigError("windows.channels must be a list of strings")

    channel_map_raw = windows_raw.get("channel_source_types")
    if channel_map_raw is None:
        channel_source_types = {
            channel: DEFAULT_WINDOWS_CHANNEL_SOURCE_TYPES[channel]
            for channel in channels
            if channel in DEFAULT_WINDOWS_CHANNEL_SOURCE_TYPES
        }
    elif isinstance(channel_map_raw, dict):
        channel_source_types = {}
        for channel, source_type in channel_map_raw.items():
            channel_name = str(channel).strip()
            value = str(source_type).strip()
            if not channel_name:
                raise ConfigError("windows.channel_source_types keys must be non-empty")
            if value not in _AGENT_SOURCE_TYPES:
                raise ConfigError(
                    f"windows.channel_source_types[{channel_name}] has unsupported "
                    f"source type: {value}"
                )
            channel_source_types[channel_name] = value
    else:
        raise ConfigError("windows.channel_source_types must be an object")

    windows = WindowsConfig(
        enabled=_as_bool(windows_raw.get("enabled"), True),
        channels=channels,
        channel_source_types=channel_source_types,
        initial_lookback_hours=_as_int(
            windows_raw.get("initial_lookback_hours", 24),
            "windows.initial_lookback_hours",
            minimum=1,
            maximum=720,
        ),
    )

    journald_raw = raw.get("journald") if isinstance(raw.get("journald"), dict) else {}
    units_raw = journald_raw.get("units")
    if units_raw is None:
        units = []
    elif isinstance(units_raw, list):
        units = [str(item).strip() for item in units_raw if str(item).strip()]
    else:
        raise ConfigError("journald.units must be a list of strings")
    journald = JournaldConfig(
        enabled=_as_bool(journald_raw.get("enabled"), True),
        units=units,
        initial_lookback_minutes=_as_int(
            journald_raw.get("initial_lookback_minutes", 60),
            "journald.initial_lookback_minutes",
            minimum=1,
            maximum=10080,
        ),
        decode=_as_bool(journald_raw.get("decode"), True),
    )

    fim_raw = raw.get("fim") if isinstance(raw.get("fim"), dict) else {}
    fim_paths_raw = fim_raw.get("paths")
    if fim_paths_raw is None:
        fim_paths = _default_fim_paths()
    elif isinstance(fim_paths_raw, list):
        fim_paths = [str(item).strip() for item in fim_paths_raw if str(item).strip()]
    else:
        raise ConfigError("fim.paths must be a list of strings")
    fim = FimConfig(
        enabled=_as_bool(fim_raw.get("enabled"), True),
        paths=fim_paths,
        interval_seconds=_as_int(
            fim_raw.get("interval_seconds", 300),
            "fim.interval_seconds",
            minimum=10,
            maximum=86400,
        ),
        max_file_size_bytes=_as_int(
            fim_raw.get("max_file_size_bytes", 10_000_000),
            "fim.max_file_size_bytes",
            minimum=1024,
            maximum=1_000_000_000,
        ),
        max_files_per_scan=_as_int(
            fim_raw.get("max_files_per_scan", 5000),
            "fim.max_files_per_scan",
            minimum=1,
            maximum=1_000_000,
        ),
    )

    if raw.get("files") is not None:
        files = _parse_file_sources(raw.get("files"))
    elif _is_windows():
        files = []
    else:
        files = _default_linux_files()

    return AgentConfig(
        server_url=resolved_server,
        token=resolved_token,
        agent_id=resolved_id,
        hostname=hostname,
        state_dir=resolved_state,
        config_path=config_path,
        agent_name=str(raw.get("agent_name") or "SIME-Agent")[:128],
        auto_discover=auto_discover,
        poll_interval_seconds=poll,
        batch_size=batch,
        heartbeat_interval_seconds=heartbeat,
        keepalive_interval_seconds=keepalive,
        request_timeout_seconds=timeout,
        verify_tls=_as_bool(raw.get("verify_tls"), True),
        log_level=str(raw.get("log_level") or "INFO").upper(),
        windows=windows,
        journald=journald,
        fim=fim,
        files=files,
    )


def require_runtime_settings(config: AgentConfig) -> None:
    """Fail with a short, operator-readable message when the agent cannot run.

    A token is no longer required: an endpoint without one enrolls itself with
    the platform and caches the per-agent credential in its state directory.
    """
    if sys.version_info < (3, 9):
        raise ConfigError("SIME agent requires Python 3.9 or newer")


