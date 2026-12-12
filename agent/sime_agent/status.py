"""Human-facing agent status — what the device owner sees.

The service manager (systemd / Task Scheduler) owns the lifecycle, so this
module only *observes* it and optionally asks the manager to start/stop the
agent. It is intentionally independent of the running agent process: the owner
can open the status UI while the agent is stopped and still see the truth.

Standard library only. Control commands require the same privileges as the
service manager (root on Linux, Administrator on Windows); when they are
missing the UI explains the exact command instead of failing silently.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import AGENT_NAME, __version__
from .config import AgentConfig, credentials_path

LINUX_SERVICE = "sime-agent"
WINDOWS_TASK = "SIME Agent"
_LOG_TAIL_BYTES = 64 * 1024
_ACTIONS = {"start", "stop", "restart"}


@dataclass(frozen=True, slots=True)
class ServiceState:
    state: str  # running | stopped | not_installed | unknown
    detail: str
    can_control: bool

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _run(command: list[str], timeout: float = 10.0) -> tuple[int, str]:
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, str(exc)
    output = (completed.stdout or b"").decode("utf-8-sig", "replace")
    error = (completed.stderr or b"").decode("utf-8-sig", "replace")
    return completed.returncode, (output + error).strip()


def _powershell() -> str | None:
    import shutil

    found = shutil.which("powershell") or shutil.which("powershell.exe")
    if found:
        return found
    system_root = os.environ.get("SystemRoot")
    if system_root:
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


def _is_admin() -> bool:
    if os.name != "nt":
        return hasattr(os, "geteuid") and os.geteuid() == 0
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 - best-effort privilege probe
        return False


def service_state() -> ServiceState:
    """Read the service manager state without changing it."""
    can_control = _is_admin()
    if os.name == "nt":
        powershell = _powershell()
        if not powershell:
            return ServiceState("unknown", "PowerShell غير متاح", can_control)
        code, output = _run(
            [
                powershell,
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                (
                    f"$t=Get-ScheduledTask -TaskName '{WINDOWS_TASK}' "
                    "-ErrorAction SilentlyContinue;"
                    "if(-not $t){'not_installed'}else{Write-Output ([string]$t.State)}"
                ),
            ]
        )
        text = output.strip()
        if code != 0 or not text:
            return ServiceState("unknown", text or "تعذّر قراءة المهمة", can_control)
        state = text.splitlines()[-1].strip().lower()
        if state == "running":
            return ServiceState("running", "المهمة تعمل الآن", can_control)
        if state in {"ready", "queued", "disabled"}:
            return ServiceState("stopped", f"المهمة {state}", can_control)
        if state == "not_installed":
            return ServiceState("not_installed", "المهمة غير مثبتة", can_control)
        return ServiceState("unknown", text, can_control)

    code, output = _run(["systemctl", "is-active", LINUX_SERVICE])
    state = output.strip().splitlines()[-1] if output.strip() else ""
    if state == "active":
        return ServiceState("running", "خدمة systemd تعمل الآن", can_control)
    if state in {"inactive", "failed", "deactivating"}:
        detail = "الخدمة متوقفة" if state == "inactive" else f"حالة الخدمة: {state}"
        return ServiceState("stopped", detail, can_control)
    if "not found" in output.lower() or "could not be found" in output.lower():
        return ServiceState("not_installed", "الخدمة غير مثبتة", can_control)
    return ServiceState("unknown", output or "تعذّر قراءة systemd", can_control)


def control(action: str) -> tuple[bool, str]:
    """Ask the service manager to start/stop/restart the agent."""
    action = action.strip().lower()
    if action not in _ACTIONS:
        return False, "إجراء غير معروف"
    if os.name == "nt":
        if action in {"stop", "restart"}:
            code, output = _run(["schtasks", "/End", "/TN", WINDOWS_TASK])
            # A stopped task makes /End fail with a localized message. That is
            # harmless for restart, but a real stop failure must be reported.
            if action == "stop" and code != 0 and "not running" not in output.lower():
                return False, _control_hint(output)
        if action in {"start", "restart"}:
            code, output = _run(["schtasks", "/Run", "/TN", WINDOWS_TASK])
            if code != 0:
                return False, _control_hint(output)
        return True, "تم تنفيذ الطلب"

    code, output = _run(["systemctl", action, LINUX_SERVICE])
    if code != 0:
        return False, _control_hint(output)
    return True, "تم تنفيذ الطلب"


def _control_hint(output: str) -> str:
    if os.name == "nt":
        hint = "يتطلب صلاحية مسؤول — شغّل نافذة PowerShell كـ Administrator ثم أعد المحاولة."
    else:
        hint = f"يتطلب صلاحية root — شغّل: sudo systemctl {LINUX_SERVICE} <start|stop|restart>"
    return f"{hint}\n{output}".strip()


def _tail_log(state_dir: Path) -> tuple[str | None, str | None, float | None]:
    """Return (last heartbeat timestamp, last log line, log mtime)."""
    path = state_dir / "agent.log"
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            if size > _LOG_TAIL_BYTES:
                handle.seek(size - _LOG_TAIL_BYTES)
            raw = handle.read()
    except OSError:
        return None, None, None
    text = raw.decode("utf-8", "replace")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return None, None, None
    last_heartbeat: str | None = None
    for line in reversed(lines):
        if "heartbeat accepted" in line:
            last_heartbeat = _timestamp(line)
            break
    return last_heartbeat, lines[-1][:300], path.stat().st_mtime


def _timestamp(line: str) -> str:
    match = re.match(r"^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})", line)
    if match:
        return f"{match.group(1)} {match.group(2)}"
    return line[:32]


def _iso_from_mtime(value: float | None) -> str | None:
    if value is None:
        return None
    return datetime.fromtimestamp(value, UTC).isoformat().replace("+00:00", "Z")


def _source_count(config: AgentConfig) -> int:
    count = len(config.files)
    if config.journald.enabled:
        count += 1
    if os.name == "nt" and config.windows.enabled:
        count += len(config.windows.channels)
    return count


def _read_json(path: Path) -> dict[str, Any]:
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _server_info(config: AgentConfig) -> dict[str, Any]:
    """Split the platform URL so the UI can show host and port explicitly.

    When the config says ``auto``, the running agent writes the address it
    discovered to ``state_dir/runtime.json``; prefer that so the UI shows the
    real host/port instead of the literal word "auto".
    """
    runtime = _read_json(config.state_dir / "runtime.json")
    url = str(runtime.get("server_url") or config.server_url or "")
    host: str | None = None
    port: int | None = None
    if url:
        try:
            parts = urlsplit(url)
            host = parts.hostname
            if parts.port is not None:
                port = parts.port
            elif parts.scheme == "https":
                port = 443
            elif parts.scheme == "http":
                port = 80
        except ValueError:
            host = None
    return {
        "url": url or None,
        "host": host,
        "port": port,
        "auto": bool(config.auto_discover),
        "runtime_enrolled": bool(runtime.get("enrolled")),
    }


def _checkpoints(state_dir: Path) -> dict[str, Any]:
    data = _read_json(state_dir / "state.json")
    positions: list[dict[str, Any]] = []
    for key, value in list(data.items())[:100]:
        position: Any = None
        if isinstance(value, dict):
            position = (
                value.get("last_record_id")
                if value.get("last_record_id") is not None
                else value.get("offset", value.get("cursor"))
            )
        else:
            position = value
        positions.append({"source": key, "position": position})
    return {"count": len(data), "sources": positions}


def _last_delivery(state_dir: Path) -> str | None:
    path = state_dir / "agent.log"
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            if size > _LOG_TAIL_BYTES:
                handle.seek(size - _LOG_TAIL_BYTES)
            raw = handle.read()
    except OSError:
        return None
    lines = [line.strip() for line in raw.decode("utf-8", "replace").splitlines() if line.strip()]
    for line in reversed(lines):
        if "delivered " in line:
            return line[:300]
    return None


def _connection_state(
    service: ServiceState,
    *,
    enrolled: bool,
    last_heartbeat: str | None,
    heartbeat_interval: int,
) -> tuple[str, str]:
    """connected | connecting | offline — the owner's one-glance answer."""
    if service.state == "stopped":
        return "offline", "خدمة الوكيل متوقفة على هذا الجهاز"
    if service.state == "not_installed":
        return "offline", "الوكيل غير مثبت"
    if not enrolled:
        return "connecting", "جارٍ الانضمام إلى المنصة…"
    if not last_heartbeat:
        return "connecting", "جارٍ أول اتصال بالمنصة…"
    try:
        seen = datetime.strptime(last_heartbeat, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return "connected", "تم الاتصال بالمنصة"
    age = max(0, int((datetime.now() - seen).total_seconds()))
    limit = max(180, int(heartbeat_interval) * 3)
    if age <= limit:
        return "connected", f"متصل بالمنصة — آخر نبضة قبل {age} ثانية"
    minutes = age // 60
    return "connecting", f"جارٍ إعادة الاتصال — آخر نبضة قبل {minutes} دقيقة"


def collect_status(config: AgentConfig) -> dict[str, Any]:
    """Snapshot the agent for the status UI / `sime-agent status`."""
    service = service_state()
    state_path = config.state_dir / "state.json"
    state_mtime = None
    try:
        state_mtime = state_path.stat().st_mtime
    except OSError:
        pass
    last_heartbeat, last_line, log_mtime = _tail_log(config.state_dir)
    enrolled = bool(config.token) or credentials_path(config.state_dir).is_file()
    network = _read_json(config.state_dir / "network.json")
    checkpoints = _checkpoints(config.state_dir)
    server = _server_info(config)
    connection_state, connection_detail = _connection_state(
        service,
        enrolled=enrolled,
        last_heartbeat=last_heartbeat,
        heartbeat_interval=config.heartbeat_interval_seconds,
    )
    log_age = int(time.time() - log_mtime) if log_mtime else None
    sources = _source_count(config)
    return {
        "name": AGENT_NAME,
        "version": __version__,
        "checked_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "service": service.as_dict(),
        "connection": {"state": connection_state, "detail": connection_detail},
        "agent": {
            "id": config.agent_id,
            "hostname": config.hostname,
            "platform": "windows" if os.name == "nt" else "linux",
            "server_url": server.get("url") or config.server_url or "auto (discovery)",
            "auto_discover": config.auto_discover,
            "state_dir": str(config.state_dir),
            "config_path": str(config.config_path) if config.config_path else None,
        },
        "server": server,
        "network": {
            "primary": network.get("primary") or {},
            "interfaces": network.get("interfaces") or [],
            "detected_at": network.get("detected_at"),
        },
        "collection": {
            "sources": sources,
            "checkpoints": checkpoints["count"],
            "source_positions": checkpoints["sources"],
            "last_heartbeat": last_heartbeat,
            "last_delivery": _last_delivery(config.state_dir),
            "last_log_line": last_line,
            "log_age_seconds": log_age,
            "state_updated_at": _iso_from_mtime(state_mtime),
            "log_updated_at": _iso_from_mtime(log_mtime),
        },
        "enrolled": enrolled,
        "sources": sources,
        "last_heartbeat": last_heartbeat,
        "last_log_line": last_line,
        "state_updated_at": _iso_from_mtime(state_mtime),
        "log_updated_at": _iso_from_mtime(log_mtime),
    }


def status_lines(status: dict[str, Any]) -> list[str]:
    """Compact, terminal-friendly rendering shared by CLI and installer."""
    service = status.get("service") or {}
    agent = status.get("agent") or {}
    labels = {
        "running": "تعمل",
        "stopped": "متوقفة",
        "not_installed": "غير مثبتة",
        "unknown": "غير معروفة",
    }
    state = str(service.get("state") or "unknown")
    return [
        f"الحالة        : {labels.get(state, state)} — {service.get('detail', '')}".rstrip(" —"),
        f"الوكيل        : {agent.get('id')} @ {agent.get('hostname')}",
        f"الخادم        : {agent.get('server_url')}",
        f"منضَمّ        : {'نعم' if status.get('enrolled') else 'لا'}",
        f"المصادر       : {status.get('sources')}",
        f"آخر نبضة      : {status.get('last_heartbeat') or 'لا يوجد بعد'}",
        f"آخر سطر سجل   : {status.get('last_log_line') or 'لا يوجد'}",
        f"تحكم محلي     : {'متاح' if service.get('can_control') else 'يتطلب صلاحية إدارية'}",
    ]


def main_summary(config: AgentConfig) -> str:
    return "\n".join(status_lines(collect_status(config)))


if __name__ == "__main__":  # pragma: no cover - manual helper
    from .config import load_config

    print("\n".join(status_lines(collect_status(load_config()))))
    sys.exit(0)
