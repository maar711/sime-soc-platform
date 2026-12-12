"""HTTP transport to the SIME platform — standard library only."""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from . import AGENT_NAME, __version__
from .config import AgentConfig


class AgentTransportError(Exception):
    """Network/DNS/TLS failure — retry next cycle without moving the cursor."""


class AgentHTTPError(Exception):
    """The platform answered but rejected the request."""

    def __init__(self, status: int, detail: str) -> None:
        self.status = status
        self.detail = detail
        super().__init__(f"HTTP {status}: {detail}")


@dataclass(slots=True)
class SendResult:
    ok: bool
    total_lines: int
    raw_written: int
    accepted: int
    quarantined: int
    failed: int
    alerts: int
    detail: str = ""


class AgentClient:
    def __init__(self, config: AgentConfig) -> None:
        self.config = config
        if config.server_url.startswith("https://") and not config.verify_tls:
            context: ssl.SSLContext | None = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            self._ssl_context = context
        else:
            self._ssl_context = ssl.create_default_context() if config.server_url.startswith("https://") else None

    # ── internal ─────────────────────────────────────────────────────
    def _headers(self, *, authenticated: bool = True) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
            "User-Agent": f"{AGENT_NAME}/{__version__}",
            # The platform derives a per-agent token from this id, so every
            # request names the agent even before it has a token.
            "X-SIME-Agent-Id": self.config.agent_id,
        }
        if authenticated and self.config.token:
            headers["Authorization"] = f"Bearer {self.config.token}"
        return headers

    def _post(
        self,
        url: str,
        payload: dict[str, Any],
        *,
        authenticated: bool = True,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        request = urllib.request.Request(
            url,
            data=body,
            method="POST",
            headers=self._headers(authenticated=authenticated),
        )
        try:
            with urllib.request.urlopen(
                request,
                timeout=timeout or self.config.request_timeout_seconds,
                context=self._ssl_context,
            ) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            detail = _problem_detail(exc)
            raise AgentHTTPError(exc.code, detail) from exc
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            reason = getattr(exc, "reason", exc)
            raise AgentTransportError(str(reason)) from exc

        if not raw:
            return {}
        try:
            parsed = json.loads(raw.decode("utf-8", "replace"))
        except json.JSONDecodeError as exc:
            raise AgentTransportError(f"platform returned non-JSON response: {raw[:200]!r}") from exc
        return parsed if isinstance(parsed, dict) else {"raw": parsed}

    # ── public API ───────────────────────────────────────────────────
    def enroll(self) -> str:
        """Ask the platform for this agent's per-agent token.

        The shared secret never reaches the endpoint: the platform derives a
        token from its master key and this agent id, and returns only that.
        """
        response = self._post(
            self.config.enroll_url,
            {
                "agent_id": self.config.agent_id,
                "hostname": self.config.hostname,
                "platform": "windows" if _is_windows() else "linux",
                "agent_version": __version__,
            },
            authenticated=False,
            timeout=min(self.config.request_timeout_seconds, 10.0),
        )
        token = str(response.get("token") or "").strip()
        if not token:
            raise AgentHTTPError(502, "enrollment response did not include a token")
        return token

    def heartbeat(
        self,
        sources: list[dict[str, str]],
        network: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "agent_id": self.config.agent_id,
            "agent_name": self.config.agent_name,
            "hostname": self.config.hostname,
            "platform": "windows" if _is_windows() else "linux",
            "agent_version": __version__,
            "expected_interval_seconds": self.config.heartbeat_interval_seconds,
            "sources": sources,
        }
        if network:
            payload["network"] = network
        return self._post(self.config.heartbeat_url, payload)

    def send_batch(
        self,
        *,
        source_type: str,
        source_name: str,
        lines: list[str],
        original_format: str = "plain",
        source_ip: str | None = None,
    ) -> SendResult:
        response = self._post(
            self.config.batch_url,
            {
                "agent_id": self.config.agent_id,
                "hostname": self.config.hostname,
                "source_type": source_type,
                "source_name": source_name,
                "source_ip": source_ip,
                "original_format": original_format,
                "lines": lines,
            },
        )
        total = len(lines)
        raw_written = int(response.get("raw_written", 0) or 0)
        failed = int(response.get("failed", 0) or 0)
        ok = bool(response.get("ok")) and raw_written >= total and failed == 0
        return SendResult(
            ok=ok,
            total_lines=total,
            raw_written=raw_written,
            accepted=int(response.get("accepted", 0) or 0),
            quarantined=int(response.get("quarantined", 0) or 0),
            failed=failed,
            alerts=int(response.get("alerts", 0) or 0),
            detail=str(response.get("detail") or ""),
        )

    def send_self_test(self) -> SendResult:
        stamp = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        line = json.dumps(
            {
                "timestamp": stamp,
                "level": "INFO",
                "logger": "sime.agent.keepalive",
                "message": (
                    f"SIME agent keepalive from host={self.config.hostname} "
                    f"agent_id={self.config.agent_id}"
                ),
                "app": "sime-agent",
                "status": "success",
                "agent_id": self.config.agent_id,
                "hostname": self.config.hostname,
            },
            ensure_ascii=False,
        )
        return self.send_batch(
            source_type="application",
            source_name="agent-selftest",
            lines=[line],
            original_format="json",
        )


def _problem_detail(exc: urllib.error.HTTPError) -> str:
    try:
        raw = exc.read().decode("utf-8", "replace")
    except Exception:  # noqa: BLE001 - never mask the original HTTP failure
        return exc.reason or "request rejected"
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return raw[:300] or str(exc.reason)
    if isinstance(parsed, dict):
        detail = parsed.get("detail") or parsed.get("title")
        if detail:
            return str(detail)
    return raw[:300]


def _is_windows() -> bool:
    import os

    return os.name == "nt"
