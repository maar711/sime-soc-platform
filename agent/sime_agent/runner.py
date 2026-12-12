"""The agent loop: heartbeat, collect, send, acknowledge.

Ordering matters:

1. Heartbeat first, so the dashboard learns the device and its sources before
   events arrive.
2. Collect one batch per source.
3. Send the batch.
4. Persist the checkpoint only after ``ok`` comes back from the platform.

A failed send leaves the checkpoint untouched; the next cycle re-reads and
retries. No background thread is needed because each platform round trip is
small and the poll interval is seconds, not milliseconds.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import signal
import threading
import time
from dataclasses import dataclass, field

from .client import AgentClient, AgentHTTPError, AgentTransportError
from .collectors.base import Batch, Collector, SourceInfo
from .collectors.files import FileTailCollector
from .collectors.fim import FimCollector
from .collectors.journald import JournaldCollector
from .collectors.windows import WindowsEventLogCollector
from .config import AgentConfig, ConfigError, store_token
from .discovery import discover_server
from .network import detect_network, summarize
from .state import StateStore

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class RunStats:
    heartbeats: int = 0
    batches_sent: int = 0
    batches_failed: int = 0
    lines_sent: int = 0
    lines_quarantined: int = 0
    errors: list[str] = field(default_factory=list)

    def summary(self) -> str:
        return (
            f"heartbeats={self.heartbeats} batches={self.batches_sent} "
            f"failed={self.batches_failed} lines={self.lines_sent} "
            f"quarantined={self.lines_quarantined}"
        )


class AgentRunner:
    def __init__(self, config: AgentConfig) -> None:
        self.config = config
        self.stop_event = threading.Event()
        self.stats = RunStats()
        self._last_enrollment = 0.0
        self._last_heartbeat_error = 0.0
        self._last_auth_error = 0.0
        self._last_rediscovery = 0.0
        self._network_snapshot: dict[str, object] | None = None
        self._network_detected_at = 0.0
        self.state = StateStore(config.state_dir / "state.json")
        self.state.load()
        # Try once at startup, but never abort: the platform may still be
        # booting. The heartbeat loop keeps retrying discovery.
        if config.auto_discover and not config.server_url:
            self._ensure_server()
        self._ensure_enrolled()
        self.client = AgentClient(config)
        self.collectors = build_collectors(config, self.state)

    # ── server discovery ────────────────────────────────────────────
    def _resolve_server(self) -> bool:
        """Discover the platform; return False (not raise) when it is not up yet."""
        server = discover_server()
        if server is None:
            logger.warning(
                "auto-discovery found no SIME platform yet — will retry; "
                "check that 8081 is reachable from this host"
            )
            return False
        self.config.server_url = server.url
        self._write_runtime_state()
        logger.info(
            "auto-discovered platform at %s (agent intake %s)",
            server.url,
            "configured" if server.configured else "NOT configured — check SIME_AGENT_TOKEN",
        )
        return True

    def _ensure_server(self) -> bool:
        """Make sure a server URL exists before any network call.

        Manual mode trusts the configured URL. Auto mode rediscovers at most
        every 15 seconds so a platform that starts after the agent is found
        without restarting the agent.
        """
        if not self.config.auto_discover:
            return bool(self.config.server_url)
        if self.config.server_url:
            return True
        now = time.monotonic()
        if self._last_rediscovery and now - self._last_rediscovery < 15:
            return False
        self._last_rediscovery = now
        if not self._resolve_server():
            return False
        self.client = AgentClient(self.config)
        if not self.config.token:
            self._ensure_enrolled()
            self.client = AgentClient(self.config)
        return True

    def _ensure_enrolled(self, *, force: bool = False) -> bool:
        """Obtain a per-agent token from the platform when none is configured.

        Best effort: a temporary network outage must not stop the service. The
        heartbeat handler retries enrollment after a 401/403.
        """
        if self.config.token and not force:
            return True
        if not self.config.server_url:
            # Nothing to enroll against yet — discovery will call us back.
            return False
        try:
            token = AgentClient(self.config).enroll()
        except AgentHTTPError as exc:
            logger.warning(
                "auto-enrollment rejected (%s): %s — the platform may require a "
                "token or have enrollment disabled",
                exc.status,
                exc.detail,
            )
            return False
        except AgentTransportError as exc:
            logger.warning(
                "auto-enrollment cannot reach %s: %s",
                self.config.server_url,
                exc,
            )
            return False
        self.config.token = token
        try:
            path = store_token(self.config.state_dir, self.config.agent_id, token)
            logger.info("enrolled with platform; token cached at %s", path)
        except OSError as exc:
            logger.warning("enrolled with platform but could not cache token: %s", exc)
        self._write_runtime_state()
        return True

    def _re_enroll(self) -> bool:
        """Retry enrollment after auth failure, throttled to once a minute."""
        now = time.monotonic()
        if now - self._last_enrollment < 60:
            return False
        self._last_enrollment = now
        if not self._ensure_enrolled(force=True):
            return False
        self.client = AgentClient(self.config)
        return True

    def _rediscover(self) -> None:
        """Re-resolve the platform after repeated transport failures.

        Only active when ``server_url`` is ``auto``. Throttled so a down network
        does not trigger a subnet scan on every poll cycle.
        """
        if not self.config.auto_discover:
            return
        now = time.monotonic()
        if now - self._last_rediscovery < 30:
            return
        self._last_rediscovery = now
        server = discover_server()
        if server is None or server.url == self.config.server_url:
            return
        self.config.server_url = server.url
        self.config.token = ""
        self._last_enrollment = 0.0
        self._ensure_enrolled()
        self._write_runtime_state()
        self.client = AgentClient(self.config)
        logger.info("re-discovered platform at %s", server.url)

    # ── lifecycle ───────────────────────────────────────────────────
    def request_stop(self, *_: object) -> None:
        self.stop_event.set()

    def install_signal_handlers(self) -> None:
        for signal_name in ("SIGTERM", "SIGINT"):
            sig = getattr(signal, signal_name, None)
            if sig is not None:
                try:
                    signal.signal(sig, self.request_stop)
                except (ValueError, OSError):
                    pass

    def source_infos(self) -> list[dict[str, str]]:
        seen: dict[tuple[str, str, str], SourceInfo] = {}
        for collector in self.collectors:
            for info in collector.sources():
                seen.setdefault((info.source_type, info.source_name, info.original_format), info)
        return [info.as_payload() for info in seen.values()]

    # ── heartbeat ───────────────────────────────────────────────────
    def network_snapshot(self, *, force: bool = False) -> dict[str, object] | None:
        now = time.monotonic()
        if (
            not force
            and self._network_snapshot is not None
            and now - self._network_detected_at < 300
        ):
            return self._network_snapshot
        try:
            snapshot = detect_network()
        except Exception as exc:  # noqa: BLE001 - detection must never stop ingestion
            logger.warning("network detection failed: %s", exc)
            return self._network_snapshot
        self._network_snapshot = snapshot
        self._network_detected_at = now
        self._write_network_snapshot(snapshot)
        logger.info("network detected: %s", summarize(snapshot))
        return snapshot

    def _write_runtime_state(self) -> None:
        """Publish the resolved server and enrollment for the local UI."""
        try:
            path = self.config.state_dir / "runtime.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            temp = path.with_name(path.name + ".tmp")
            payload = {
                "server_url": self.config.server_url or None,
                "agent_id": self.config.agent_id,
                "hostname": self.config.hostname,
                "enrolled": bool(self.config.token),
                "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
            temp.write_text(
                json.dumps(payload, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            os.replace(temp, path)
        except OSError as exc:
            logger.debug("could not persist the runtime state: %s", exc)

    def _write_network_snapshot(self, snapshot: dict[str, object]) -> None:
        """Persist the detected interface so the local status UI can show it.

        The UI must not re-run interface detection (a PowerShell round trip on
        Windows) every time the page refreshes; it reads this small file.
        """
        try:
            path = self.config.state_dir / "network.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            temp = path.with_name(path.name + ".tmp")
            temp.write_text(
                json.dumps(snapshot, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            os.replace(temp, path)
        except OSError as exc:
            logger.debug("could not persist the network snapshot: %s", exc)

    def send_heartbeat(self) -> bool:
        if not self._ensure_server():
            self._log_heartbeat_error("platform not discovered yet")
            return False
        try:
            response = self.client.heartbeat(
                self.source_infos(), self.network_snapshot()
            )
        except AgentHTTPError as exc:
            if exc.status in (401, 403) and self._re_enroll():
                return self.send_heartbeat()
            self._log_transport_issue("heartbeat", exc)
            return False
        except AgentTransportError as exc:
            self._rediscover()
            self._log_heartbeat_error(str(exc))
            return False
        self.stats.heartbeats += 1
        logger.info(
            "heartbeat accepted: collector=%s sources=%s registered=%s network=%s",
            response.get("collector_id", self.config.agent_id),
            response.get("sources_declared"),
            response.get("sources_registered"),
            response.get("network") or summarize(self._network_snapshot),
        )
        return True

    # ── collection ──────────────────────────────────────────────────
    def run_once(self) -> RunStats:
        self.send_heartbeat()
        if not self._ensure_server():
            return self.stats
        for collector in self.collectors:
            try:
                batches = collector.collect(self.config.batch_size)
            except Exception as exc:  # a broken collector must not kill the agent
                logger.exception("collector %s failed: %s", type(collector).__name__, exc)
                self.stats.errors.append(f"{type(collector).__name__}: {exc}")
                continue
            for batch in batches:
                self._send_batch(batch)
        return self.stats

    def run_forever(self) -> None:
        if not self.collectors:
            raise ConfigError(
                "no collectors available — check permissions and the 'files', "
                "'windows' and 'journald' sections in the config"
            )
        logger.info(
            "agent starting: id=%s host=%s server=%s collectors=%s interval=%ss",
            self.config.agent_id,
            self.config.hostname,
            self.config.server_url,
            [type(c).__name__ for c in self.collectors],
            self.config.poll_interval_seconds,
        )
        if self.config.server_url.startswith("http://"):
            from urllib.parse import urlsplit

            host = (urlsplit(self.config.server_url).hostname or "").lower()
            if host not in {"127.0.0.1", "::1", "localhost"}:
                logger.warning(
                    "agent traffic is unencrypted (http://); the shared token is "
                    "visible to the local network. Use https:// with a trusted "
                    "certificate when the platform is reachable beyond a lab."
                )
        next_heartbeat = 0.0
        keepalive_interval = max(0, int(self.config.keepalive_interval_seconds))
        next_keepalive = time.monotonic() + keepalive_interval if keepalive_interval else 0.0
        while not self.stop_event.is_set():
            now = time.monotonic()
            if now >= next_heartbeat:
                self.send_heartbeat()
                next_heartbeat = now + self.config.heartbeat_interval_seconds

            # No platform yet: do not read logs we cannot ship. Reading would
            # advance nothing (checkpoint waits for ack) but wastes I/O every
            # poll, so wait for the next discovery attempt instead.
            had_server = bool(self.config.server_url)
            if not self._ensure_server():
                self.stop_event.wait(self.config.poll_interval_seconds)
                continue
            if not had_server:
                # The platform just came up after the agent started. Announce
                # this device immediately instead of waiting for the next
                # 60-second heartbeat tick.
                self.send_heartbeat()
                next_heartbeat = time.monotonic() + self.config.heartbeat_interval_seconds

            sent_this_cycle = False
            for collector in self.collectors:
                try:
                    batches = collector.collect(self.config.batch_size)
                except Exception as exc:
                    logger.exception("collector %s failed: %s", type(collector).__name__, exc)
                    continue
                for batch in batches:
                    self._send_batch(batch)
                    sent_this_cycle = True

            if (
                keepalive_interval
                and not sent_this_cycle
                and time.monotonic() >= next_keepalive
            ):
                self._send_keepalive()
                next_keepalive = time.monotonic() + keepalive_interval

            self.stop_event.wait(self.config.poll_interval_seconds)
        logger.info("agent stopped")

    def _send_keepalive(self) -> None:
        """يرسل حدث تطبيق دورياً عند سكون المصادر لإثبات أن الجمع ما زال حياً."""
        if not self._ensure_server():
            return
        try:
            result = self.client.send_self_test()
        except AgentHTTPError as exc:
            self._log_transport_issue("keepalive", exc)
            return
        except AgentTransportError as exc:
            logger.warning("cannot deliver keepalive: %s", exc)
            return
        if result.ok:
            self.stats.batches_sent += 1
            self.stats.lines_sent += result.total_lines
            logger.info("keepalive event delivered; collectors are alive")
        else:
            logger.warning(
                "platform did not persist keepalive: written=%s/%s failed=%s",
                result.raw_written,
                result.total_lines,
                result.failed,
            )

    def _send_batch(self, batch: Batch) -> None:
        if not self._ensure_server():
            self.stats.batches_failed += 1
            logger.warning(
                "cannot deliver %s: platform not discovered yet — checkpoint not advanced",
                batch.source_name,
            )
            return
        try:
            result = self.client.send_batch(
                source_type=batch.source_type,
                source_name=batch.source_name,
                lines=batch.lines,
                original_format=batch.original_format,
                source_ip=batch.source_ip,
            )
        except AgentHTTPError as exc:
            self.stats.batches_failed += 1
            self._log_transport_issue(f"batch {batch.source_name}", exc)
            return
        except AgentTransportError as exc:
            self.stats.batches_failed += 1
            logger.warning(
                "cannot deliver %s (%s lines): %s — checkpoint not advanced",
                batch.source_name,
                len(batch.lines),
                exc,
            )
            return

        if not result.ok:
            self.stats.batches_failed += 1
            logger.warning(
                "platform did not persist %s: written=%s/%s failed=%s quarantined=%s "
                "— checkpoint not advanced",
                batch.source_name,
                result.raw_written,
                result.total_lines,
                result.failed,
                result.quarantined,
            )
            return

        self.state.apply(batch.state_updates)
        self.stats.batches_sent += 1
        self.stats.lines_sent += len(batch.lines)
        self.stats.lines_quarantined += result.quarantined
        logger.info(
            "delivered %s: %s lines accepted=%s quarantined=%s alerts=%s",
            batch.source_name,
            len(batch.lines),
            result.accepted,
            result.quarantined,
            result.alerts,
        )

    # ── error logging (throttled) ───────────────────────────────────
    def _log_transport_issue(self, what: str, exc: AgentHTTPError) -> None:
        if exc.status in (401, 403):
            now = time.monotonic()
            if self._last_auth_error == 0.0 or now - self._last_auth_error >= 300:
                self._last_auth_error = now
                logger.error(
                    "%s rejected (%s): %s — verify SIME_AGENT_TOKEN matches the "
                    "platform .env, then restart the agent",
                    what,
                    exc.status,
                    exc.detail,
                )
            else:
                logger.debug("%s rejected (%s): %s", what, exc.status, exc.detail)
            return
        logger.warning("%s rejected: %s", what, exc)

    def _log_heartbeat_error(self, detail: str) -> None:
        now = time.monotonic()
        if self._last_heartbeat_error == 0.0 or now - self._last_heartbeat_error >= 300:
            self._last_heartbeat_error = now
            logger.error(
                "cannot reach platform at %s: %s — check network, firewall and "
                "server_url",
                self.config.server_url,
                detail,
            )
        else:
            logger.debug("heartbeat still failing: %s", detail)


def build_collectors(config: AgentConfig, state: StateStore) -> list[Collector]:
    collectors: list[Collector] = []
    if os.name == "nt":
        if config.windows.enabled:
            collectors.append(WindowsEventLogCollector(config, state))
    else:
        if config.journald.enabled and shutil.which("journalctl"):
            collectors.append(JournaldCollector(config, state))
    if config.files:
        collectors.append(FileTailCollector(config, config.files, state))
    if config.fim.enabled and config.fim.paths:
        collectors.append(FimCollector(config, state))
    return collectors

