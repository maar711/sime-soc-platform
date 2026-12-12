"""journald collector using journalctl cursors.

Cursor-based reading is the only safe incremental mode for journald: a
timestamp can match several entries, and the journal rotates underneath you.
``--after-cursor`` resumes exactly after the acknowledged entry.
"""

from __future__ import annotations

import logging
import shutil
import subprocess
import time
from datetime import UTC, datetime, timedelta

from ..config import AgentConfig
from ..decoders import decode_line
from ..state import StateStore
from .base import Batch, SourceInfo

logger = logging.getLogger(__name__)

_CURSOR_PREFIX = "-- cursor: "


class JournaldCollector:
    def __init__(self, config: AgentConfig, state: StateStore) -> None:
        self.config = config
        self._state_store = state
        self._journalctl = shutil.which("journalctl")
        self._last_error_log = 0.0

    def sources(self) -> list[SourceInfo]:
        if not self._journalctl:
            return []
        return [
            SourceInfo(
                "linux",
                "journald",
                "json" if self.config.journald.decode else "plain",
            )
        ]

    def collect(self, limit: int) -> list[Batch]:
        if not self._journalctl:
            return []
        key = "journald:" + (",".join(self.config.journald.units) or "all")
        state = self._state_store.get(key, {}) if self._state_store else {}
        cursor = state.get("cursor")

        command = [
            self._journalctl,
            "--no-pager",
            "--output=short-iso",
            "--show-cursor",
            f"--lines={limit}",
        ]
        if cursor:
            command.append(f"--after-cursor={cursor}")
        else:
            since = datetime.now(UTC) - timedelta(
                minutes=self.config.journald.initial_lookback_minutes
            )
            command.append(f"--since=@{int(since.timestamp())}")
        for unit in self.config.journald.units:
            command.extend(["--unit", unit])

        try:
            result = subprocess.run(command, capture_output=True, timeout=60, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            self._warn(str(exc))
            return []

        if result.returncode != 0:
            self._warn(result.stderr.decode("utf-8", "replace").strip() or "journalctl failed")
            return []

        lines: list[str] = []
        next_cursor: str | None = None
        for raw in result.stdout.decode("utf-8", "replace").splitlines():
            if raw.startswith(_CURSOR_PREFIX):
                next_cursor = raw[len(_CURSOR_PREFIX) :].strip()
                continue
            if not raw or raw.startswith("-- "):
                continue
            if len(raw) > 15_000:
                raw = raw[:15_000] + " ...[truncated by SIME agent]"
            lines.append(raw)

        if not lines or not next_cursor:
            return []

        original_format = "plain"
        if self.config.journald.decode:
            lines = [
                decode_line(line, "linux", default_host=self.config.hostname)
                for line in lines
            ]
            original_format = "json"

        return Batch(
            source_type="linux",
            source_name="journald",
            original_format=original_format,
            lines=lines,
            state_updates=[(key, {"cursor": next_cursor})],
        )

    def _warn(self, message: str) -> None:
        now = time.monotonic()
        if now - self._last_error_log >= 300:
            self._last_error_log = now
            logger.warning("journald unavailable: %s", message)
        else:
            logger.debug("journald still unavailable: %s", message)

