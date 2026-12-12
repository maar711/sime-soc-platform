"""Durable per-source checkpoints.

The rule is simple and non-negotiable: **a checkpoint moves only after the
platform acknowledged the batch**. If the process crashes, the network drops,
or the server returns 503, the offset still points at the unconfirmed lines and
the next attempt re-reads them. At-least-once delivery is the correct trade-off
for audit logs; silently losing events is not.

State is a single JSON object keyed by collector:

    {
      "windows:Security": {"last_record_id": 91823},
      "file:/var/log/auth.log": {"offset": 8123, "inode": 77, "size": 8123},
      "journald:all": {"cursor": "s=..."}
    }
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


class StateStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._data: dict[str, Any] = {}

    def load(self) -> None:
        if not self.path.is_file():
            self._data = {}
            return
        try:
            loaded = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            # Keep the damaged file for inspection and continue from scratch.
            # Re-reading a few lines is recoverable; refusing to start is not.
            logger.error("state file unreadable (%s) — starting with empty state", exc)
            try:
                self.path.replace(self.path.with_suffix(self.path.suffix + ".corrupt"))
            except OSError:
                pass
            self._data = {}
            return
        self._data = loaded if isinstance(loaded, dict) else {}

    def get(self, key: str, default: Any = None) -> Any:
        return self._data.get(key, default)

    def items(self) -> list[tuple[str, Any]]:
        return list(self._data.items())

    def apply(self, updates: list[tuple[str, dict[str, Any]]]) -> None:
        if not updates:
            return
        for key, value in updates:
            self._data[key] = value
        self.save()

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self._data, ensure_ascii=False, indent=2, sort_keys=True)
        fd, temp_name = tempfile.mkstemp(
            prefix=f".{self.path.name}.",
            dir=str(self.path.parent),
            text=True,
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_name, self.path)
        except BaseException:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
            raise
