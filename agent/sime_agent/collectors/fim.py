"""Lightweight file-integrity monitoring comparable to Wazuh's syscheck.

The collector hashes configured files on a schedule, compares each file with
the state written on the previous acknowledged scan, and emits an event for
added, modified, and deleted files. The first complete scan of a path is a
silent baseline, exactly like Wazuh: it records hashes without alerting on the
whole filesystem.

Only hashes change when a file looks different by size or modification time,
so a quiet host does not re-read every file on every cycle.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..config import AgentConfig
from ..state import StateStore
from .base import Batch, SourceInfo

logger = logging.getLogger(__name__)

_STATE_PREFIX = "fim:"
_BASELINE_PREFIX = "fim-baseline:"


class FimCollector:
    def __init__(self, config: AgentConfig, state: StateStore) -> None:
        self.config = config
        self._state_store = state
        self._last_scan = 0.0
        self._missing_warned: set[str] = set()

    def sources(self) -> list[SourceInfo]:
        if not self.config.fim.enabled or not self.config.fim.paths:
            return []
        return [SourceInfo("application", "fim", "json")]

    def collect(self, limit: int) -> list[Batch]:
        settings = self.config.fim
        if not settings.enabled or not settings.paths:
            return []

        now = time.monotonic()
        if self._last_scan and now - self._last_scan < settings.interval_seconds:
            return []
        self._last_scan = now

        lines: list[str] = []
        immediate: list[tuple[str, dict[str, Any]]] = []
        pending: list[tuple[str, dict[str, Any]]] = []
        seen_roots: set[str] = set()
        for raw_root in settings.paths:
            if len(lines) >= limit:
                break
            root = Path(os.path.expandvars(os.path.expanduser(raw_root)))
            try:
                resolved_root = root.resolve()
            except OSError:
                resolved_root = root
            root_key = str(resolved_root)
            if root_key in seen_roots:
                continue
            seen_roots.add(root_key)
            if not resolved_root.exists():
                if root_key not in self._missing_warned:
                    self._missing_warned.add(root_key)
                    logger.warning("FIM path not found, skipping: %s", resolved_root)
                continue
            self._missing_warned.discard(root_key)
            self._scan_root(resolved_root, limit, lines, immediate, pending)

        # Baseline entries are silent and safe to persist immediately. Event
        # state waits for the platform acknowledgement, so a failed send can
        # re-emit the change on the next scan instead of losing it.
        if immediate:
            self._state_store.apply(immediate)
        if not lines:
            if pending:
                self._state_store.apply(pending)
            return []
        return [
            Batch(
                source_type="application",
                source_name="fim",
                original_format="json",
                lines=lines,
                state_updates=pending,
            )
        ]

    def _scan_root(
        self,
        root: Path,
        limit: int,
        lines: list[str],
        immediate: list[tuple[str, dict[str, Any]]],
        pending: list[tuple[str, dict[str, Any]]],
    ) -> None:
        settings = self.config.fim
        baseline_key = f"{_BASELINE_PREFIX}{root}"
        baseline_done = bool(self._state_store.get(baseline_key))
        files = _iter_files(root, settings.max_files_per_scan)
        complete = len(files) < settings.max_files_per_scan
        seen: set[str] = set()

        for path in files:
            if len(lines) >= limit:
                complete = False
                break
            seen.add(str(path))
            try:
                stat = path.stat()
            except OSError:
                continue
            if stat.st_size > settings.max_file_size_bytes:
                continue

            state_key = f"{_STATE_PREFIX}{path}"
            previous = self._state_store.get(state_key)
            digest = _sha256(path)
            if digest is None:
                continue
            signature = {
                "mtime_ns": stat.st_mtime_ns,
                "size": stat.st_size,
                "sha256": digest,
                "root": str(root),
            }

            if not isinstance(previous, dict) or previous.get("deleted"):
                if baseline_done:
                    pending.append((state_key, signature))
                    lines.append(
                        _event_line(
                            self.config,
                            root,
                            path,
                            "file_added",
                            stat.st_size,
                            digest,
                            6,
                        )
                    )
                else:
                    immediate.append((state_key, signature))
                continue

            if (
                previous.get("mtime_ns") == signature["mtime_ns"]
                and previous.get("size") == signature["size"]
            ):
                continue

            pending.append((state_key, signature))
            if previous.get("sha256") != digest:
                lines.append(
                    _event_line(
                        self.config,
                        root,
                        path,
                        "file_modified",
                        stat.st_size,
                        digest,
                        6,
                    )
                )

        if baseline_done and complete and len(lines) < limit:
            for state_key, value in self._state_store.items():
                if not state_key.startswith(_STATE_PREFIX) or not isinstance(value, dict):
                    continue
                if value.get("root") != str(root) or value.get("deleted"):
                    continue
                path_text = state_key[len(_STATE_PREFIX) :]
                if path_text in seen:
                    continue
                pending.append(
                    (state_key, {"deleted": True, "root": str(root), "path": path_text})
                )
                lines.append(
                    _event_line(
                        self.config,
                        root,
                        Path(path_text),
                        "file_deleted",
                        None,
                        None,
                        8,
                    )
                )
                if len(lines) >= limit:
                    break

        if not baseline_done:
            # The baseline emits no events, so the scan cap is the only reason
            # it can be partial. Record the baseline for the monitored subset
            # instead of never finishing on a path that exceeds the cap.
            immediate.append(
                (
                    baseline_key,
                    {
                        "done": True,
                        "root": str(root),
                        "at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                    },
                )
            )


def _iter_files(root: Path, maximum: int) -> list[Path]:
    if root.is_file():
        return [root]
    files: list[Path] = []
    for directory, _subdirs, names in os.walk(root, followlinks=False):
        for name in names:
            candidate = Path(directory) / name
            if candidate.is_symlink() or not candidate.is_file():
                continue
            files.append(candidate)
            if len(files) >= maximum:
                return files
    return files


def _sha256(path: Path) -> str | None:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        logger.debug("cannot hash %s: %s", path, exc)
        return None
    return digest.hexdigest()


def _event_line(
    config: AgentConfig,
    root: Path,
    path: Path,
    action: str,
    size: int | None,
    digest: str | None,
    severity: int,
) -> str:
    message = f"FIM {action.removeprefix('file_')} detected: {path}"
    file_info: dict[str, Any] = {"path": str(path), "name": path.name}
    if size is not None:
        file_info["size"] = size
    if digest:
        file_info["hash"] = {"sha256": digest}
    envelope = {
        "_sime": {
            "agent": "1.0",
            "decoded": True,
            "decoder": "fim",
            "raw": message,
            "source_type": "application",
        },
        "@timestamp": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "message": message,
        "event": {
            "category": ["file"],
            "type": ["change"],
            "action": action,
            "outcome": "success",
            "severity": severity,
        },
        "file": file_info,
        "host": {"hostname": config.hostname},
        "labels": {"fim": "true", "fim_root": str(root)},
    }
    return json.dumps(envelope, ensure_ascii=False, separators=(",", ":"))
