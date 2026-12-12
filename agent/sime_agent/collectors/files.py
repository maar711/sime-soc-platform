"""File tail collector for Linux auth/syslog/service logs and custom files.

Checkpoint: byte offset + inode. Rotation or truncation is detected before
reading, so a replaced file starts from the beginning instead of sitting at an
offset beyond its new size (which would silently deliver nothing forever).
"""

from __future__ import annotations

import logging
from pathlib import Path

from ..config import AgentConfig, FileSourceConfig
from ..decoders import decode_line
from ..state import StateStore
from .base import Batch, SourceInfo

logger = logging.getLogger(__name__)

# The platform rejects lines longer than 16 KiB. Leave headroom for the JSON
# envelope and for multi-byte characters.
MAX_LINE_CHARS = 15_000


class FileTailCollector:
    def __init__(
        self,
        config: AgentConfig,
        sources: list[FileSourceConfig],
        state: StateStore,
    ) -> None:
        self.config = config
        self.files = sources
        self._state_store = state
        self._missing_warned: set[str] = set()

    def sources(self) -> list[SourceInfo]:
        return [
            SourceInfo(
                item.source_type,
                item.source_name,
                "json" if item.decode else item.original_format,
            )
            for item in self.files
        ]

    def collect(self, limit: int) -> list[Batch]:
        batches: list[Batch] = []
        for item in self.files:
            batch = self._collect_file(item, limit)
            if batch is not None and batch.lines:
                batches.append(batch)
        return batches

    def _collect_file(self, item: FileSourceConfig, limit: int) -> Batch | None:
        path = item.resolved_path()
        state_key = f"file:{path}"
        if not path.is_file():
            if str(path) not in self._missing_warned:
                self._missing_warned.add(str(path))
                logger.warning("log file not found, skipping: %s", path)
            return None
        self._missing_warned.discard(str(path))

        try:
            stat = path.stat()
        except OSError as exc:
            logger.warning("cannot stat %s: %s", path, exc)
            return None

        state = self._state_store.get(state_key, {}) if self._state_store else {}
        offset = int(state.get("offset", 0) or 0)
        inode = state.get("inode")

        # New file (first run) or rotated/truncated file â†’ choose start point.
        if not state:
            offset = stat.st_size if item.start_at == "end" else 0
            # Persist the chosen start immediately. Without this, an empty file
            # on the first cycle would be re-measured at its *new* size later,
            # silently skipping everything appended in between.
            initial = {
                "offset": offset,
                "inode": stat.st_ino,
                "size": stat.st_size,
                "path": str(path),
            }
            if self._state_store is not None:
                self._state_store.apply([(state_key, initial)])
        elif inode not in (None, stat.st_ino) or stat.st_size < offset:
            logger.info("log rotation/truncation detected: %s", path)
            offset = 0

        try:
            lines, new_offset = _read_new_lines(path, offset=offset, limit=limit)
        except OSError as exc:
            logger.warning("cannot read %s: %s", path, exc)
            return None

        if not lines:
            return None

        original_format = item.original_format
        if item.decode:
            lines = [
                decode_line(line, item.source_type, default_host=self.config.hostname)
                for line in lines
            ]
            original_format = "json"

        new_state = {
            "offset": new_offset,
            "inode": stat.st_ino,
            "size": stat.st_size,
            "path": str(path),
        }
        return Batch(
            source_type=item.source_type,
            source_name=item.source_name,
            original_format=original_format,
            lines=lines,
            state_updates=[(state_key, new_state)],
        )


def _read_new_lines(path: Path, *, offset: int, limit: int) -> tuple[list[str], int]:
    lines: list[str] = []
    with path.open("rb") as handle:
        handle.seek(offset)
        position = offset
        for _ in range(limit):
            raw = handle.readline()
            if not raw:
                break
            position = handle.tell()
            text = raw.rstrip(b"\r\n").decode("utf-8", "replace")
            if not text:
                continue
            if len(text) > MAX_LINE_CHARS:
                text = text[:MAX_LINE_CHARS] + " ...[truncated by SIME agent]"
            lines.append(text)
    return lines, position

