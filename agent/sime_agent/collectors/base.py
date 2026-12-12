"""Collector contract shared by Windows Event Log, files, and journald."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol


@dataclass(frozen=True, slots=True)
class SourceInfo:
    source_type: str
    source_name: str
    original_format: str = "plain"

    def as_payload(self) -> dict[str, str]:
        return {
            "source_type": self.source_type,
            "source_name": self.source_name,
            "original_format": self.original_format,
        }


@dataclass(slots=True)
class Batch:
    """One source's pending lines plus the checkpoint that confirms them."""

    source_type: str
    source_name: str
    original_format: str
    lines: list[str]
    state_updates: list[tuple[str, dict]] = field(default_factory=list)
    source_ip: str | None = None


class Collector(Protocol):
    def sources(self) -> list[SourceInfo]: ...

    def collect(self, limit: int) -> list[Batch]: ...
