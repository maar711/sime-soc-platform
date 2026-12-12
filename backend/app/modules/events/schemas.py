"""مخطوطات الأحداث — Phase 16 / UC-05."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any


class EventSearchParams:
    """معاملات البحث عن أحداث."""

    def __init__(
        self,
        time_from: datetime | None = None,
        time_to: datetime | None = None,
        source: str | None = None,
        asset_id: str | None = None,
        hostname: str | None = None,
        severity: str | None = None,
        event_type: str | None = None,
        event_category: str | None = None,
        username: str | None = None,
        source_ip: str | None = None,
        destination_ip: str | None = None,
        action: str | None = None,
        outcome: str | None = None,
        quality_status: str | None = None,
        search: str | None = None,
        page: int = 1,
        page_size: int = 50,
    ):
        self.time_from = time_from
        self.time_to = time_to
        self.source = source
        self.asset_id = asset_id
        self.hostname = hostname
        self.severity = severity
        self.event_type = event_type
        self.event_category = event_category
        self.username = username
        self.source_ip = source_ip
        self.destination_ip = destination_ip
        self.action = action
        self.outcome = outcome
        self.quality_status = quality_status
        self.search = search
        self.page = page
        self.page_size = page_size


class EventItem:
    """حدث واحد مُحوَّل."""

    def __init__(
        self,
        event_id: str,
        timestamp: datetime,
        source: str,
        source_type: str | None,
        asset_id: str | None,
        hostname: str | None,
        event_type: str,
        event_category: str | None,
        action: str | None,
        severity: str,
        outcome: str | None,
        username: str | None,
        source_ip: str | None,
        destination_ip: str | None,
        destination_port: int | None,
        message: str | None,
        quality_status: str | None,
        raw_event: dict[str, Any] | None = None,
        log_source_id: str | None = None,
        parser: str | None = None,
    ):
        self.event_id = event_id
        self.timestamp = timestamp
        self.source = source
        self.source_type = source_type
        self.asset_id = asset_id
        self.hostname = hostname
        self.event_type = event_type
        self.event_category = event_category
        self.action = action
        self.severity = severity
        self.outcome = outcome
        self.username = username
        self.source_ip = source_ip
        self.destination_ip = destination_ip
        self.destination_port = destination_port
        self.message = message
        self.quality_status = quality_status
        self.raw_event = raw_event
        self.log_source_id = log_source_id
        self.parser = parser

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "source": self.source,
            "source_type": self.source_type,
            "asset_id": self.asset_id,
            "hostname": self.hostname,
            "event_type": self.event_type,
            "event_category": self.event_category,
            "action": self.action,
            "severity": self.severity,
            "outcome": self.outcome,
            "username": self.username,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "destination_port": self.destination_port,
            "message": self.message,
            "quality_status": self.quality_status,
            "raw_event": self.raw_event,
            "log_source_id": self.log_source_id,
            "parser": self.parser,
        }


class EventListResponse:
    """استجابة قائمة الأحداث."""

    def __init__(self, items: list[EventItem], total: int, page: int, page_size: int):
        self.items = items
        self.total = total
        self.page = page
        self.page_size = page_size
        self.has_next = (page * page_size) < total

    def to_dict(self) -> dict[str, Any]:
        return {
            "items": [e.to_dict() for e in self.items],
            "total": self.total,
            "page": self.page,
            "page_size": self.page_size,
            "has_next": self.has_next,
        }
