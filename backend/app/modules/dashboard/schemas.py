"""مخطوطات لوحة المراقبة — Phase 15."""
from __future__ import annotations

from datetime import datetime
from typing import Any


class VolumeDataPoint:
    def __init__(self, timestamp: str, count: int):
        self.timestamp = timestamp
        self.count = count

    def to_dict(self) -> dict[str, Any]:
        return {"timestamp": self.timestamp, "count": self.count}


class SeverityBucket:
    def __init__(self, severity: str, count: int):
        self.severity = severity
        self.count = count

    def to_dict(self) -> dict[str, Any]:
        return {"severity": self.severity, "count": self.count}


class SourceBucket:
    def __init__(self, source: str, count: int):
        self.source = source
        self.count = count

    def to_dict(self) -> dict[str, Any]:
        return {"source": self.source, "count": self.count}


class AssetStatusSummary:
    def __init__(
        self,
        total: int = 0,
        active: int = 0,
        inactive: int = 0,
        unknown: int = 0,
    ):
        self.total = total
        self.active = active
        self.inactive = inactive
        self.unknown = unknown

    def to_dict(self) -> dict[str, Any]:
        return {
            "total": self.total,
            "active": self.active,
            "inactive": self.inactive,
            "unknown": self.unknown,
        }


class LogSourceHealthSummary:
    def __init__(
        self,
        total: int = 0,
        active: int = 0,
        inactive: int = 0,
        unverified: int = 0,
        failed: int = 0,
    ):
        self.total = total
        self.active = active
        self.inactive = inactive
        self.unverified = unverified
        self.failed = failed

    def to_dict(self) -> dict[str, Any]:
        return {
            "total": self.total,
            "active": self.active,
            "inactive": self.inactive,
            "unverified": self.unverified,
            "failed": self.failed,
        }


class AlertSummary:
    def __init__(
        self,
        total: int = 0,
        new: int = 0,
        acknowledged: int = 0,
        in_progress: int = 0,
        closed: int = 0,
        false_positive: int = 0,
    ):
        self.total = total
        self.new = new
        self.acknowledged = acknowledged
        self.in_progress = in_progress
        self.closed = closed
        self.false_positive = false_positive

    def to_dict(self) -> dict[str, Any]:
        return {
            "total": self.total,
            "new": self.new,
            "acknowledged": self.acknowledged,
            "in_progress": self.in_progress,
            "closed": self.closed,
            "false_positive": self.false_positive,
        }


class DataQualitySummary:
    def __init__(self, total_dlq: int = 0, pending: int = 0, resolved: int = 0):
        self.total_dlq = total_dlq
        self.pending = pending
        self.resolved = resolved

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_dlq": self.total_dlq,
            "pending": self.pending,
            "resolved": self.resolved,
        }


class RecentAlertItem:
    def __init__(
        self,
        alert_id: str,
        title: str,
        severity: str,
        status: str,
        risk_score: int,
        first_seen: datetime,
        asset_name: str | None = None,
    ):
        self.alert_id = alert_id
        self.title = title
        self.severity = severity
        self.status = status
        self.risk_score = risk_score
        self.first_seen = first_seen
        self.asset_name = asset_name

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "title": self.title,
            "severity": self.severity,
            "status": self.status,
            "risk_score": self.risk_score,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "asset_name": self.asset_name,
        }


class DashboardResponse:
    def __init__(
        self,
        event_volume: list,
        events_by_severity: list,
        events_by_source: list,
        asset_status: AssetStatusSummary,
        log_source_health: LogSourceHealthSummary,
        alert_summary: AlertSummary,
        recent_alerts: list,
        recent_events: list,
        failed_auth_events: list,
        data_quality: DataQualitySummary,
        es_available: bool,
        topology: dict[str, Any] | None = None,
        pipeline: dict[str, Any] | None = None,
        activity: list[dict[str, Any]] | None = None,
    ):
        self.event_volume = event_volume
        self.events_by_severity = events_by_severity
        self.events_by_source = events_by_source
        self.asset_status = asset_status
        self.log_source_health = log_source_health
        self.alert_summary = alert_summary
        self.recent_alerts = recent_alerts
        self.recent_events = recent_events
        self.failed_auth_events = failed_auth_events
        self.data_quality = data_quality
        self.es_available = es_available
        self.topology = topology or {"nodes": [], "edges": [], "total_events": 0}
        self.pipeline = pipeline or {"stages": []}
        self.activity = activity or []

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_volume": [e.to_dict() for e in self.event_volume],
            "events_by_severity": [e.to_dict() for e in self.events_by_severity],
            "events_by_source": [e.to_dict() for e in self.events_by_source],
            "asset_status": self.asset_status.to_dict(),
            "log_source_health": self.log_source_health.to_dict(),
            "alert_summary": self.alert_summary.to_dict(),
            "recent_alerts": [e.to_dict() for e in self.recent_alerts],
            "recent_events": self.recent_events,
            "failed_auth_events": self.failed_auth_events,
            "data_quality": self.data_quality.to_dict(),
            "es_available": self.es_available,
            "topology": self.topology,
            "pipeline": self.pipeline,
            "activity": self.activity,
        }
