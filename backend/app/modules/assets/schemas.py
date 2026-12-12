"""مخطوطات الأصول."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator


class AssetListItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    asset_type: str
    criticality: int
    environment: str
    status: str
    display_name: str | None = None
    created_at: datetime
    fqdn: str | None = None
    subtype: str | None = None
    site: str | None = None
    rack: str | None = None
    room: str | None = None
    network_zone: str | None = None
    vlan: int | None = None
    network_segment: str | None = None
    ip_addresses: list[str] = Field(default_factory=list)
    mac_addresses: list[str] = Field(default_factory=list)
    hostnames: list[str] = Field(default_factory=list)

    @field_validator("network_segment", mode="before")
    @classmethod
    def _coerce_network_segment(cls, value: object) -> str | None:
        return None if value is None else str(value)


class AssetListResponse(BaseModel):
    items: list[AssetListItem]
    total: int


class AssetCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=128)
    display_name: str | None = Field(default=None, max_length=255)
    fqdn: str | None = Field(default=None, max_length=255)
    asset_type: str = "unknown"
    subtype: str | None = Field(default=None, max_length=64)
    criticality: int = Field(default=3, ge=1, le=5)
    exposure: str = "internal"
    environment: str = "production"
    status: str = "unknown"
    owner_name: str | None = Field(default=None, max_length=128)
    owner_email: str | None = Field(default=None, max_length=254)
    department: str | None = Field(default=None, max_length=128)
    business_unit: str | None = Field(default=None, max_length=128)
    site: str | None = Field(default=None, max_length=64)
    rack: str | None = Field(default=None, max_length=32)
    room: str | None = Field(default=None, max_length=64)
    network_zone: str | None = Field(default=None, max_length=32)
    vlan: int | None = Field(default=None, ge=1, le=4094)
    network_segment: str | None = Field(default=None, max_length=64)
    tags: list[str] = Field(default_factory=list)
    ip_addresses: list[str] = Field(default_factory=list, max_length=64)
    mac_addresses: list[str] = Field(default_factory=list, max_length=64)
    hostnames: list[str] = Field(default_factory=list, max_length=64)


class AssetUpdate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    display_name: str | None = Field(default=None, max_length=255)
    fqdn: str | None = Field(default=None, max_length=255)
    asset_type: str | None = None
    subtype: str | None = Field(default=None, max_length=64)
    criticality: int | None = Field(default=None, ge=1, le=5)
    exposure: str | None = None
    environment: str | None = None
    status: str | None = None
    owner_name: str | None = Field(default=None, max_length=128)
    owner_email: str | None = Field(default=None, max_length=254)
    department: str | None = Field(default=None, max_length=128)
    business_unit: str | None = Field(default=None, max_length=128)
    site: str | None = Field(default=None, max_length=64)
    rack: str | None = Field(default=None, max_length=32)
    room: str | None = Field(default=None, max_length=64)
    network_zone: str | None = Field(default=None, max_length=32)
    vlan: int | None = Field(default=None, ge=1, le=4094)
    network_segment: str | None = Field(default=None, max_length=64)
    tags: list[str] | None = None
    ip_addresses: list[str] | None = Field(default=None, max_length=64)
    mac_addresses: list[str] | None = Field(default=None, max_length=64)
    hostnames: list[str] | None = Field(default=None, max_length=64)

class AssetTimelineItem(BaseModel):
    kind: str
    item_id: str
    timestamp: datetime
    title: str
    severity: str | None = None
    summary: str | None = None


class AssetTimelineResponse(BaseModel):
    asset_id: UUID
    items: list[AssetTimelineItem]
    total: int


class AssetRiskResponse(BaseModel):
    asset_id: UUID
    open_alerts: int
    risk_score: int
    level: str
    by_severity: dict[str, int]


class AssetImportRequest(BaseModel):
    """استيراد أصول — حدود صريحة للنوع والحجم قبل أي تحليل.

    `content` يُقيَّد بـ2 MiB: الملفات الأكبر تُرفض بـ422 لا تُقرأ كاملة في
    الذاكرة. و`format` نوع محدّد لا نصّ حر، فلا يصل إلى المُحلِّل صيغة
    غير معروفة.
    """

    items: list[AssetCreate] | None = Field(default=None, max_length=5000)
    format: Literal["json", "csv"] = "json"
    content: str | None = Field(default=None, max_length=2_000_000)
    dry_run: bool = False


class AssetImportResult(BaseModel):
    total: int
    created: int
    duplicates: int
    failed: int
    dry_run: bool
    errors: list[dict[str, Any]]
