"""Pydantic models for the active LAN discovery endpoint."""

from __future__ import annotations

import ipaddress

from pydantic import BaseModel, ConfigDict, Field, field_validator


class DiscoveryScanRequest(BaseModel):
    """One bounded sweep of an IPv4 range."""

    model_config = ConfigDict(str_strip_whitespace=True)

    cidr: str | None = Field(
        default=None,
        max_length=64,
        description="النطاق بصيغة CIDR، مثل 192.168.200.0/23. الافتراضي من SIME_SCAN_CIDR.",
    )
    ports: list[int] | None = Field(
        default=None,
        max_length=64,
        description="منافذ مخصّصة؛ الافتراضي منافذ الإدارة والجمع المعروفة.",
    )
    timeout_sec: float = Field(default=0.6, ge=0.1, le=5.0)
    concurrency: int = Field(default=256, ge=1, le=1024)
    include_icmp: bool = Field(
        default=False,
        description="فحص ping أيضاً لالتقاط الأجهزة التي لا تفتح منافذ TCP.",
    )
    resolve_names: bool = Field(default=True)
    max_hosts: int = Field(default=1024, ge=1, le=4096)
    max_duration_sec: float = Field(default=120.0, ge=5.0, le=600.0)
    syslog_ip: str | None = Field(
        default=None,
        max_length=64,
        description="عنوان المنصة الذي ترسل إليه الأجهزة السجلات؛ يُكتشف تلقائياً إن تُرك فارغاً.",
    )

    @field_validator("cidr")
    @classmethod
    def validate_cidr(cls, value: str | None) -> str | None:
        if value is None:
            return value
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise ValueError("cidr must be a valid IPv4 CIDR") from exc
        if network.version != 4:
            raise ValueError("only IPv4 ranges are supported")
        if network.prefixlen < 16:
            raise ValueError("refusing to scan a range wider than /16")
        return str(network)

    @field_validator("ports")
    @classmethod
    def validate_ports(cls, value: list[int] | None) -> list[int] | None:
        if value is None:
            return value
        for port in value:
            if not 1 <= port <= 65535:
                raise ValueError(f"invalid port: {port}")
        return list(dict.fromkeys(value))


class DiscoveredHostOut(BaseModel):
    ip: str
    hostname: str | None
    open_ports: list[int]
    services: dict[str, str]
    device_type: str
    source_type: str
    collection_method: str
    collector_port: int | None
    collector_protocol: str
    collector_type: str
    notes: list[str]


class PlatformSyslogOut(BaseModel):
    host: str | None
    udp_port: int
    tcp_port: int
    tls_port: int
    instruction: str


class DiscoveryScanResult(BaseModel):
    cidr: str
    scanned_hosts: int
    discovered: int
    open_ports_total: int
    duration_ms: int
    truncated: bool
    platform_syslog: PlatformSyslogOut
    hosts: list[DiscoveredHostOut]
