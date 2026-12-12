"""Active LAN discovery endpoints.

These endpoints answer "what is on my network and where do I point it?" — the
step that must happen before a network device or a server can be configured as
a log source. Collection itself remains push-based: the discovered host is told
to send syslog to the platform, or to run the SIME agent.
"""

from __future__ import annotations

import asyncio
import ipaddress
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status

from app.core.constants import Permission
from app.core.dependencies import require_permission
from app.modules.discovery import scanner
from app.modules.discovery.schemas import (
    DiscoveryScanRequest,
    DiscoveryScanResult,
)

router = APIRouter(prefix="/discovery", tags=["Network Discovery"])

_read = require_permission(Permission.SOURCES_READ)
_write = require_permission(Permission.SOURCES_WRITE)


@router.get(
    "/local",
    name="discovery_local",
    summary="النطاق الافتراضي وعنوان استقبال السجلات",
    dependencies=[Depends(_read)],
)
async def discovery_local() -> dict[str, Any]:
    """Return the default CIDR to scan and this platform's syslog endpoint."""
    cidr = scanner.default_cidr()
    try:
        first_host = str(next(iter(ipaddress.ip_network(cidr, strict=False).hosts())))
    except (ValueError, StopIteration):
        first_host = "8.8.8.8"
    return {
        "default_cidr": cidr,
        "syslog_host": scanner.detect_local_ip(first_host),
        "ports": {
            "udp": 514,
            "tcp": 601,
            "tls": 6514,
        },
        "hint": (
            "network_device/firewall يجب أن يرسل syslog إلى المنصة (push)، "
            "ولا يُتصل به على 514/601 لأنه هو المُرسِل لا المُستقبِل."
        ),
    }


@router.post(
    "/scan",
    response_model=DiscoveryScanResult,
    name="discovery_scan",
    summary="فحص نطاق على LAN واكتشاف الأجهزة والمنافذ المفتوحة",
    responses={504: {"description": "انتهت مهلة الفحص"}},
    dependencies=[Depends(_write)],
)
async def discovery_scan(payload: DiscoveryScanRequest) -> DiscoveryScanResult:
    """Sweep an IPv4 CIDR and classify every responsive host."""
    cidr = payload.cidr or scanner.default_cidr()
    try:
        network = ipaddress.ip_network(cidr, strict=False)
        first_host = str(next(iter(network.hosts())))
    except (ValueError, StopIteration) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"نطاق غير صالح: {cidr}",
        ) from exc

    syslog_ip = payload.syslog_ip or scanner.detect_local_ip(first_host)
    try:
        report = await asyncio.wait_for(
            scanner.scan_network(
                str(network),
                ports=payload.ports,
                timeout=payload.timeout_sec,
                concurrency=payload.concurrency,
                include_icmp=payload.include_icmp,
                resolve_names=payload.resolve_names,
                max_hosts=payload.max_hosts,
                syslog_ip=syslog_ip,
            ),
            timeout=payload.max_duration_sec,
        )
    except TimeoutError as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="انتهت مهلة الفحص — قلّل حجم النطاق أو ارفع concurrency.",
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    return DiscoveryScanResult.model_validate(report.as_dict())
