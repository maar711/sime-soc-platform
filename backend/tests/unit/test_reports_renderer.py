"""اختبارات محرك التقارير — PDF وPowerPoint وCSV والعقود."""

from __future__ import annotations

import io
import re
import zipfile
from typing import Any

import pytest

from app.modules.reports.pdf_renderer import render_report_pdf
from app.modules.reports.pptx_renderer import render_report_pptx
from app.modules.reports.service import (
    UNIFIED_RECORD_FIELDS,
    record_schema_service,
    render_report_csv,
    report_catalog_service,
)
from app.modules.reports.xlsx_renderer import render_report_xlsx


def _records(count: int = 20) -> list[dict[str, Any]]:
    return [
        {
            "event_id": f"evt-{index:04d}",
            "timestamp": f"2026-11-{10 + index % 18:02d}T12:{index % 60:02d}:00+00:00",
            "ingested_at": "2026-11-30T12:00:01+00:00",
            "source_type": "windows",
            "source_name": "Security",
            "hostname": f"WIN-{index % 5:02d}",
            "asset_id": None,
            "username": "admin",
            "source_ip": f"10.0.0.{index % 20 + 1}",
            "destination_ip": "10.0.0.50",
            "event_category": "authentication",
            "event_action": "logon_failure",
            "event_outcome": "failure",
            "severity": 12,
            "severity_label": "high",
            "rule_id": "100070",
            "quality_status": "complete",
            "message": "فشل تسجيل دخول متكرر — اختبار تقرير",
            "raw_ref": f"raw-{index}",
        }
        for index in range(count)
    ]


def _alerts(count: int = 7) -> list[dict[str, Any]]:
    return [
        {
            "alert_id": f"alt-{index:03d}",
            "title": "محاولات دخول فاشلة متكررة",
            "severity": "critical" if index % 3 == 0 else "medium",
            "risk_score": 90 - index,
            "status": "new",
            "occurrence_count": 5,
            "first_seen": "2026-11-30T12:00:00+00:00",
        }
        for index in range(count)
    ]


def _analysis() -> dict[str, Any]:
    return {
        "totals": {"events": 3071, "alerts": 7, "hosts": 12, "source_ips": 13, "rules": 2},
        "by_source": [
            {"key": "windows", "count": 2986},
            {"key": "application", "count": 37},
            {"key": "network_device", "count": 23},
        ],
        "by_severity": [
            {"key": "low", "count": 3012},
            {"key": "medium", "count": 22},
            {"key": "high", "count": 2},
        ],
        "by_quality": [{"key": "complete", "count": 3060}, {"key": "partial", "count": 11}],
        "top_hosts": [{"key": "WIN-01", "count": 1200}, {"key": "WIN-02", "count": 900}],
        "top_source_ips": [{"key": "10.0.0.5", "count": 800}],
        "top_rules": [{"key": "100070", "count": 12}],
        "alerts_by_severity": [{"key": "critical", "count": 2}, {"key": "medium", "count": 5}],
        "alerts_by_status": [{"key": "new", "count": 7}],
        "periods": [
            {
                "period": f"2026-11-{day:02d}",
                "events": 100 + day,
                "alerts": day % 3,
                "by_source": {"windows": 100 + day},
                "by_severity": {"low": 100 + day},
            }
            for day in range(10, 31)
        ],
        "handoff": [
            {
                "consumer": "project_2",
                "name": "p2-pull",
                "channel": "pull_ndjson",
                "format": "core",
                "is_active": True,
                "last_status": "pending",
                "last_delivery_at": None,
            }
        ],
        "mitre": {
            "tactics": [{"key": "Credential Access", "count": 12}],
            "techniques": [{"key": "T1110 / Brute Force", "count": 12}],
            "indicator_count": 3,
        },
        "forensics": {
            "files": [{"key": "a.exe", "count": 4}],
            "processes": [{"key": "powershell.exe", "count": 3}],
            "hashes": [{"key": "abc", "count": 2}],
            "average_latency_seconds": 1.2,
            "max_latency_seconds": 3.4,
            "sampled_events": 20,
        },
    }


def _sample(report_type: str = "detailed") -> dict[str, Any]:
    if report_type == "p2":
        records = [
            {
                "event_id": "evt-0001",
                "@timestamp": "2026-11-30T12:00:00+00:00",
                "source": {"ip": "10.0.0.5"},
                "destination": {"ip": "10.0.0.50"},
                "host": {"name": "WIN-01"},
                "event": {"severity": 12},
                "rule": {"id": "100070", "name": "Brute Force"},
                "mitre": {
                    "tactics": ["Credential Access"],
                    "techniques": [{"id": "T1110", "name": "Brute Force"}],
                },
                "message": "محاولات دخول فاشلة",
            }
        ]
    elif report_type == "p3":
        records = [
            {
                "event_id": "evt-0001",
                "@timestamp": "2026-11-30T12:00:00+00:00",
                "host": {"name": "WIN-01", "ip": "10.0.0.5"},
                "file": {"name": "a.exe", "path": "C:\\a.exe", "hash": {"sha256": "abc123"}},
                "process": {"name": "powershell.exe", "command_line": "powershell -enc ..."},
                "_forensic_timeline": {"latency_seconds": 1.2},
                "message": "تنفيذ مشبوه",
            }
        ]
    else:
        records = _records()
    return {
        "schema": "sime-report.v2",
        "report_type": report_type,
        "title": "التقرير التفصيلي المفهرس",
        "short_title": "تفصيلي",
        "export_id": "export-test-001",
        "generated_at": "2026-11-30T12:00:00+00:00",
        "time_range": {
            "from": "2026-11-01T00:00:00+00:00",
            "to": "2026-11-30T23:59:59+00:00",
            "duration_hours": 720,
        },
        "granularity": {"id": "day", "label": "يومي"},
        "index": [
            {"no": number, "title": f"قسم التقرير {number}"} for number in range(1, 13)
        ],
        "analysis": _analysis(),
        "records": records,
        "alerts": _alerts(),
        "record_form": UNIFIED_RECORD_FIELDS,
        "truncated": {"events": False, "alerts": False},
        "notes": [],
    }


def test_report_catalog_and_schema_contract() -> None:
    catalog = report_catalog_service()
    assert {report["id"] for report in catalog["reports"]} >= {"summary", "detailed", "p2", "p3", "backup"}
    assert len(catalog["unified_record_form"]) >= 19
    assert "xlsx" in catalog["formats"]
    assert "xlsx" in next(report for report in catalog["reports"] if report["id"] == "detailed")["formats"]
    schema = record_schema_service()
    assert "unified" in schema and "p2" in schema and "p3" in schema


def test_pdf_report_is_structured_and_embeds_fonts() -> None:
    pdf = render_report_pdf(_sample())
    assert pdf.startswith(b"%PDF")
    assert len(pdf) > 20_000
    assert pdf.count(b"/Type /Page") >= 5
    assert b"FontFile2" in pdf


def test_pptx_report_has_slides_charts_and_rtl() -> None:
    content = render_report_pptx(_sample())
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        names = archive.namelist()
        slides = [name for name in names if re.match(r"ppt/slides/slide\d+\.xml$", name)]
        charts = [name for name in names if name.startswith("ppt/charts/chart")]
        assert len(slides) >= 12
        assert charts
        first = archive.read("ppt/slides/slide1.xml").decode("utf-8")
        assert 'rtl="1"' in first


def test_xlsx_report_has_sheets_charts_and_rtl() -> None:
    content = render_report_xlsx(_sample())
    assert content.startswith(b"PK")
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        names = archive.namelist()
        workbook = archive.read("xl/workbook.xml").decode("utf-8")
        charts = [name for name in names if name.startswith("xl/charts/chart")]
        assert workbook.count("<sheet ") >= 9
        assert len(charts) >= 6
        assert archive.read("xl/styles.xml").decode("utf-8")


@pytest.mark.parametrize("report_type", ["p2", "p3"])
def test_specialized_reports_render(report_type: str) -> None:
    data = _sample(report_type)
    pdf = render_report_pdf(data)
    assert pdf.startswith(b"%PDF")
    content = render_report_pptx(data)
    assert content.startswith(b"PK")
    workbook = render_report_xlsx(data)
    assert workbook.startswith(b"PK")


def test_csv_report_has_unified_headers() -> None:
    content = render_report_csv(_sample())
    header = content.splitlines()[0]
    assert "event_id" in header
    assert "timestamp" in header
    assert "quality_status" in header
