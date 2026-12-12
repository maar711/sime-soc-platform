"""مُصدِّر PowerPoint احترافي لتقارير SIME.

يعرض الشرائح بهوية SOC داكنة، مع رسوم PowerPoint أصلية قابلة للتحرير،
بطاقات KPI، فهرس، ملخص، تحليل زمني، تنبيهات، نموذج السجل الموحّد،
التسليم للمشاريع 1 و2 و3، وشرائح تفصيلية.
"""

from __future__ import annotations

import io
from typing import Any

from pptx import Presentation
from pptx.chart.data import CategoryChartData
from pptx.dml.color import RGBColor
from pptx.enum.chart import XL_CHART_TYPE, XL_LEGEND_POSITION
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Inches, Pt

# Tahoma متوفر على Windows/Office ويغطي العربية بوضوح داخل الجداول،
# بخلاف الخطوط التزيينية غير المثبّتة على جهاز المستقبِل.
FONT_NAME = "Tahoma"

DEEP = RGBColor(0x07, 0x0D, 0x16)
INK = RGBColor(0x0B, 0x16, 0x22)
SURFACE = RGBColor(0x11, 0x1E, 0x2E)
SURFACE2 = RGBColor(0x1A, 0x27, 0x38)
LIGHT_CARD = RGBColor(0xF4, 0xF7, 0xFB)
LIGHT_BORDER = RGBColor(0xD7, 0xE1, 0xEC)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
TABLE_HEADER = RGBColor(0x0B, 0x3B, 0x4A)
TABLE_TEXT = RGBColor(0x13, 0x3D, 0x5A)
TABLE_NUMBER = RGBColor(0x06, 0x6C, 0x86)
TABLE_ROW_A = RGBColor(0xF7, 0xFB, 0xFF)
TABLE_ROW_B = RGBColor(0xE8, 0xF2, 0xFA)
TEXT = RGBColor(0xFF, 0xFF, 0xFF)
MUTED = RGBColor(0x8A, 0x99, 0xAD)
ACCENT = RGBColor(0x00, 0xE5, 0xFF)
ACCENT2 = RGBColor(0xFF, 0x2B, 0xD6)
NEON = RGBColor(0x14, 0xF1, 0x95)
CRITICAL = RGBColor(0xFF, 0x4D, 0x6D)
HIGH = RGBColor(0xFF, 0x8A, 0x3D)
MEDIUM = RGBColor(0xFF, 0xD1, 0x66)
LOW = RGBColor(0x3E, 0xF2, 0xA4)
INFO = RGBColor(0x6D, 0x8B, 0xFF)

# ألوان نصّية داكنة للجداول الفاتحة — ألوان الخطورة الساطعة أعلاه تُستخدم
# في الرسوم على الخلفية الداكنة فقط، ولا تُقرأ على خلفية بيضاء.
SEVERITY_TEXT = {
    "critical": RGBColor(0xB0, 0x1B, 0x2E),
    "high": RGBColor(0xA8, 0x46, 0x00),
    "medium": RGBColor(0x7A, 0x5A, 0x00),
    "low": RGBColor(0x0A, 0x6B, 0x3A),
    "info": RGBColor(0x1E, 0x3A, 0x8A),
    "informational": RGBColor(0x1E, 0x3A, 0x8A),
    "warning": RGBColor(0x7A, 0x5A, 0x00),
    "error": RGBColor(0xB0, 0x1B, 0x2E),
    "حرج": RGBColor(0xB0, 0x1B, 0x2E),
    "مرتفع": RGBColor(0xA8, 0x46, 0x00),
    "متوسط": RGBColor(0x7A, 0x5A, 0x00),
    "منخفض": RGBColor(0x0A, 0x6B, 0x3A),
    "معلوماتي": RGBColor(0x1E, 0x3A, 0x8A),
}

SEVERITY_FILL = {
    "critical": RGBColor(0xFD, 0xEC, 0xEF),
    "high": RGBColor(0xFF, 0xF1, 0xE5),
    "medium": RGBColor(0xFF, 0xF8, 0xE1),
    "low": RGBColor(0xE8, 0xF7, 0xF0),
    "info": RGBColor(0xEA, 0xF0, 0xFF),
    "informational": RGBColor(0xEA, 0xF0, 0xFF),
    "warning": RGBColor(0xFF, 0xF8, 0xE1),
    "error": RGBColor(0xFD, 0xEC, 0xEF),
    "حرج": RGBColor(0xFD, 0xEC, 0xEF),
    "مرتفع": RGBColor(0xFF, 0xF1, 0xE5),
    "متوسط": RGBColor(0xFF, 0xF8, 0xE1),
    "منخفض": RGBColor(0xE8, 0xF7, 0xF0),
    "معلوماتي": RGBColor(0xEA, 0xF0, 0xFF),
}

SEVERITY_COLORS = {
    "critical": CRITICAL,
    "high": HIGH,
    "medium": MEDIUM,
    "low": LOW,
    "info": INFO,
    "informational": INFO,
    "warning": MEDIUM,
    "error": CRITICAL,
}


def _severity_color(value: Any) -> RGBColor:
    return SEVERITY_COLORS.get(str(value).strip().lower(), MUTED)


def _severity_text_color(value: Any) -> RGBColor:
    return SEVERITY_TEXT.get(str(value).strip().lower(), INK)


def _severity_fill_color(value: Any) -> RGBColor:
    return SEVERITY_FILL.get(str(value).strip().lower(), TABLE_ROW_A)


def _short(value: Any, limit: int = 60) -> str:
    text = "" if value is None else str(value)
    return text if len(text) <= limit else f"{text[: limit - 1]}…"


def _dt(value: Any) -> str:
    text = "" if value is None else str(value)
    if "T" in text:
        text = text.replace("T", " ", 1)
    return text[:16]


def _num(value: Any) -> str:
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return "0"


def _rtl(paragraph: Any) -> None:
    paragraph._p.get_or_add_pPr().set("rtl", "1")


def _apply_font(run: Any, *, size: int | None = None, bold: bool | None = None, color: RGBColor | None = None) -> None:
    """يضبط الخط اللاتيني والنص المركّب (العربي) معاً على مستوى التشغيل."""
    run.font.name = FONT_NAME
    if size is not None:
        run.font.size = Pt(size)
    if bold is not None:
        run.font.bold = bold
    if color is not None:
        run.font.color.rgb = color
    r_pr = run._r.get_or_add_rPr()
    for tag in ("a:latin", "a:cs", "a:ea"):
        node = r_pr.find(qn(tag))
        if node is None:
            node = r_pr.makeelement(qn(tag), {})
            r_pr.append(node)
        node.set("typeface", FONT_NAME)


def _set_background(slide: Any) -> None:
    fill = slide.background.fill
    fill.solid()
    fill.fore_color.rgb = DEEP


def _add_text(
    slide: Any,
    left: float,
    top: float,
    width: float,
    height: float,
    value: str,
    size: int = 12,
    color: RGBColor = TEXT,
    bold: bool = False,
    align: Any = PP_ALIGN.RIGHT,
    line_spacing: float = 1.0,
) -> Any:
    box = slide.shapes.add_textbox(Inches(left), Inches(top), Inches(width), Inches(height))
    frame = box.text_frame
    frame.clear()
    frame.word_wrap = True
    frame.vertical_anchor = MSO_ANCHOR.TOP
    for index, line in enumerate(str(value or "").split("\n")):
        paragraph = frame.paragraphs[0] if index == 0 else frame.add_paragraph()
        paragraph.alignment = align
        paragraph.line_spacing = line_spacing
        _rtl(paragraph)
        run = paragraph.add_run()
        run.text = line
        _apply_font(run, size=size, bold=bold, color=color)
    return box


def _add_card(
    slide: Any,
    left: float,
    top: float,
    width: float,
    height: float,
    fill: RGBColor = SURFACE,
    line: RGBColor | None = None,
    radius: bool = True,
) -> Any:
    shape_type = MSO_SHAPE.ROUNDED_RECTANGLE if radius else MSO_SHAPE.RECTANGLE
    shape = slide.shapes.add_shape(
        shape_type, Inches(left), Inches(top), Inches(width), Inches(height)
    )
    shape.fill.solid()
    shape.fill.fore_color.rgb = fill
    if line is None:
        shape.line.fill.background()
    else:
        shape.line.color.rgb = line
    shape.shadow.inherit = False
    return shape


def _add_header(slide: Any, title: str, subtitle: str = "", kicker: str = "SIME · SOC PLATFORM") -> None:
    _set_background(slide)
    accent = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, Inches(13.333), Inches(0.08))
    accent.fill.solid()
    accent.fill.fore_color.rgb = ACCENT
    accent.line.fill.background()
    magenta = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, Inches(4.2), Inches(0.08))
    magenta.fill.solid()
    magenta.fill.fore_color.rgb = ACCENT2
    magenta.line.fill.background()
    _add_text(slide, 0.6, 0.28, 12.1, 0.28, kicker, 9, ACCENT, True)
    _add_text(slide, 0.6, 0.55, 12.1, 0.55, title, 23, TEXT, True)
    if subtitle:
        _add_text(slide, 0.6, 1.12, 12.1, 0.38, subtitle, 10.5, MUTED)
    line = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.6), Inches(1.55), Inches(12.1), Inches(0.015))
    line.fill.solid()
    line.fill.fore_color.rgb = SURFACE2
    line.line.fill.background()


def _add_footer(slide: Any, page: int, data: dict[str, Any]) -> None:
    _add_text(slide, 0.6, 7.12, 8.8, 0.24, "SIME · تقرير موحّد · سري", 7.5, MUTED)
    _add_text(slide, 11.5, 7.12, 1.2, 0.24, f"{page:02d}", 8, ACCENT, True, PP_ALIGN.LEFT)
    _add_text(slide, 9.9, 7.12, 1.5, 0.24, str(data.get("short_title", "تقرير")), 7.5, MUTED, False, PP_ALIGN.LEFT)


def _slide_title(prs: Any, title: str, subtitle: str = "", page: int = 1, data: dict[str, Any] | None = None) -> Any:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    _add_header(slide, title, subtitle)
    _add_footer(slide, page, data or {})
    return slide


def _set_paragraph_style(paragraph: Any, size: int = 9, color: RGBColor = INK, bold: bool = False, align: Any = PP_ALIGN.RIGHT) -> None:
    paragraph.alignment = align
    _rtl(paragraph)
    for run in paragraph.runs:
        _apply_font(run, size=size, bold=bold, color=color)


def _is_number(value: Any) -> bool:
    if isinstance(value, (int, float)):
        return True
    text = str(value if value is not None else "").replace(",", "").replace("%", "").strip()
    return bool(text) and text.replace(".", "", 1).isdigit()


def _add_table(
    slide: Any,
    headers: list[str],
    rows: list[list[Any]],
    *,
    left: float = 0.6,
    top: float = 1.8,
    width: float = 12.1,
    row_height: float = 0.36,
    font_size: int = 9,
    header_fill: RGBColor = TABLE_HEADER,
    header_color: RGBColor = TEXT,
    body_fill_a: RGBColor = TABLE_ROW_A,
    body_fill_b: RGBColor = TABLE_ROW_B,
    column_widths: list[float] | None = None,
    severity_column: int | None = None,
) -> Any:
    rows = rows or [["لا توجد بيانات"] + [""] * (len(headers) - 1)]
    shape = slide.shapes.add_table(
        len(rows) + 1,
        len(headers),
        Inches(left),
        Inches(top),
        Inches(width),
        Inches(0.42 + row_height * len(rows)),
    )
    table = shape.table
    if column_widths:
        for index, fraction in enumerate(column_widths):
            table.columns[index].width = Inches(width * fraction)
    if severity_column is None:
        severity_column = next(
            (
                index
                for index, header in enumerate(headers)
                if header.strip().lower() in {"الخطورة", "خطورة", "severity"}
            ),
            -1,
        )
    body_size = max(font_size - 1, 8)
    for index, header in enumerate(headers):
        cell = table.cell(0, index)
        cell.fill.solid()
        cell.fill.fore_color.rgb = header_fill
        cell.margin_left = Inches(0.05)
        cell.margin_right = Inches(0.05)
        cell.margin_top = Inches(0.02)
        cell.margin_bottom = Inches(0.02)
        cell.vertical_anchor = MSO_ANCHOR.MIDDLE
        cell.text_frame.word_wrap = True
        paragraph = cell.text_frame.paragraphs[0]
        paragraph.clear()
        run = paragraph.add_run()
        run.text = header
        _set_paragraph_style(paragraph, font_size, header_color, True)
    for row_index, row in enumerate(rows, start=1):
        table.rows[row_index].height = Inches(row_height)
        for column_index, value in enumerate(row):
            cell = table.cell(row_index, column_index)
            cell.fill.solid()
            is_severity = column_index == severity_column
            cell.fill.fore_color.rgb = (
                _severity_fill_color(value)
                if is_severity
                else (body_fill_a if row_index % 2 else body_fill_b)
            )
            cell.margin_left = Inches(0.05)
            cell.margin_right = Inches(0.05)
            cell.margin_top = Inches(0.02)
            cell.margin_bottom = Inches(0.02)
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            cell.text_frame.word_wrap = True
            paragraph = cell.text_frame.paragraphs[0]
            paragraph.clear()
            run = paragraph.add_run()
            run.text = str(value if value is not None else "")
            if is_severity:
                color = _severity_text_color(value)
                bold = True
            elif _is_number(value):
                color = TABLE_NUMBER
                bold = True
            else:
                color = TABLE_TEXT
                bold = False
            _set_paragraph_style(paragraph, body_size, color, bold)
    return shape


def _add_chart_card(slide: Any, left: float, top: float, width: float, height: float, title: str) -> None:
    _add_card(slide, left, top, width, height, LIGHT_CARD, LIGHT_BORDER)
    _add_text(slide, left + 0.15, top + 0.12, width - 0.3, 0.3, title, 10, INK, True)


def _style_chart(chart: Any, title: str = "", legend: bool = False, font_color: RGBColor = INK) -> None:
    chart.font.name = FONT_NAME
    chart.font.size = Pt(9)
    chart.font.color.rgb = font_color
    if title:
        chart.has_title = True
        chart.chart_title.text_frame.text = title
        for paragraph in chart.chart_title.text_frame.paragraphs:
            paragraph.alignment = PP_ALIGN.RIGHT
            _rtl(paragraph)
            for run in paragraph.runs:
                _apply_font(run, size=11, bold=True, color=font_color)
    chart.has_legend = legend
    if legend:
        chart.legend.position = XL_LEGEND_POSITION.BOTTOM
        chart.legend.include_in_layout = False
        chart.legend.font.size = Pt(8)
        chart.legend.font.color.rgb = font_color
    try:
        chart.value_axis.has_major_gridlines = True
        chart.value_axis.major_gridlines.format.line.color.rgb = LIGHT_BORDER
        chart.value_axis.tick_labels.font.size = Pt(8)
        chart.value_axis.tick_labels.font.color.rgb = font_color
        chart.category_axis.tick_labels.font.size = Pt(8)
        chart.category_axis.tick_labels.font.color.rgb = font_color
    except Exception:
        pass


def _chart_data(items: list[dict[str, Any]], label: str = "العدد") -> CategoryChartData:
    data = CategoryChartData()
    values = items or [{"key": "لا توجد بيانات", "count": 0}]
    data.categories = [str(item.get("key", "—")) for item in values]
    data.add_series(label, [int(item.get("count", 0)) for item in values])
    return data


def _add_bar_chart(
    slide: Any,
    items: list[dict[str, Any]],
    title: str,
    *,
    left: float,
    top: float,
    width: float,
    height: float,
    color: RGBColor = ACCENT,
    horizontal: bool = True,
) -> Any:
    _add_chart_card(slide, left, top, width, height, title)
    chart_data = _chart_data(items)
    chart_type = XL_CHART_TYPE.BAR_CLUSTERED if horizontal else XL_CHART_TYPE.COLUMN_CLUSTERED
    chart = slide.shapes.add_chart(
        chart_type,
        Inches(left + 0.12),
        Inches(top + 0.38),
        Inches(width - 0.24),
        Inches(height - 0.5),
        chart_data,
    ).chart
    _style_chart(chart)
    plot = chart.plots[0]
    plot.has_data_labels = True
    plot.data_labels.font.size = Pt(8)
    plot.data_labels.font.color.rgb = INK
    plot.data_labels.number_format = "#,##0"
    plot.data_labels.number_format_is_linked = False
    plot.gap_width = 60
    series = chart.series[0]
    series.format.fill.solid()
    series.format.fill.fore_color.rgb = color
    series.format.line.fill.background()
    return chart


def _add_donut_chart(
    slide: Any,
    items: list[dict[str, Any]],
    title: str,
    *,
    left: float,
    top: float,
    width: float,
    height: float,
) -> Any:
    _add_chart_card(slide, left, top, width, height, title)
    chart_data = _chart_data(items)
    chart = slide.shapes.add_chart(
        XL_CHART_TYPE.DOUGHNUT,
        Inches(left + 0.12),
        Inches(top + 0.38),
        Inches(width - 0.24),
        Inches(height - 0.5),
        chart_data,
    ).chart
    _style_chart(chart, legend=True)
    plot = chart.plots[0]
    plot.has_data_labels = True
    plot.data_labels.show_percentage = True
    plot.data_labels.show_value = False
    plot.data_labels.font.size = Pt(8)
    plot.data_labels.font.bold = True
    plot.data_labels.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
    series = chart.series[0]
    for index, item in enumerate(items or []):
        point = series.points[index]
        point.format.fill.solid()
        point.format.fill.fore_color.rgb = _severity_color(item.get("key"))
        point.format.line.color.rgb = DEEP
    return chart


def _add_line_chart(
    slide: Any,
    periods: list[dict[str, Any]],
    title: str,
    *,
    left: float,
    top: float,
    width: float,
    height: float,
) -> Any:
    _add_chart_card(slide, left, top, width, height, title)
    values = periods[-24:] or [{"period": "—", "events": 0, "alerts": 0}]
    chart_data = CategoryChartData()
    chart_data.categories = [str(item.get("period", "—")) for item in values]
    chart_data.add_series("الأحداث", [int(item.get("events", 0)) for item in values])
    chart_data.add_series("التنبيهات", [int(item.get("alerts", 0)) for item in values])
    chart = slide.shapes.add_chart(
        XL_CHART_TYPE.LINE_MARKERS,
        Inches(left + 0.12),
        Inches(top + 0.38),
        Inches(width - 0.24),
        Inches(height - 0.5),
        chart_data,
    ).chart
    _style_chart(chart, legend=True)
    chart.series[0].format.line.color.rgb = ACCENT
    chart.series[0].format.line.width = Pt(2.5)
    chart.series[1].format.line.color.rgb = ACCENT2
    chart.series[1].format.line.width = Pt(2)
    return chart


def _period_rows(data: dict[str, Any], limit: int = 10) -> list[list[Any]]:
    periods = (data.get("analysis") or {}).get("periods") or []
    active = [bucket for bucket in periods if int(bucket.get("events", 0)) or int(bucket.get("alerts", 0))]
    selected = (active or periods)[-limit:]
    rows = []
    for bucket in selected:
        sources = sorted((bucket.get("by_source") or {}).items(), key=lambda item: -item[1])
        rows.append(
            [
                bucket.get("period", "—"),
                _num(bucket.get("events", 0)),
                _num(bucket.get("alerts", 0)),
                _short(", ".join(f"{key}: {_num(value)}" for key, value in sources[:2]) or "—", 26),
            ]
        )
    return rows


def _alert_rows(data: dict[str, Any], limit: int = 18) -> list[list[Any]]:
    return [
        [
            _short(alert.get("alert_id"), 15),
            _short(alert.get("title"), 34),
            alert.get("severity"),
            _short(alert.get("source_ip") or "—", 16),
            _short(alert.get("asset_host") or "—", 16),
            _dt(alert.get("first_seen")),
        ]
        for alert in (data.get("alerts") or [])[:limit]
    ]


def _has_table_value(value: object) -> bool:
    text = str(value).strip().casefold() if value is not None else ""
    return text not in {"", "—", "-", "none", "null", "n/a", "غير متوفر"}


def _drop_empty_columns(
    headers: list[str], rows: list[list[Any]]
) -> tuple[list[str], list[list[Any]]]:
    if not rows:
        return _drop_empty_columns(headers, rows)
    keep = [
        index
        for index in range(len(headers))
        if any(
            _has_table_value(row[index] if index < len(row) else "")
            for row in rows
        )
    ]
    if not keep:
        keep = [0]
    return (
        [headers[index] for index in keep],
        [[row[index] if index < len(row) else "" for index in keep] for row in rows],
    )


def _record_table(data: dict[str, Any], start: int, chunk: int) -> tuple[list[str], list[list[Any]]]:
    report_type = data.get("report_type")
    records = (data.get("records") or [])[start : start + chunk]
    if report_type == "p2":
        headers = ["الحدث", "الوقت", "المصدر", "الوجهة", "القاعدة", "التكتيك", "الرسالة"]
        rows = []
        for record in records:
            mitre = record.get("mitre") or {}
            rows.append(
                [
                    _short(record.get("event_id"), 13),
                    _dt(record.get("@timestamp")),
                    _short((record.get("source") or {}).get("ip"), 14),
                    _short((record.get("destination") or {}).get("ip"), 14),
                    _short((record.get("rule") or {}).get("name") or (record.get("rule") or {}).get("id"), 24),
                    _short(" | ".join(mitre.get("tactics") or []), 26),
                    _short(record.get("message"), 46),
                ]
            )
        return _drop_empty_columns(headers, rows)
    if report_type == "p3":
        headers = ["الحدث", "الوقت", "الجهاز", "الملف", "SHA256", "العملية", "الرسالة"]
        rows = []
        for record in records:
            file_data = record.get("file") or {}
            process = record.get("process") or {}
            hash_value = ""
            if isinstance(file_data.get("hash"), dict):
                hash_value = file_data["hash"].get("sha256", "")
            rows.append(
                [
                    _short(record.get("event_id"), 13),
                    _dt(record.get("@timestamp")),
                    _short((record.get("host") or {}).get("name"), 14),
                    _short(file_data.get("name"), 20),
                    _short(hash_value, 18),
                    _short(process.get("name"), 16),
                    _short(record.get("message"), 46),
                ]
            )
        return _drop_empty_columns(headers, rows)
    headers = ["الوقت", "المصدر", "المضيف", "IP المصدر", "الخطورة", "القاعدة", "الرسالة"]
    rows = [
        [
            _dt(record.get("timestamp")),
            _short(record.get("source_type"), 11),
            _short(record.get("hostname"), 14),
            _short(record.get("source_ip"), 13),
            _short(record.get("severity_label") or record.get("severity"), 9),
            _short(record.get("rule_id"), 12),
            _short(record.get("message"), 52),
        ]
        for record in records
    ]
    return _drop_empty_columns(headers, rows)


def _posture(data: dict[str, Any]) -> tuple[str, str, RGBColor]:
    """حكم الوضع مبني على تصنيف الخطورة الفعلي لا على أي تنبيه عالٍ.

    «حرج» يعني وجود تنبيهات ``severity=critical`` فقط. تنبيهات ``high``
    تعطي «مرتفع»، ورفض جدار الحماية الافتراضي (level 7-8) يصنّف ``medium``
    فلا يرفع الوضع إلى «حرج».
    """
    totals = (data.get("analysis") or {}).get("totals") or {}
    alerts = int(totals.get("alerts", 0))
    severity = (data.get("analysis") or {}).get("alerts_by_severity") or []
    counts = {
        str(item.get("key", "")).strip().lower(): int(item.get("count", 0))
        for item in severity
    }
    critical = counts.get("critical", 0) + counts.get("حرج", 0)
    high = counts.get("high", 0) + counts.get("مرتفع", 0)
    total = sum(counts.values()) or alerts
    if critical:
        return (
            "وضع حرج",
            f"{_num(critical)} تنبيه حرج و{_num(high)} عالي من أصل {_num(total)} — مراجعة فورية.",
            CRITICAL,
        )
    if high:
        return (
            "وضع مرتفع",
            f"{_num(high)} تنبيه عالي من أصل {_num(total)} — لا يوجد أي تنبيه مصنَّف حرجاً.",
            HIGH,
        )
    if alerts:
        return (
            "وضع تحت المراقبة",
            f"{_num(alerts)} تنبيه ضمن المستويات المتوسطة/المنخفضة — لا تنبيهات حرجة أو عالية.",
            MEDIUM,
        )
    return ("وضع مستقر", "لا توجد تنبيهات في النطاق المحدد.", NEON)


def _kpi_cards(slide: Any, data: dict[str, Any]) -> None:
    totals = (data.get("analysis") or {}).get("totals") or {}
    items = [
        ("◈", _num(totals.get("events", 0)), "الأحداث", ACCENT),
        ("⚑", _num(totals.get("alerts", 0)), "التنبيهات", ACCENT2),
        ("▣", _num(totals.get("hosts", 0)), "المضيفون", INFO),
        ("⌁", _num(totals.get("source_ips", 0)), "عناوين المصدر", NEON),
        ("◎", _num(totals.get("rules", 0)), "القواعد", HIGH),
    ]
    gap = 0.14
    card_w = (12.13 - gap * 4) / 5
    for index, (icon, value, label, color) in enumerate(items):
        left = 0.6 + index * (card_w + gap)
        _add_card(slide, left, 1.85, card_w, 1.42, SURFACE, SURFACE2)
        accent = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(left), Inches(1.85), Inches(card_w), Inches(0.06))
        accent.fill.solid()
        accent.fill.fore_color.rgb = color
        accent.line.fill.background()
        _add_text(slide, left + 0.12, 1.98, 0.4, 0.4, icon, 15, color, True, PP_ALIGN.LEFT)
        _add_text(slide, left + 0.12, 2.30, card_w - 0.24, 0.5, value, 24, TEXT, True)
        _add_text(slide, left + 0.12, 2.84, card_w - 0.24, 0.3, label, 9, MUTED)


def _cover_slide(prs: Any, data: dict[str, Any]) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    _set_background(slide)
    for index in range(0, 14):
        line = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(index * 1.0), 0, Inches(0.008), Inches(7.5))
        line.fill.solid()
        line.fill.fore_color.rgb = RGBColor(0x0E, 0x18, 0x26)
        line.line.fill.background()
    for index in range(0, 8):
        line = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, Inches(index * 1.0), Inches(13.333), Inches(0.008))
        line.fill.solid()
        line.fill.fore_color.rgb = RGBColor(0x0E, 0x18, 0x26)
        line.line.fill.background()
    accent = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, Inches(13.333), Inches(0.12))
    accent.fill.solid()
    accent.fill.fore_color.rgb = ACCENT
    accent.line.fill.background()
    magenta = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 7.38, Inches(6.2), Inches(0.12))
    magenta.fill.solid()
    magenta.fill.fore_color.rgb = ACCENT2
    magenta.line.fill.background()
    side = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.48), Inches(1.05), Inches(0.06), Inches(4.9))
    side.fill.solid()
    side.fill.fore_color.rgb = ACCENT2
    side.line.fill.background()

    _add_text(slide, 1.05, 1.2, 11.0, 0.4, "SIME · SOC PLATFORM · REPORT ENGINE", 11, ACCENT, True)
    _add_text(slide, 1.05, 1.85, 11.4, 1.5, data.get("title", "تقرير SIME"), 38, TEXT, True)
    _add_text(
        slide,
        1.05,
        3.45,
        10.8,
        1.0,
        "تقرير موحّد للسجلات والأحداث ومخرجات التسليم إلى المشاريع 1 و2 و3 — نسخة تنفيذية.",
        13,
        MUTED,
    )

    time_range = data.get("time_range") or {}
    metadata = [
        ("النطاق الزمني", f"{time_range.get('from', '—')} ← {time_range.get('to', '—')}"),
        ("مستوى التفصيل", (data.get("granularity") or {}).get("label", "—")),
        ("معرّف التصدير", data.get("export_id", "—")),
    ]
    for index, (label, value) in enumerate(metadata):
        top = 4.65 + index * 0.62
        _add_card(slide, 1.05, top, 10.8, 0.52, SURFACE, SURFACE2)
        _add_text(slide, 1.2, top + 0.08, 2.4, 0.3, label, 8, MUTED)
        _add_text(slide, 3.6, top + 0.08, 8.0, 0.3, value, 9, TEXT)

    _add_text(slide, 1.05, 6.55, 11.0, 0.35, "◈ كل السجلات تمرّ عبر نموذج السجل الموحّد · ◉ P2 صيد التهديدات · ⌖ P3 التحليل الجنائي", 9.5, ACCENT2)
    _add_text(slide, 1.05, 7.12, 8.0, 0.25, "SIME · CONFIDENTIAL · SOC OPERATIONS", 8, MUTED)


def _agenda_slide(prs: Any, data: dict[str, Any], page: int) -> None:
    slide = _slide_title(prs, "فهرس المحتويات", "نفس الترتيب في PDF و PowerPoint", page, data)
    items = data.get("index") or []
    for index, item in enumerate(items[:12]):
        column = index // 6
        row = index % 6
        left = 0.7 + column * 6.15
        top = 1.9 + row * 0.78
        _add_card(slide, left, top, 5.8, 0.62, SURFACE, SURFACE2, radius=True)
        badge = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(left + 0.12), Inches(top + 0.12), Inches(0.42), Inches(0.36))
        badge.fill.solid()
        badge.fill.fore_color.rgb = ACCENT
        badge.line.fill.background()
        _add_text(slide, left + 0.14, top + 0.15, 0.38, 0.26, f"{int(item.get('no', index + 1)):02d}", 9, DEEP, True, PP_ALIGN.CENTER)
        _add_text(slide, left + 0.62, top + 0.15, 5.0, 0.32, _short(item.get("title"), 52), 10.5, TEXT, True)


def _summary_slide(prs: Any, data: dict[str, Any], page: int) -> None:
    analysis = data.get("analysis") or {}
    slide = _slide_title(prs, "الملخص التنفيذي والمؤشرات", "قراءة سريعة قبل التفاصيل", page, data)
    _kpi_cards(slide, data)
    _add_donut_chart(
        slide,
        analysis.get("alerts_by_severity") or analysis.get("by_severity") or [],
        "توزيع الخطورة",
        left=0.6,
        top=3.55,
        width=5.9,
        height=3.2,
    )
    posture_title, posture_body, posture_color = _posture(data)
    _add_card(slide, 6.85, 3.55, 5.85, 3.2, SURFACE, SURFACE2)
    _add_text(slide, 7.05, 3.72, 5.4, 0.35, "الوضع الأمني الحالي", 10, ACCENT, True)
    _add_text(slide, 7.05, 4.15, 5.4, 0.5, posture_title, 24, posture_color, True)
    _add_text(slide, 7.05, 4.8, 5.4, 0.7, posture_body, 11, MUTED)
    totals = analysis.get("totals") or {}
    bullets = [
        f"◈ {_num(totals.get('events', 0))} حدثاً موحّداً في النطاق.",
        f"⚑ {_num(totals.get('alerts', 0))} تنبيهاً أولياً من محرك القواعد.",
        f"▣ {_num(totals.get('hosts', 0))} مضيفاً و{_num(totals.get('source_ips', 0))} عنوان مصدر.",
        "◉ التسليم إلى المشاريع 1 و2 و3 مستقل لكل اشتراك.",
    ]
    _add_text(slide, 7.05, 5.55, 5.4, 1.0, "\n".join(bullets), 9.5, TEXT, False, PP_ALIGN.RIGHT, 1.1)


def _source_slide(prs: Any, data: dict[str, Any], page: int) -> None:
    analysis = data.get("analysis") or {}
    slide = _slide_title(prs, "التوزيع حسب المصدر", "من أين تأتي السجلات؟", page, data)
    _add_bar_chart(slide, analysis.get("by_source") or [], "الأحداث حسب عائلة المصدر", left=0.6, top=1.8, width=7.4, height=4.9, color=ACCENT)
    source_items = analysis.get("by_source") or []
    top = source_items[0] if source_items else {"key": "—", "count": 0}
    _add_card(slide, 8.25, 1.8, 4.45, 4.9, SURFACE, SURFACE2)
    _add_text(slide, 8.45, 2.0, 4.0, 0.3, "قراءة سريعة", 10, ACCENT, True)
    _add_text(slide, 8.45, 2.42, 4.0, 0.5, _short(top.get("key"), 22), 20, TEXT, True)
    _add_text(slide, 8.45, 2.95, 4.0, 0.4, f"{_num(top.get('count', 0))} حدثاً", 13, ACCENT2, True)
    insights = [
        "أكبر مساهم هو المصدر الأعلى في الرسم.",
        "المصادر الصامتة تظهر في طوبولوجيا اللوحة فوراً.",
        "كل عائلة تُطبَّع إلى نفس نموذج السجل الموحّد.",
        "الفرق بين المصادر يظهر في التفاصيل لا في العقد.",
    ]
    _add_text(slide, 8.45, 3.55, 4.0, 2.6, "\n".join(f"· {item}" for item in insights), 9.5, MUTED, False, PP_ALIGN.RIGHT, 1.2)


def _severity_slide(prs: Any, data: dict[str, Any], page: int) -> None:
    analysis = data.get("analysis") or {}
    slide = _slide_title(prs, "التوزيع حسب الخطورة والجودة", "جودة المعالجة ومستوى الخطورة", page, data)
    _add_donut_chart(slide, analysis.get("by_severity") or [], "توزيع أحداث السجلات", left=0.6, top=1.8, width=5.9, height=4.9)
    _add_bar_chart(slide, analysis.get("by_quality") or [], "جودة المعالجة", left=6.85, top=1.8, width=5.85, height=4.9, color=NEON)


def _timeline_slide(prs: Any, data: dict[str, Any], page: int) -> None:
    analysis = data.get("analysis") or {}
    slide = _slide_title(prs, "التحليل الزمني المفهرس", "الأحداث والتنبيهات عبر الفترات", page, data)
    _add_line_chart(slide, analysis.get("periods") or [], "اتجاه الأحداث والتنبيهات", left=0.6, top=1.8, width=8.3, height=3.6)
    _add_table(
        slide,
        ["الفترة", "أحداث", "تنبيهات"],
        [[row[0], row[1], row[2]] for row in _period_rows(data, 8)],
        left=9.2,
        top=1.8,
        width=3.5,
        row_height=0.4,
        font_size=9,
        column_widths=[0.42, 0.29, 0.29],
    )
    _add_card(slide, 0.6, 5.6, 12.1, 1.0, SURFACE, SURFACE2)
    _add_text(slide, 0.8, 5.75, 11.7, 0.7, "الفترات المعروضة هي الفترات التي تحتوي نشاطاً فعلياً؛ التفاصيل الكاملة في PDF.", 10, MUTED)


def _top_lists_slide(prs: Any, data: dict[str, Any], page: int) -> None:
    analysis = data.get("analysis") or {}
    slide = _slide_title(prs, "أعلى المضيفين وعناوين IP والقواعد", "أين تتركّز الحركة؟", page, data)
    _add_bar_chart(slide, analysis.get("top_hosts") or [], "أعلى المضيفين", left=0.6, top=1.8, width=4.0, height=4.9, color=ACCENT)
    _add_bar_chart(slide, analysis.get("top_source_ips") or [], "أعلى عناوين المصدر", left=4.75, top=1.8, width=4.0, height=4.9, color=ACCENT2)
    _add_bar_chart(slide, analysis.get("top_rules") or [], "أعلى القواعد", left=8.9, top=1.8, width=3.9, height=4.9, color=NEON)


def _alerts_slide(prs: Any, data: dict[str, Any], page: int) -> None:
    analysis = data.get("analysis") or {}
    slide = _slide_title(prs, "التنبيهات الأمنية", "أعلى المخاطر وحالة التصنيف", page, data)
    _add_bar_chart(slide, analysis.get("alerts_by_severity") or [], "توزيع التنبيهات", left=0.6, top=1.8, width=4.4, height=4.9, color=CRITICAL)
    _add_text(slide, 5.25, 1.82, 7.4, 0.3, "أعلى التنبيهات", 11, ACCENT, True)
    _add_table(
        slide,
        ["التنبيه", "العنوان", "الخطورة", "من أين (IP)", "الأصل", "الوقت"],
        _alert_rows(data, 12),
        left=5.25,
        top=2.18,
        width=7.4,
        row_height=0.36,
        font_size=8.5,
        column_widths=[0.17, 0.37, 0.10, 0.14, 0.11, 0.11],
    )


def _form_slide(prs: Any, data: dict[str, Any], page: int) -> None:
    slide = _slide_title(prs, "نموذج السجل الموحّد", "العقد الذي تخرج به كل الصيغ", page, data)
    fields = data.get("record_form") or []
    half = (len(fields) + 1) // 2
    left_fields = fields[:half]
    right_fields = fields[half:]
    for column, group in enumerate((left_fields, right_fields)):
        rows = [
            [field.get("label"), field.get("name"), field.get("type"), "نعم" if field.get("required") else "لا"]
            for field in group
        ]
        _add_table(
            slide,
            ["الحقل", "الاسم", "النوع", "مطلوب"],
            rows,
            left=0.6 + column * 6.15,
            top=1.8,
            width=5.9,
            row_height=0.34,
            font_size=8,
            column_widths=[0.36, 0.32, 0.18, 0.14],
        )


def _handoff_slide(prs: Any, data: dict[str, Any], page: int) -> None:
    analysis = data.get("analysis") or {}
    slide = _slide_title(prs, "حالة التسليم إلى المشاريع 1 و2 و3", "الاشتراكات والموارد وآخر تسليم", page, data)
    handoff_rows = (
        [
            [
                item.get("consumer"),
                item.get("resource") or "events",
                item.get("name"),
                item.get("format"),
                "نشط" if item.get("is_active") else "معطّل",
                _dt(item.get("last_delivery_at")),
            ]
            for item in (analysis.get("handoff") or [])[:7]
        ]
    )
    _add_table(
        slide,
        ["المستهلك", "المورد", "الاشتراك", "الصيغة", "الحالة", "آخر تسليم"],
        handoff_rows,
        top=1.8,
        width=12.1,
        row_height=0.28,
        font_size=7.5,
        column_widths=[0.11, 0.12, 0.29, 0.08, 0.08, 0.32],
    )
    if len(analysis.get("handoff") or []) > 7:
        _add_text(
            slide,
            0.7,
            4.1,
            12.0,
            0.28,
            f"يُعرض 7 من {len(analysis.get('handoff') or [])} اشتراكاً — الجدول الكامل في PDF.",
            8.5,
            MUTED,
        )
    flow_top = 4.55
    for index, (label, color) in enumerate(
        (
            ("Project 1 · SOC Core", ACCENT),
            ("Project 2 · Threat Hunting", ACCENT2),
            ("Project 3 · Incident Response", NEON),
        )
    ):
        left = 0.6 + index * 4.15
        _add_card(slide, left, flow_top, 3.7, 0.95, SURFACE, color)
        _add_text(slide, left + 0.15, flow_top + 0.18, 3.4, 0.5, label, 10.5, TEXT, True, PP_ALIGN.CENTER)
    _add_text(slide, 0.6, 5.75, 12.1, 0.3, "P1: events + alerts · P2: events + alerts · P3: events + alerts + raw_events", 9, MUTED)
    _add_text(slide, 0.6, 6.15, 12.1, 0.4, "لكل منصة اشتراك وموضع ومؤشر مستقل — تعطيل أحدهما لا يؤثر على الآخر.", 9.5, MUTED)


def _pipeline_slide(prs: Any, data: dict[str, Any], page: int) -> None:
    totals = (data.get("analysis") or {}).get("totals") or {}
    alerts = int(totals.get("alerts", 0))
    events = int(totals.get("events", 0))
    stages = [
        ("⇣", "جمع السجلات", events, ACCENT),
        ("⌁", "فك الترميز", events, ACCENT),
        ("◈", "التوحيد ECS", events, INFO),
        ("⛓", "بصمة SHA-256", events, INFO),
        ("⌗", "الفهرسة", events, ACCENT2),
        ("⛁", "التخزين", events, NEON),
        ("⚑", "محرك القواعد", alerts, HIGH),
        ("⇢", "التسليم P1/P2/P3", len((data.get("analysis") or {}).get("handoff") or []), ACCENT2),
    ]
    slide = _slide_title(prs, "خط الأنابيب الأمني — من السجل الخام إلى التسليم", "8 مراحل تعمل في الخلفية", page, data)
    for index, (icon, label, count, color) in enumerate(stages):
        column = index % 4
        row = index // 4
        left = 0.6 + column * 3.1
        top = 1.9 + row * 2.25
        _add_card(slide, left, top, 2.8, 1.7, SURFACE, color)
        _add_text(slide, left + 0.15, top + 0.12, 0.5, 0.4, icon, 18, color, True, PP_ALIGN.LEFT)
        _add_text(slide, left + 0.15, top + 0.55, 2.5, 0.35, label, 11, TEXT, True)
        _add_text(slide, left + 0.15, top + 0.95, 2.5, 0.5, _num(count), 22, color, True)
        _add_text(slide, left + 0.15, top + 1.38, 2.5, 0.25, "مرحلة نشطة" if count else "بانتظار البيانات", 8, MUTED)
        if column < 3:
            arrow = slide.shapes.add_shape(MSO_SHAPE.RIGHT_ARROW, Inches(left + 2.88), Inches(top + 0.72), Inches(0.2), Inches(0.25))
            arrow.fill.solid()
            arrow.fill.fore_color.rgb = MUTED
            arrow.line.fill.background()


def _p2_slide(prs: Any, data: dict[str, Any], page: int) -> None:
    analysis = data.get("analysis") or {}
    mitre = analysis.get("mitre") or {}
    slide = _slide_title(prs, "تكتيكات وتقنيات MITRE ATT&CK", "مخرجات المنصة 2 — صيد التهديدات", page, data)
    _add_bar_chart(slide, mitre.get("tactics") or [], "التكتيكات", left=0.6, top=1.8, width=6.4, height=4.9, color=ACCENT2)
    _add_table(
        slide,
        ["التقنية", "العدد"],
        [[item.get("key"), _num(item.get("count", 0))] for item in (mitre.get("techniques") or [])[:10]],
        left=7.25,
        top=1.8,
        width=5.45,
        row_height=0.4,
        font_size=9,
        column_widths=[0.78, 0.22],
    )


def _p3_slide(prs: Any, data: dict[str, Any], page: int) -> None:
    analysis = data.get("analysis") or {}
    forensics = analysis.get("forensics") or {}
    slide = _slide_title(prs, "الملفات والعمليات والتسلسل الجنائي", "مخرجات المنصة 3 — التحليل الجنائي", page, data)
    _add_bar_chart(slide, forensics.get("files") or [], "الملفات", left=0.6, top=1.8, width=5.9, height=4.9, color=ACCENT)
    _add_bar_chart(slide, forensics.get("processes") or [], "العمليات", left=6.85, top=1.8, width=5.85, height=3.4, color=NEON)
    _add_card(slide, 6.85, 5.45, 5.85, 1.25, SURFACE, SURFACE2)
    _add_text(slide, 7.05, 5.6, 5.4, 0.3, "التسلسل الجنائي", 10, ACCENT2, True)
    _add_text(
        slide,
        7.05,
        5.95,
        5.4,
        0.5,
        f"متوسط تأخير الاستقبال: {forensics.get('average_latency_seconds', '—')} ثانية · أقصى تأخير: {forensics.get('max_latency_seconds', '—')} ثانية",
        9.5,
        TEXT,
    )


def _records_slides(prs: Any, data: dict[str, Any], start_page: int) -> int:
    records = data.get("records") or []
    page = start_page
    chunk = 10
    for start in range(0, min(len(records), 50), chunk):
        headers, rows = _record_table(data, start, chunk)
        slide = _slide_title(
            prs,
            f"السجلات التفصيلية ({start // chunk + 1})",
            f"سجلات {start + 1} إلى {min(start + chunk, len(records))} — التفاصيل الكاملة في PDF",
            page,
            data,
        )
        _add_table(
            slide,
            headers,
            rows,
            top=1.8,
            width=12.1,
            row_height=0.38,
            font_size=8,
            column_widths=[1 / len(headers)] * len(headers),
        )
        page += 1
    if not records:
        slide = _slide_title(prs, "السجلات التفصيلية", "لا توجد سجلات في النطاق", page, data)
        _add_text(slide, 0.8, 2.4, 11.8, 0.8, "لا توجد سجلات لعرضها في هذا النطاق الزمني.", 16, MUTED)
        page += 1
    return page


def _alert_details_slides(prs: Any, data: dict[str, Any], start_page: int) -> int:
    alerts = data.get("alerts") or []
    page = start_page
    chunk = 10
    for start in range(0, min(len(alerts), 30), chunk):
        slide = _slide_title(
            prs,
            f"تفاصيل التنبيهات ({start // chunk + 1})",
            f"التنبيهات {start + 1} إلى {min(start + chunk, len(alerts))}",
            page,
            data,
        )
        _add_table(
            slide,
            ["التنبيه", "العنوان", "الخطورة", "المخاطر", "الحالة", "التكرار"],
            [
                [
                    row[0],
                    row[1],
                    row[2],
                    row[3],
                    row[4],
                    _num((data.get("alerts") or [])[start + index].get("occurrence_count", 0)),
                ]
                for index, row in enumerate(_alert_rows(data, len(alerts))[start : start + chunk])
            ],
            top=1.8,
            width=12.1,
            row_height=0.36,
            font_size=8.5,
            column_widths=[0.16, 0.33, 0.09, 0.09, 0.15, 0.18],
        )
        page += 1
    return page


def _closing_slide(prs: Any, data: dict[str, Any], page: int) -> None:
    totals = (data.get("analysis") or {}).get("totals") or {}
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    _set_background(slide)
    accent = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, Inches(13.333), Inches(0.1))
    accent.fill.solid()
    accent.fill.fore_color.rgb = ACCENT2
    accent.line.fill.background()
    _add_text(slide, 1.0, 1.55, 11.2, 0.4, "SIME · SOC PLATFORM", 11, ACCENT, True)
    _add_text(slide, 1.0, 2.05, 11.2, 0.9, "نهاية التقرير", 38, TEXT, True)
    _add_text(
        slide,
        1.0,
        3.1,
        11.0,
        0.8,
        "نتائج قابلة للتتبّع: كل رقم في هذا العرض محسوب من نفس استعلامات السجلات والتسليم.",
        14,
        MUTED,
    )
    cards = [
        ("الأحداث", _num(totals.get("events", 0)), ACCENT),
        ("التنبيهات", _num(totals.get("alerts", 0)), ACCENT2),
        ("المضيفون", _num(totals.get("hosts", 0)), INFO),
        ("القواعد", _num(totals.get("rules", 0)), HIGH),
    ]
    for index, (label, value, color) in enumerate(cards):
        left = 1.0 + index * 2.95
        _add_card(slide, left, 4.35, 2.65, 1.2, SURFACE, color)
        _add_text(slide, left + 0.15, 4.48, 2.35, 0.5, value, 24, color, True, PP_ALIGN.CENTER)
        _add_text(slide, left + 0.15, 5.05, 2.35, 0.3, label, 9.5, MUTED, False, PP_ALIGN.CENTER)
    _add_text(slide, 1.0, 6.5, 11.2, 0.4, "SIME · CONFIDENTIAL · تم الإنشاء بواسطة محرك التقارير الموحّد", 9, MUTED)
    _add_text(slide, 11.5, 7.12, 1.2, 0.24, f"{page:02d}", 8, ACCENT, True, PP_ALIGN.LEFT)


def render_report_pptx(data: dict[str, Any]) -> bytes:
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    page = 1
    _cover_slide(prs, data)
    page += 1
    _agenda_slide(prs, data, page)
    page += 1
    _summary_slide(prs, data, page)
    page += 1
    _source_slide(prs, data, page)
    page += 1
    _severity_slide(prs, data, page)
    page += 1
    _timeline_slide(prs, data, page)
    page += 1
    _top_lists_slide(prs, data, page)
    page += 1
    _alerts_slide(prs, data, page)
    page += 1
    _form_slide(prs, data, page)
    page += 1
    _handoff_slide(prs, data, page)
    page += 1
    if data.get("report_type") == "p2":
        _p2_slide(prs, data, page)
        page += 1
    elif data.get("report_type") == "p3":
        _p3_slide(prs, data, page)
        page += 1
    else:
        _pipeline_slide(prs, data, page)
        page += 1
    page = _records_slides(prs, data, page)
    page = _alert_details_slides(prs, data, page)
    _closing_slide(prs, data, page)
    buffer = io.BytesIO()
    prs.save(buffer)
    return buffer.getvalue()
