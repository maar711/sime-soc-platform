"""مُصدِّر Excel تحليلي لتقارير SIME.

ينتج مصنفاً متعدد الأوراق يضم لوحة مؤشرات، ملخصاً تنفيذياً، توزيعات
مصوّرة، تحليلاً زمنياً، قوائم أعلى القيم، تنبيهات وسجلات مفصلة، مخطط
السجل الموحّد، وحالة التسليم — مع رسوم Excel أصلية قابلة للتحرير.
"""

from __future__ import annotations

import io
import statistics
from typing import Any

from openpyxl import Workbook
from openpyxl.chart import BarChart, DoughnutChart, LineChart, PieChart, Reference
from openpyxl.chart.label import DataLabelList
from openpyxl.chart.marker import DataPoint
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

FONT_NAME = "Tahoma"

DEEP = "0B1622"
HEADER_BG = "0B3B4A"
HEADER_BG_2 = "123F52"
BODY_TEXT = "123A5A"
BODY_MUTED = "5A6B80"
LIGHT = "F4F7FB"
LIGHT_ALT = "EAF3FA"
WHITE = "FFFFFF"
BORDER = "D7E1EC"
ACCENT = "00A6C7"
ACCENT_DARK = "066C86"
ACCENT2 = "C2187A"
NEON = "0E9F6E"
INFO = "3155C6"
CRITICAL = "C0273E"
HIGH = "C25A00"
MEDIUM = "8A6400"
LOW = "0A6B3A"

SEVERITY_TEXT = {
    "critical": CRITICAL,
    "high": HIGH,
    "medium": MEDIUM,
    "low": LOW,
    "info": INFO,
    "informational": INFO,
    "warning": MEDIUM,
    "error": CRITICAL,
    "حرج": CRITICAL,
    "مرتفع": HIGH,
    "متوسط": MEDIUM,
    "منخفض": LOW,
    "معلوماتي": INFO,
}

SEVERITY_FILL = {
    "critical": "FDECEF",
    "high": "FFF1E5",
    "medium": "FFF8E1",
    "low": "E8F7F0",
    "info": "EAF0FF",
    "informational": "EAF0FF",
    "warning": "FFF8E1",
    "error": "FDECEF",
    "حرج": "FDECEF",
    "مرتفع": "FFF1E5",
    "متوسط": "FFF8E1",
    "منخفض": "E8F7F0",
    "معلوماتي": "EAF0FF",
}

SOURCE_PALETTE = [
    ACCENT,
    ACCENT2,
    NEON,
    INFO,
    HIGH,
    "6D4AFF",
    "0B6E99",
    "B8860B",
    "8E44AD",
    "D35400",
    "2E86C1",
    "117A65",
]


def _font(size: int = 10, bold: bool = False, color: str = BODY_TEXT) -> Font:
    return Font(name=FONT_NAME, size=size, bold=bold, color=color)


def _fill(color: str) -> PatternFill:
    return PatternFill(start_color=color, end_color=color, fill_type="solid")


def _border() -> Border:
    side = Side(style="thin", color=BORDER)
    return Border(left=side, right=side, top=side, bottom=side)


def _align(horizontal: str = "right", wrap: bool = True) -> Alignment:
    return Alignment(
        horizontal=horizontal,
        vertical="center",
        wrap_text=wrap,
        readingOrder=2,
    )


def _center() -> Alignment:
    return Alignment(horizontal="center", vertical="center", wrap_text=True, readingOrder=2)


def _short(value: Any, limit: int = 90) -> str:
    text = "" if value is None else str(value)
    return text if len(text) <= limit else f"{text[: limit - 1]}…"


def _num(value: Any) -> str:
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return "0"


def _dt(value: Any) -> str:
    text = "" if value is None else str(value)
    if "T" in text:
        text = text.replace("T", " ", 1)
    return text[:16]


def _severity_key(value: Any) -> str:
    return str(value).strip().lower() if value is not None else ""


def _severity_hex(value: Any) -> str:
    return SEVERITY_TEXT.get(_severity_key(value), BODY_TEXT)


def _severity_fill_hex(value: Any) -> str:
    return SEVERITY_FILL.get(_severity_key(value), LIGHT)


def _safe_title(value: str) -> str:
    cleaned = "".join(char for char in value if char not in r"[]:*?/\\")
    return cleaned[:31] or "ورقة"


def _percent(value: Any, total: int) -> str:
    try:
        number = int(value)
    except (TypeError, ValueError):
        number = 0
    return f"{(number / total * 100) if total else 0:.1f}%"


def _is_numeric(value: Any) -> bool:
    if isinstance(value, (int, float)):
        return True
    text = str(value or "").replace(",", "").replace("%", "").strip()
    return bool(text) and text.replace(".", "", 1).isdigit()


def _init_sheet(ws: Any, title: str, subtitle: str, last_col: int) -> int:
    ws.sheet_view.rightToLeft = True
    ws.sheet_view.showGridLines = False
    ws.page_setup.orientation = "landscape"
    ws.page_setup.fitToWidth = 1
    ws.page_setup.fitToHeight = 0
    ws.sheet_properties.pageSetUpPr.fitToPage = True

    ws.merge_cells(start_row=1, start_column=1, end_row=1, end_column=last_col)
    cell = ws.cell(row=1, column=1, value=title)
    cell.font = _font(18, True, HEADER_BG)
    cell.alignment = _align()
    ws.row_dimensions[1].height = 30

    ws.merge_cells(start_row=2, start_column=1, end_row=2, end_column=last_col)
    cell = ws.cell(row=2, column=1, value=subtitle)
    cell.font = _font(10, False, BODY_MUTED)
    cell.alignment = _align()
    ws.row_dimensions[2].height = 20
    return 4


def _section(ws: Any, row: int, title: str, last_col: int, color: str = HEADER_BG) -> int:
    ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=last_col)
    cell = ws.cell(row=row, column=1, value=title)
    cell.font = _font(12, True, color)
    cell.fill = _fill("E8F4F8")
    cell.alignment = _align()
    for column in range(1, last_col + 1):
        ws.cell(row=row, column=column).fill = _fill("E8F4F8")
        ws.cell(row=row, column=column).border = _border()
    ws.row_dimensions[row].height = 24
    return row + 1


def _set_widths(ws: Any, widths: list[float]) -> None:
    for index, width in enumerate(widths, start=1):
        ws.column_dimensions[get_column_letter(index)].width = width


def _write_table(
    ws: Any,
    start_row: int,
    headers: list[str],
    rows: list[list[Any]],
    *,
    title: str | None = None,
    widths: list[float] | None = None,
    severity_col: int | None = None,
    status_col: int | None = None,
    number_cols: set[int] | None = None,
    header_fill: str = HEADER_BG,
    max_last_col: int = 1,
) -> tuple[int, int, int]:
    row = start_row
    if title:
        row = _section(ws, row, title, max(max_last_col, len(headers)))
    header_row = row
    for index, header in enumerate(headers, start=1):
        cell = ws.cell(row=row, column=index, value=header)
        cell.font = _font(10, True, WHITE)
        cell.fill = _fill(header_fill)
        cell.alignment = _center()
        cell.border = _border()
    ws.row_dimensions[row].height = 24
    row += 1

    display_rows = rows or [["لا توجد بيانات"] + [""] * (len(headers) - 1)]
    for row_index, data_row in enumerate(display_rows):
        for column_index, value in enumerate(data_row):
            cell = ws.cell(row=row, column=column_index + 1, value=value)
            cell.font = _font(10, False, BODY_TEXT)
            cell.fill = _fill(LIGHT_ALT if row_index % 2 else WHITE)
            cell.alignment = _align("left" if _is_numeric(value) else "right")
            cell.border = _border()
            if severity_col is not None and column_index == severity_col:
                cell.font = _font(10, True, _severity_hex(value))
                cell.fill = _fill(_severity_fill_hex(value))
                cell.alignment = _center()
            if status_col is not None and column_index == status_col:
                active = str(value).strip() in {"نشط", "active", "True", "مفعل"}
                cell.font = _font(10, True, LOW if active else CRITICAL)
                cell.fill = _fill("E8F7F0" if active else "FDECEF")
                cell.alignment = _center()
            if number_cols and column_index in number_cols and _is_numeric(value):
                cell.font = _font(10, True, ACCENT_DARK)
                cell.alignment = _center()
        ws.row_dimensions[row].height = 19
        row += 1
    last_row = row - 1
    if widths:
        _set_widths(ws, widths)
    if len(display_rows) > 1:
        ws.auto_filter.ref = f"A{header_row}:{get_column_letter(len(headers))}{last_row}"
    return header_row, last_row, row + 1


def _chart_title(chart: Any, title: str) -> None:
    chart.title = title
    chart.style = 10


def _add_bar_chart(
    target_ws: Any,
    source_ws: Any,
    header_row: int,
    last_row: int,
    *,
    anchor: str,
    title: str,
    color: str = ACCENT,
    horizontal: bool = True,
    width: float = 20,
    height: float = 8.5,
) -> None:
    chart = BarChart()
    chart.type = "bar" if horizontal else "col"
    chart.grouping = "clustered"
    _chart_title(chart, title)
    data = Reference(source_ws, min_col=2, max_col=2, min_row=header_row, max_row=last_row)
    categories = Reference(source_ws, min_col=1, min_row=header_row + 1, max_row=last_row)
    chart.add_data(data, titles_from_data=True)
    chart.set_categories(categories)
    chart.dataLabels = DataLabelList()
    chart.dataLabels.showVal = True
    chart.dataLabels.showSerName = False
    chart.dataLabels.showCatName = False
    chart.dataLabels.showLegendKey = False
    chart.legend = None
    chart.series[0].graphicalProperties.solidFill = color
    chart.series[0].graphicalProperties.line.solidFill = color
    chart.width = width
    chart.height = height
    target_ws.add_chart(chart, anchor)


def _add_pie_chart(
    target_ws: Any,
    source_ws: Any,
    header_row: int,
    last_row: int,
    *,
    anchor: str,
    title: str,
    doughnut: bool = False,
    width: float = 13,
    height: float = 9,
) -> None:
    chart = DoughnutChart() if doughnut else PieChart()
    _chart_title(chart, title)
    data = Reference(source_ws, min_col=2, max_col=2, min_row=header_row, max_row=last_row)
    categories = Reference(source_ws, min_col=1, min_row=header_row + 1, max_row=last_row)
    chart.add_data(data, titles_from_data=True)
    chart.set_categories(categories)
    chart.dataLabels = DataLabelList()
    chart.dataLabels.showPercent = True
    chart.dataLabels.showVal = False
    chart.dataLabels.showSerName = False
    chart.dataLabels.showCatName = False
    chart.dataLabels.showLegendKey = False
    chart.legend.position = "r"
    chart.series[0].graphicalProperties.line.solidFill = WHITE
    labels = [
        source_ws.cell(row=row, column=1).value for row in range(header_row + 1, last_row + 1)
    ]
    points = []
    for index, label in enumerate(labels):
        point = DataPoint(idx=index)
        point.graphicalProperties.solidFill = (
            _severity_hex(label)
            if _severity_key(label) in SEVERITY_TEXT
            else SOURCE_PALETTE[index % len(SOURCE_PALETTE)]
        )
        point.graphicalProperties.line.solidFill = WHITE
        points.append(point)
    chart.series[0].data_points = points
    chart.width = width
    chart.height = height
    target_ws.add_chart(chart, anchor)


def _add_line_chart(
    target_ws: Any,
    source_ws: Any,
    header_row: int,
    last_row: int,
    *,
    anchor: str,
    title: str,
    width: float = 22,
    height: float = 9,
) -> None:
    chart = LineChart()
    _chart_title(chart, title)
    data = Reference(source_ws, min_col=2, max_col=3, min_row=header_row, max_row=last_row)
    categories = Reference(source_ws, min_col=1, min_row=header_row + 1, max_row=last_row)
    chart.add_data(data, titles_from_data=True)
    chart.set_categories(categories)
    chart.legend.position = "b"
    chart.x_axis.tickLblSkip = max(1, (last_row - header_row) // 12)
    chart.series[0].graphicalProperties.line.solidFill = ACCENT
    chart.series[0].graphicalProperties.line.width = 26000
    chart.series[1].graphicalProperties.line.solidFill = ACCENT2
    chart.series[1].graphicalProperties.line.width = 22000
    for series in chart.series:
        series.marker.symbol = "circle"
        series.marker.size = 5
    chart.width = width
    chart.height = height
    target_ws.add_chart(chart, anchor)


def _metadata_rows(data: dict[str, Any]) -> list[list[Any]]:
    time_range = data.get("time_range") or {}
    totals = (data.get("analysis") or {}).get("totals") or {}
    return [
        ["نوع التقرير", data.get("title", "تقرير SIME")],
        ["مستوى التفصيل", (data.get("granularity") or {}).get("label", "—")],
        ["من", time_range.get("from", "—")],
        ["إلى", time_range.get("to", "—")],
        ["مدة النطاق (ساعة)", time_range.get("duration_hours", "—")],
        ["تاريخ الإنشاء", data.get("generated_at", "—")],
        ["معرّف التصدير", data.get("export_id", "—")],
        ["عدد الأحداث", _num(totals.get("events", 0))],
        ["عدد التنبيهات", _num(totals.get("alerts", 0))],
        ["عدد المضيفين", _num(totals.get("hosts", 0))],
        ["عدد عناوين المصدر", _num(totals.get("source_ips", 0))],
        ["عدد القواعد", _num(totals.get("rules", 0))],
    ]


def _source_rows(items: list[dict[str, Any]], total: int) -> list[list[Any]]:
    rows = []
    for item in items:
        count = int(item.get("count", 0) or 0)
        rows.append([item.get("key"), count, _percent(count, total)])
    return rows


def _top_rows(items: list[dict[str, Any]], total: int) -> list[list[Any]]:
    rows = []
    for item in items:
        count = int(item.get("count", 0) or 0)
        rows.append([item.get("key"), count, _percent(count, total)])
    return rows


def _insight_lines(data: dict[str, Any]) -> list[str]:
    analysis = data.get("analysis") or {}
    totals = analysis.get("totals") or {}
    by_source = analysis.get("by_source") or []
    by_severity = analysis.get("by_severity") or []
    by_quality = analysis.get("by_quality") or []
    periods = [
        bucket for bucket in (analysis.get("periods") or []) if int(bucket.get("events", 0) or 0)
    ]
    alerts_by_severity = analysis.get("alerts_by_severity") or []
    top_hosts = analysis.get("top_hosts") or []

    lines: list[str] = []
    if by_source:
        top = by_source[0]
        share = int(top.get("count", 0)) / max(int(totals.get("events", 0) or 0), 1) * 100
        lines.append(
            f"المصدر الأعلى ({top.get('key')}) يمثل {share:.1f}% من الأحداث — "
            "تركّز عالٍ يستدعي مراجعة تغطية بقية المصادر."
        )
    if by_severity:
        top = by_severity[0]
        lines.append(
            f"أكثر تصنيف خطورة في السجلات هو «{top.get('key')}» بعدد {_num(top.get('count', 0))}."
        )
    if alerts_by_severity:
        latest = sorted(alerts_by_severity, key=lambda item: -int(item.get("count", 0)))
        lines.append(
            "توزيع التنبيهات يبدأ من «"
            f"{latest[0].get('key')}» بعدد {_num(latest[0].get('count', 0))} تنبيهاً."
        )
    if by_quality:
        complete = next(
            (item for item in by_quality if str(item.get("key", "")).lower() == "complete"),
            None,
        )
        total_events = max(int(totals.get("events", 0) or 0), 1)
        if complete:
            lines.append(
                f"جودة المعالجة المكتملة تغطي {int(complete.get('count', 0)) / total_events * 100:.1f}% "
                "من الأحداث."
            )
    if periods:
        busiest = max(periods, key=lambda item: int(item.get("events", 0) or 0))
        lines.append(
            f"أعلى فترة نشاط هي {busiest.get('period')} بعدد {_num(busiest.get('events', 0))} حدثاً."
        )
    if top_hosts:
        lines.append(
            f"أكثر المضيفين نشاطاً هو {top_hosts[0].get('key')} بعدد "
            f"{_num(top_hosts[0].get('count', 0))} حدثاً."
        )
    return lines


def _dashboard_sheet(
    wb: Workbook,
    data: dict[str, Any],
    ranges: dict[str, tuple[Any, int, int]],
) -> None:
    ws = wb.active
    ws.title = _safe_title("لوحة المؤشرات")
    _init_sheet(
        ws,
        "لوحة مؤشرات SIME التنفيذية",
        "قراءة سريعة للأرقام والاتجاهات — كل رسم قابل للتحرير ومبني على نفس البيانات.",
        10,
    )
    _set_widths(ws, [3.5] * 10)

    totals = (data.get("analysis") or {}).get("totals") or {}
    cards = [
        ("الأحداث", _num(totals.get("events", 0)), ACCENT_DARK),
        ("التنبيهات", _num(totals.get("alerts", 0)), ACCENT2),
        ("المضيفون", _num(totals.get("hosts", 0)), INFO),
        ("عناوين المصدر", _num(totals.get("source_ips", 0)), NEON),
        ("القواعد", _num(totals.get("rules", 0)), HIGH),
    ]
    for index, (label, value, color) in enumerate(cards):
        start_col = 1 + index * 2
        ws.merge_cells(start_row=4, start_column=start_col, end_row=4, end_column=start_col + 1)
        ws.merge_cells(start_row=5, start_column=start_col, end_row=5, end_column=start_col + 1)
        value_cell = ws.cell(row=4, column=start_col, value=value)
        value_cell.font = _font(22, True, color)
        value_cell.alignment = _center()
        label_cell = ws.cell(row=5, column=start_col, value=label)
        label_cell.font = _font(10, False, BODY_MUTED)
        label_cell.alignment = _center()
        for row in (4, 5):
            for column in (start_col, start_col + 1):
                cell = ws.cell(row=row, column=column)
                cell.fill = _fill(LIGHT)
                cell.border = _border()
    ws.row_dimensions[4].height = 38
    ws.row_dimensions[5].height = 20

    analysis = data.get("analysis") or {}
    severity = analysis.get("alerts_by_severity") or analysis.get("by_severity") or []
    counts = {_severity_key(item.get("key")): int(item.get("count", 0) or 0) for item in severity}
    critical = counts.get("critical", 0) + counts.get("حرج", 0)
    high = counts.get("high", 0) + counts.get("مرتفع", 0)
    if critical:
        posture = f"وضع حرج — {_num(critical)} تنبيه حرج و{_num(high)} عالي. مراجعة فورية."
        posture_color = CRITICAL
        posture_fill = "FDECEF"
    elif high:
        posture = f"وضع مرتفع — {_num(high)} تنبيه عالي دون أي تنبيه حرج."
        posture_color = HIGH
        posture_fill = "FFF1E5"
    elif int(totals.get("alerts", 0) or 0):
        posture = "وضع تحت المراقبة — التنبيهات ضمن المستويات المتوسطة والمنخفضة."
        posture_color = MEDIUM
        posture_fill = "FFF8E1"
    else:
        posture = "وضع مستقر — لا توجد تنبيهات في النطاق المحدد."
        posture_color = LOW
        posture_fill = "E8F7F0"

    ws.merge_cells(start_row=7, start_column=1, end_row=7, end_column=10)
    cell = ws.cell(row=7, column=1, value=posture)
    cell.font = _font(13, True, posture_color)
    cell.alignment = _center()
    for column in range(1, 11):
        ws.cell(row=7, column=column).fill = _fill(posture_fill)
        ws.cell(row=7, column=column).border = _border()
    ws.row_dimensions[7].height = 28

    _section(ws, 9, "توزيع التنبيهات حسب الخطورة", 10)
    severity_range = ranges.get("severity")
    if severity_range:
        _add_pie_chart(
            ws,
            severity_range[0],
            severity_range[1],
            severity_range[2],
            anchor="A10",
            title="توزيع الخطورة",
            doughnut=True,
            width=14,
            height=9,
        )

    _section(ws, 29, "الأحداث حسب المصدر", 10)
    source_range = ranges.get("source")
    if source_range:
        _add_bar_chart(
            ws,
            source_range[0],
            source_range[1],
            source_range[2],
            anchor="A30",
            title="الأحداث حسب المصدر",
            color=ACCENT,
            width=22,
            height=8.5,
        )

    _section(ws, 48, "اتجاه الأحداث والتنبيهات عبر الفترات", 10)
    timeline_range = ranges.get("timeline")
    if timeline_range:
        _add_line_chart(
            ws,
            timeline_range[0],
            timeline_range[1],
            timeline_range[2],
            anchor="A49",
            title="اتجاه الأحداث والتنبيهات",
            width=24,
            height=9,
        )

    _section(ws, 68, "جودة المعالجة", 10)
    quality_range = ranges.get("quality")
    if quality_range:
        _add_pie_chart(
            ws,
            quality_range[0],
            quality_range[1],
            quality_range[2],
            anchor="A69",
            title="جودة المعالجة",
            width=14,
            height=8.5,
        )

    ws.merge_cells(start_row=88, start_column=1, end_row=89, end_column=10)
    note = ws.cell(
        row=88,
        column=1,
        value=(
            "هذه المصنفات تحفظ الأرقام والرسوم معاً. استخدم أوراق «المصادر»، "
            "«الخطورة»، «التحليل الزمني»، و«الأعلى» للتحليل التفصيلي."
        ),
    )
    note.font = _font(10, False, BODY_MUTED)
    note.alignment = _align()
    for row in (88, 89):
        for column in range(1, 11):
            ws.cell(row=row, column=column).fill = _fill(LIGHT)
            ws.cell(row=row, column=column).border = _border()


def _summary_sheet(wb: Workbook, data: dict[str, Any]) -> Any:
    ws = wb.create_sheet(_safe_title("الملخص التنفيذي"))
    row = _init_sheet(
        ws,
        "الملخص التنفيذي والتحليل",
        "هوية التقرير، المؤشرات الأساسية، والقراءة التحليلية المستخلصة من البيانات.",
        6,
    )
    _set_widths(ws, [32, 28, 18, 18, 18, 22])
    _, _, row = _write_table(
        ws,
        row,
        ["البند", "القيمة"],
        _metadata_rows(data),
        title="بطاقة التقرير والنطاق الزمني",
        widths=[32, 28, 18, 18, 18, 22],
        max_last_col=6,
    )
    row += 1

    totals = (data.get("analysis") or {}).get("totals") or {}
    kpi_rows = [
        ["الأحداث", _num(totals.get("events", 0)), "حجم السجلات الموحّدة في النطاق"],
        ["التنبيهات", _num(totals.get("alerts", 0)), "مخرجات محرك القواعد"],
        ["المضيفون", _num(totals.get("hosts", 0)), "الأصول التي أنتجت أحداثاً"],
        ["عناوين المصدر", _num(totals.get("source_ips", 0)), "عناوين الشبكة المصدرة"],
        ["القواعد", _num(totals.get("rules", 0)), "قواعد كشف فعّالة"],
    ]
    _, _, row = _write_table(
        ws,
        row,
        ["المؤشر", "القيمة", "التحليل"],
        kpi_rows,
        title="المؤشرات الأساسية",
        widths=[32, 18, 50, 18, 18, 22],
        number_cols={1},
        max_last_col=6,
    )
    row += 1

    insights = _insight_lines(data)
    _section(ws, row, "القراءة التحليلية", 6)
    row += 1
    for index, line in enumerate(
        insights or ["لا توجد بيانات كافية لاستخلاص قراءة تحليلية."], start=1
    ):
        ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=6)
        cell = ws.cell(row=row, column=1, value=f"{index}. {line}")
        cell.font = _font(10, False, BODY_TEXT)
        cell.alignment = _align()
        for column in range(1, 7):
            ws.cell(row=row, column=column).fill = _fill(LIGHT if index % 2 else WHITE)
            ws.cell(row=row, column=column).border = _border()
        ws.row_dimensions[row].height = 24
        row += 1
    row += 1

    index_rows = [[item.get("no"), item.get("title")] for item in data.get("index") or []]
    _, _, row = _write_table(
        ws,
        row,
        ["القسم", "العنوان"],
        index_rows,
        title="فهرس التقرير",
        widths=[32, 60, 18, 18, 18, 22],
        max_last_col=6,
    )
    row += 1
    notes = data.get("notes") or []
    _section(ws, row, "ملاحظات المنهجية", 6)
    row += 1
    for note in notes or ["لا توجد ملاحظات إضافية."]:
        ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=6)
        cell = ws.cell(row=row, column=1, value=f"• {note}")
        cell.font = _font(10, False, BODY_MUTED)
        cell.alignment = _align()
        ws.row_dimensions[row].height = 22
        row += 1
    return ws


def _statistics_sheet(wb: Workbook, data: dict[str, Any]) -> Any:
    ws = wb.create_sheet(_safe_title("الإحصاءات التحليلية"))
    row = _init_sheet(
        ws,
        "الإحصاءات التحليلية",
        "مؤشرات رقمية مشتقة من نفس البيانات: المتوسطات، التركّز، النسب، والذروة.",
        6,
    )
    _set_widths(ws, [38, 18, 18, 58, 18, 18])
    analysis = data.get("analysis") or {}
    totals = analysis.get("totals") or {}
    events = [int(bucket.get("events", 0) or 0) for bucket in analysis.get("periods") or []]
    alerts = [int(bucket.get("alerts", 0) or 0) for bucket in analysis.get("periods") or []]
    active_events = [value for value in events if value > 0]
    total_events = int(totals.get("events", 0) or 0)
    total_alerts = int(totals.get("alerts", 0) or 0)
    peak_period = "—"
    peak_events = 0
    for bucket in analysis.get("periods") or []:
        value = int(bucket.get("events", 0) or 0)
        if value > peak_events:
            peak_events = value
            peak_period = str(bucket.get("period", "—"))
    average_events = (sum(active_events) / len(active_events)) if active_events else 0
    median_events = statistics.median(active_events) if active_events else 0

    period_rows = [
        ["عدد الفترات المفهرسة", _num(len(analysis.get("periods") or [])), "كل الفترات في النطاق"],
        ["الفترات النشطة", _num(len(active_events)), "فترات تحتوي حدثاً واحداً على الأقل"],
        ["إجمالي الأحداث", _num(total_events), "مجموع الأحداث الموحّدة"],
        ["متوسط الأحداث في الفترة النشطة", f"{average_events:,.1f}", "لا يشمل الفترات الصفرية"],
        ["وسيط الأحداث في الفترة النشطة", f"{median_events:,.1f}", "القيمة الوسطى"],
        ["أعلى فترة", peak_period, f"{_num(peak_events)} حدثاً"],
        [
            "أقل فترة نشطة",
            _num(min(active_events)) if active_events else "0",
            "أدنى قيمة غير صفرية",
        ],
        ["إجمالي التنبيهات", _num(total_alerts), "مخرجات محرك القواعد"],
        [
            "متوسط التنبيهات في الفترة",
            f"{(sum(alerts) / len(alerts)) if alerts else 0:,.2f}",
            "يشمل الفترات الصفرية",
        ],
        [
            "نسبة التنبيهات إلى الأحداث",
            f"{(total_alerts / total_events * 100) if total_events else 0:.2f}%",
            "مؤشر كثافة الإشارات",
        ],
    ]
    _, _, row = _write_table(
        ws,
        row,
        ["المؤشر", "القيمة", "الشرح"],
        period_rows,
        title="إحصاءات الفترات",
        widths=[38, 18, 18, 58, 18, 18],
        number_cols={1},
        max_last_col=6,
    )

    by_source = analysis.get("by_source") or []
    top_hosts = analysis.get("top_hosts") or []
    top_rules = analysis.get("top_rules") or []
    source_counts = [int(item.get("count", 0) or 0) for item in by_source]
    host_counts = [int(item.get("count", 0) or 0) for item in top_hosts]
    rule_counts = [int(item.get("count", 0) or 0) for item in top_rules]

    def top_share(values: list[int], parts: int) -> str:
        if not values or total_events <= 0:
            return "0.0%"
        return f"{sum(sorted(values, reverse=True)[:parts]) / total_events * 100:.1f}%"

    concentration_rows = [
        [
            "نسبة أعلى مصدر",
            top_share(source_counts, 1),
            by_source[0].get("key") if by_source else "—",
        ],
        ["نسبة أعلى 3 مصادر", top_share(source_counts, 3), "مؤشر تركّز المصادر"],
        [
            "نسبة أعلى مضيف",
            top_share(host_counts, 1),
            top_hosts[0].get("key") if top_hosts else "—",
        ],
        ["نسبة أعلى 3 مضيفين", top_share(host_counts, 3), "مؤشر تركّز الأصول"],
        [
            "نسبة أعلى قاعدة",
            top_share(rule_counts, 1),
            top_rules[0].get("key") if top_rules else "—",
        ],
    ]
    _, _, row = _write_table(
        ws,
        row,
        ["المؤشر", "النسبة", "التفسير"],
        concentration_rows,
        title="تركّز القيم",
        widths=[38, 18, 58, 18, 18, 18],
        max_last_col=6,
    )

    severity_total = sum(
        int(item.get("count", 0) or 0) for item in analysis.get("by_severity") or []
    )
    severity_rows = [
        [
            item.get("key"),
            _num(item.get("count", 0)),
            f"{(int(item.get('count', 0) or 0) / severity_total * 100) if severity_total else 0:.1f}%",
        ]
        for item in analysis.get("by_severity") or []
    ]
    _, _, row = _write_table(
        ws,
        row,
        ["الخطورة", "العدد", "النسبة"],
        severity_rows,
        title="الإحصاء حسب الخطورة",
        widths=[38, 18, 18, 58, 18, 18],
        severity_col=0,
        number_cols={1},
        max_last_col=6,
    )

    alert_rows = data.get("alerts") or []
    risk_scores = [
        float(alert.get("risk_score"))
        for alert in alert_rows
        if isinstance(alert.get("risk_score"), (int, float))
    ]
    severity_alerts = {
        _severity_key(item.get("key")): int(item.get("count", 0) or 0)
        for item in analysis.get("alerts_by_severity") or []
    }
    alert_stats = [
        ["إجمالي التنبيهات", _num(total_alerts), "كل التنبيهات في النطاق"],
        [
            "حرجة",
            _num(severity_alerts.get("critical", 0) + severity_alerts.get("حرج", 0)),
            "تتطلب استجابة فورية",
        ],
        [
            "مرتفعة",
            _num(severity_alerts.get("high", 0) + severity_alerts.get("مرتفع", 0)),
            "مراجعة عاجلة",
        ],
        [
            "متوسطة",
            _num(severity_alerts.get("medium", 0) + severity_alerts.get("متوسط", 0)),
            "متابعة دورية",
        ],
        [
            "منخفضة",
            _num(severity_alerts.get("low", 0) + severity_alerts.get("منخفض", 0)),
            "مراقبة روتينية",
        ],
        [
            "متوسط سكور المخاطر",
            f"{(sum(risk_scores) / len(risk_scores)) if risk_scores else 0:.1f}",
            "من التنبيهات المفصلة",
        ],
        ["أعلى سكور مخاطر", f"{max(risk_scores) if risk_scores else 0:.1f}", "أخطر تنبيه مضمن"],
        [
            "تنبيهات تجاوزت SLA",
            _num(sum(1 for alert in alert_rows if alert.get("sla_breached"))),
            "حسب حالة SLA",
        ],
    ]
    _write_table(
        ws,
        row,
        ["مؤشر التنبيهات", "القيمة", "الشرح"],
        alert_stats,
        title="إحصاءات التنبيهات",
        widths=[38, 18, 18, 58, 18, 18],
        number_cols={1},
        max_last_col=6,
    )
    return ws


def _source_sheet(wb: Workbook, data: dict[str, Any]) -> tuple[Any, int, int]:
    ws = wb.create_sheet(_safe_title("المصادر"))
    row = _init_sheet(
        ws,
        "تحليل المصادر والفئات",
        "من أين تأتي السجلات، وما الفئات والأفعال الأكثر تكراراً؟",
        5,
    )
    _set_widths(ws, [34, 14, 14, 28, 30])
    analysis = data.get("analysis") or {}
    total = int((analysis.get("totals") or {}).get("events", 0) or 0)
    header, last, row = _write_table(
        ws,
        row,
        ["المصدر", "العدد", "النسبة"],
        _source_rows(analysis.get("by_source") or [], total),
        title="التوزيع حسب المصدر",
        widths=[34, 14, 14, 28, 30],
        number_cols={1},
        max_last_col=5,
    )
    _add_bar_chart(
        ws,
        ws,
        header,
        last,
        anchor=f"A{row + 1}",
        title="الأحداث حسب المصدر",
        color=ACCENT,
        width=22,
        height=8,
    )
    row += 18
    _, _, row = _write_table(
        ws,
        row,
        ["الفئة", "العدد", "النسبة"],
        _source_rows(analysis.get("by_category") or [], total),
        title="التوزيع حسب الفئة",
        widths=[34, 14, 14, 28, 30],
        number_cols={1},
        max_last_col=5,
    )
    _, _, row = _write_table(
        ws,
        row,
        ["الفعل", "العدد", "النسبة"],
        _source_rows(analysis.get("by_action") or [], total),
        title="أعلى الأفعال الأمنية",
        widths=[34, 14, 14, 28, 30],
        number_cols={1},
        max_last_col=5,
    )
    return ws, header, last


def _severity_sheet(
    wb: Workbook, data: dict[str, Any]
) -> tuple[Any, tuple[Any, int, int], tuple[Any, int, int]]:
    ws = wb.create_sheet(_safe_title("الخطورة والجودة"))
    row = _init_sheet(
        ws,
        "تحليل الخطورة وجودة المعالجة",
        "توزيع الأحداث والتنبيهات حسب الخطورة، ونسبة اكتمال المعالجة.",
        5,
    )
    _set_widths(ws, [30, 14, 14, 28, 34])
    analysis = data.get("analysis") or {}
    total = int((analysis.get("totals") or {}).get("events", 0) or 0)
    severity_header, severity_last, row = _write_table(
        ws,
        row,
        ["الخطورة", "العدد", "النسبة"],
        _source_rows(analysis.get("by_severity") or [], total),
        title="توزيع أحداث السجلات حسب الخطورة",
        widths=[30, 14, 14, 28, 34],
        severity_col=0,
        number_cols={1},
        max_last_col=5,
    )
    _add_pie_chart(
        ws,
        ws,
        severity_header,
        severity_last,
        anchor=f"A{row + 1}",
        title="توزيع الأحداث حسب الخطورة",
        doughnut=True,
        width=13,
        height=9,
    )
    row += 19
    quality_header, quality_last, row = _write_table(
        ws,
        row,
        ["جودة المعالجة", "العدد", "النسبة"],
        _source_rows(analysis.get("by_quality") or [], total),
        title="جودة المعالجة",
        widths=[30, 14, 14, 28, 34],
        number_cols={1},
        max_last_col=5,
    )
    _add_pie_chart(
        ws,
        ws,
        quality_header,
        quality_last,
        anchor=f"A{row + 1}",
        title="جودة المعالجة",
        doughnut=False,
        width=13,
        height=9,
    )
    row += 19
    alert_total = int((analysis.get("totals") or {}).get("alerts", 0) or 0)
    _write_table(
        ws,
        row,
        ["خطورة التنبيه", "العدد", "النسبة"],
        _source_rows(analysis.get("alerts_by_severity") or [], alert_total),
        title="توزيع التنبيهات حسب الخطورة",
        widths=[30, 14, 14, 28, 34],
        severity_col=0,
        number_cols={1},
        max_last_col=5,
    )
    return ws, (ws, severity_header, severity_last), (ws, quality_header, quality_last)


def _timeline_sheet(wb: Workbook, data: dict[str, Any]) -> tuple[Any, int, int]:
    ws = wb.create_sheet(_safe_title("التحليل الزمني"))
    row = _init_sheet(
        ws,
        "التحليل الزمني المفهرس",
        "الأحداث والتنبيهات عبر الفترات — الاتجاه والذروة واضحة في الرسم.",
        5,
    )
    _set_widths(ws, [22, 14, 16, 40, 20])
    periods = (data.get("analysis") or {}).get("periods") or []
    active = [
        bucket
        for bucket in periods
        if int(bucket.get("events", 0) or 0) or int(bucket.get("alerts", 0) or 0)
    ]
    selected = (active or periods)[-80:]
    rows = []
    for bucket in selected:
        sources = sorted((bucket.get("by_source") or {}).items(), key=lambda item: -item[1])
        rows.append(
            [
                bucket.get("period", "—"),
                int(bucket.get("events", 0) or 0),
                int(bucket.get("alerts", 0) or 0),
                ", ".join(f"{key}: {_num(value)}" for key, value in sources[:3]) or "—",
                ", ".join(
                    f"{key}: {_num(value)}"
                    for key, value in sorted(
                        (bucket.get("by_severity") or {}).items(), key=lambda item: -item[1]
                    )[:2]
                )
                or "—",
            ]
        )
    header, last, row = _write_table(
        ws,
        row,
        ["الفترة", "الأحداث", "التنبيهات", "أعلى المصادر", "أعلى الخطورة"],
        rows,
        title="الفترات المفهرسة",
        widths=[22, 14, 16, 40, 20],
        number_cols={1, 2},
        max_last_col=5,
    )
    _add_line_chart(
        ws,
        ws,
        header,
        last,
        anchor=f"A{row + 1}",
        title="اتجاه الأحداث والتنبيهات",
        width=24,
        height=9,
    )
    return ws, header, last


def _top_values_sheet(wb: Workbook, data: dict[str, Any]) -> dict[str, tuple[Any, int, int]]:
    ws = wb.create_sheet(_safe_title("الأعلى"))
    row = _init_sheet(
        ws,
        "أعلى القيم والتكرارات",
        "المضيفون وعناوين IP والقواعد الأكثر حركة — مع رسوم مقارنة.",
        5,
    )
    _set_widths(ws, [34, 14, 14, 28, 30])
    analysis = data.get("analysis") or {}
    total = int((analysis.get("totals") or {}).get("events", 0) or 0)
    ranges: dict[str, tuple[Any, int, int]] = {}
    sections = [
        ("top_hosts", "أعلى المضيفين", "المضيف", ACCENT),
        ("top_source_ips", "أعلى عناوين المصدر", "عنوان IP", ACCENT2),
        ("top_destination_ips", "أعلى عناوين الوجهة", "عنوان الوجهة", INFO),
        ("top_rules", "أعلى قواعد الكشف", "القاعدة", NEON),
    ]
    for key, title, key_label, color in sections:
        header, last, row = _write_table(
            ws,
            row,
            [key_label, "العدد", "النسبة"],
            _top_rows(analysis.get(key) or [], total),
            title=title,
            widths=[34, 14, 14, 28, 30],
            number_cols={1},
            max_last_col=5,
        )
        ranges[key] = (ws, header, last)
        _add_bar_chart(
            ws,
            ws,
            header,
            last,
            anchor=f"A{row + 1}",
            title=title,
            color=color,
            width=20,
            height=7,
        )
        row += 17
    alert_total = int((analysis.get("totals") or {}).get("alerts", 0) or 0)
    header, last, row = _write_table(
        ws,
        row,
        ["قاعدة التنبيه", "العدد", "النسبة"],
        _top_rows(analysis.get("top_alert_rules") or [], alert_total),
        title="أعلى قواعد التنبيه",
        widths=[34, 14, 14, 28, 30],
        number_cols={1},
        max_last_col=5,
    )
    ranges["top_alert_rules"] = (ws, header, last)
    return ranges


def _alert_sheet(wb: Workbook, data: dict[str, Any]) -> Any:
    ws = wb.create_sheet(_safe_title("التنبيهات"))
    row = _init_sheet(
        ws,
        "التنبيهات الأمنية",
        "توزيع الحالة والخطورة، ثم تفصيل كل تنبيه مع اللون التحليلي.",
        8,
    )
    _set_widths(ws, [20, 14, 14, 16, 16, 14, 18, 18])
    analysis = data.get("analysis") or {}
    alert_total = int((analysis.get("totals") or {}).get("alerts", 0) or 0)
    _, _, row = _write_table(
        ws,
        row,
        ["الخطورة", "العدد", "النسبة"],
        _source_rows(analysis.get("alerts_by_severity") or [], alert_total),
        title="توزيع التنبيهات حسب الخطورة",
        widths=[20, 14, 14, 16, 16, 14, 18, 18],
        severity_col=0,
        number_cols={1},
        max_last_col=8,
    )
    _, _, row = _write_table(
        ws,
        row,
        ["الحالة", "العدد", "النسبة"],
        _source_rows(analysis.get("alerts_by_status") or [], alert_total),
        title="توزيع التنبيهات حسب الحالة",
        widths=[20, 14, 14, 16, 16, 14, 18, 18],
        number_cols={1},
        max_last_col=8,
    )
    rows = [
        [
            _short(alert.get("alert_id"), 22),
            _short(alert.get("title"), 60),
            alert.get("severity"),
            alert.get("risk_score"),
            alert.get("status"),
            alert.get("occurrence_count", 0),
            _dt(alert.get("first_seen")),
            _short(alert.get("asset_host") or alert.get("source_ip") or "—", 22),
        ]
        for alert in (data.get("alerts") or [])[:1000]
    ]
    _write_table(
        ws,
        row,
        [
            "المعرّف",
            "العنوان",
            "الخطورة",
            "المخاطر",
            "الحالة",
            "التكرار",
            "أول ظهور",
            "الأصل/المصدر",
        ],
        rows,
        title="تفاصيل التنبيهات",
        widths=[20, 46, 14, 12, 14, 12, 18, 22],
        severity_col=2,
        number_cols={3, 5},
        max_last_col=8,
    )
    if len(data.get("alerts") or []) > 1000:
        note_row = ws.max_row + 2
        ws.merge_cells(start_row=note_row, start_column=1, end_row=note_row, end_column=8)
        cell = ws.cell(
            row=note_row, column=1, value="تم اقتطاع الجدول إلى 1000 تنبيه في ملف Excel."
        )
        cell.font = _font(9, False, BODY_MUTED)
        cell.alignment = _align()
    return ws


def _records_sheet(wb: Workbook, data: dict[str, Any]) -> Any:
    ws = wb.create_sheet(_safe_title("السجلات التفصيلية"))
    row = _init_sheet(
        ws,
        "السجلات التفصيلية",
        "السجلات الموحّدة كما تخرج من المنصة — قابلة للفلترة والترتيب.",
        8,
    )
    _set_widths(ws, [20, 16, 20, 18, 14, 16, 60, 24])
    report_type = data.get("report_type")
    records = data.get("records") or []
    if report_type == "p2":
        headers = ["الحدث", "الوقت", "المصدر", "الوجهة", "القاعدة", "التكتيك", "التقنية", "الرسالة"]
        rows = []
        for record in records:
            mitre = record.get("mitre") or {}
            techniques = [
                " / ".join(part for part in (item.get("id"), item.get("name")) if part)
                for item in mitre.get("techniques") or []
            ]
            rows.append(
                [
                    _short(record.get("event_id"), 20),
                    _dt(record.get("@timestamp")),
                    _short((record.get("source") or {}).get("ip"), 18),
                    _short((record.get("destination") or {}).get("ip"), 18),
                    _short(
                        (record.get("rule") or {}).get("name")
                        or (record.get("rule") or {}).get("id"),
                        28,
                    ),
                    _short(" | ".join(mitre.get("tactics") or []), 28),
                    _short(" | ".join(techniques), 40),
                    _short(record.get("message"), 70),
                ]
            )
        severity_col = None
    elif report_type == "p3":
        headers = ["الحدث", "الوقت", "الجهاز", "الملف", "SHA256", "العملية", "التأخير", "الرسالة"]
        rows = []
        for record in records:
            file_data = record.get("file") or {}
            process = record.get("process") or {}
            hash_data = file_data.get("hash") if isinstance(file_data.get("hash"), dict) else {}
            timeline = record.get("_forensic_timeline") or {}
            rows.append(
                [
                    _short(record.get("event_id"), 20),
                    _dt(record.get("@timestamp")),
                    _short((record.get("host") or {}).get("name"), 20),
                    _short(file_data.get("name"), 26),
                    _short((hash_data or {}).get("sha256"), 24),
                    _short(process.get("name"), 24),
                    timeline.get("latency_seconds", "—"),
                    _short(record.get("message"), 70),
                ]
            )
        severity_col = None
    else:
        headers = [
            "الوقت",
            "المصدر",
            "المضيف",
            "IP المصدر",
            "الخطورة",
            "القاعدة",
            "الرسالة",
            "المعرّف",
        ]
        rows = [
            [
                _dt(record.get("timestamp")),
                _short(record.get("source_type"), 16),
                _short(record.get("hostname"), 20),
                _short(record.get("source_ip"), 18),
                _short(record.get("severity_label") or record.get("severity"), 12),
                _short(record.get("rule_id"), 16),
                _short(record.get("message"), 80),
                _short(record.get("event_id"), 24),
            ]
            for record in records
        ]
        severity_col = 4
    header, _last, _ = _write_table(
        ws,
        row,
        headers,
        rows,
        title=f"السجلات ({_num(len(rows))})",
        widths=[20, 16, 20, 18, 14, 16, 60, 24],
        severity_col=severity_col,
        max_last_col=8,
    )
    ws.freeze_panes = f"A{header + 1}"
    return ws


def _record_form_sheet(wb: Workbook, data: dict[str, Any]) -> Any:
    ws = wb.create_sheet(_safe_title("نموذج السجل"))
    row = _init_sheet(
        ws,
        "نموذج السجل الموحّد",
        "الحقول والأسماء والأنواع التي تخرج بها كل الصيغ — نفس العقد في PDF وExcel.",
        5,
    )
    _set_widths(ws, [30, 28, 18, 14, 60])
    rows = [
        [
            field.get("label"),
            field.get("name"),
            field.get("type"),
            "نعم" if field.get("required") else "لا",
            field.get("description", ""),
        ]
        for field in data.get("record_form") or []
    ]
    _write_table(
        ws,
        row,
        ["الحقل", "الاسم", "النوع", "مطلوب", "الوصف"],
        rows,
        title="عقد الحقول الموحّدة",
        widths=[30, 28, 18, 14, 60],
        max_last_col=5,
    )
    return ws


def _handoff_sheet(wb: Workbook, data: dict[str, Any]) -> Any:
    ws = wb.create_sheet(_safe_title("التسليم"))
    row = _init_sheet(
        ws,
        "حالة التسليم إلى المنصات",
        "الاشتراكات والقنوات والصيغ وآخر تسليم — حالة كل مستهلك مستقلة.",
        9,
    )
    _set_widths(ws, [16, 16, 26, 22, 14, 12, 16, 22, 12])
    rows = []
    for item in (data.get("analysis") or {}).get("handoff") or []:
        rows.append(
            [
                item.get("consumer"),
                item.get("resource") or "events",
                _short(item.get("name"), 34),
                _short(item.get("channel"), 26),
                item.get("format"),
                "نشط" if item.get("is_active") else "معطّل",
                item.get("last_status"),
                _dt(item.get("last_delivery_at")),
                item.get("consecutive_failures", 0),
            ]
        )
    _write_table(
        ws,
        row,
        [
            "المستهلك",
            "المورد",
            "الاشتراك",
            "القناة",
            "الصيغة",
            "الحالة",
            "آخر حالة",
            "آخر تسليم",
            "فشل متتالٍ",
        ],
        rows,
        title="اشتراكات التسليم",
        widths=[16, 16, 26, 22, 14, 12, 16, 22, 12],
        status_col=5,
        number_cols={8},
        max_last_col=9,
    )
    return ws


def _specialized_sheet(wb: Workbook, data: dict[str, Any]) -> Any | None:
    report_type = data.get("report_type")
    analysis = data.get("analysis") or {}
    if report_type == "p2":
        ws = wb.create_sheet(_safe_title("P2 MITRE"))
        row = _init_sheet(
            ws,
            "تكتيكات وتقنيات MITRE ATT&CK",
            "مخرجات المنصة 2 — صيد التهديدات وتوزيع التكتيكات والتقنيات.",
            5,
        )
        _set_widths(ws, [40, 14, 14, 28, 30])
        mitre = analysis.get("mitre") or {}
        header, last, row = _write_table(
            ws,
            row,
            ["التكتيك", "العدد"],
            [
                [item.get("key"), int(item.get("count", 0) or 0)]
                for item in mitre.get("tactics") or []
            ],
            title="التكتيكات",
            widths=[40, 14, 14, 28, 30],
            number_cols={1},
            max_last_col=5,
        )
        _add_bar_chart(
            ws,
            ws,
            header,
            last,
            anchor=f"A{row + 1}",
            title="التكتيكات الأكثر تكراراً",
            color=ACCENT2,
            width=22,
            height=8,
        )
        row += 18
        header, last, row = _write_table(
            ws,
            row,
            ["التقنية", "العدد"],
            [
                [item.get("key"), int(item.get("count", 0) or 0)]
                for item in mitre.get("techniques") or []
            ],
            title="التقنيات",
            widths=[40, 14, 14, 28, 30],
            number_cols={1},
            max_last_col=5,
        )
        _add_bar_chart(
            ws,
            ws,
            header,
            last,
            anchor=f"A{row + 1}",
            title="التقنيات الأكثر تكراراً",
            color=HIGH,
            width=22,
            height=8,
        )
        row += 18
        ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=5)
        cell = ws.cell(
            row=row, column=1, value=f"عدد مؤشرات التهديد: {_num(mitre.get('indicator_count', 0))}"
        )
        cell.font = _font(11, True, ACCENT_DARK)
        cell.alignment = _align()
        return ws
    if report_type == "p3":
        ws = wb.create_sheet(_safe_title("P3 الجنائي"))
        row = _init_sheet(
            ws,
            "التحليل الجنائي والملفات والعمليات",
            "مخرجات المنصة 3 — الملفات والعمليات والتسلسل الزمني.",
            5,
        )
        _set_widths(ws, [36, 14, 14, 28, 30])
        forensics = analysis.get("forensics") or {}
        header, last, row = _write_table(
            ws,
            row,
            ["الملف", "العدد"],
            [
                [item.get("key"), int(item.get("count", 0) or 0)]
                for item in forensics.get("files") or []
            ],
            title="الملفات",
            widths=[36, 14, 14, 28, 30],
            number_cols={1},
            max_last_col=5,
        )
        _add_bar_chart(
            ws,
            ws,
            header,
            last,
            anchor=f"A{row + 1}",
            title="الملفات الأكثر ظهوراً",
            color=ACCENT,
            width=22,
            height=8,
        )
        row += 18
        header, last, row = _write_table(
            ws,
            row,
            ["العملية", "العدد"],
            [
                [item.get("key"), int(item.get("count", 0) or 0)]
                for item in forensics.get("processes") or []
            ],
            title="العمليات",
            widths=[36, 14, 14, 28, 30],
            number_cols={1},
            max_last_col=5,
        )
        _add_bar_chart(
            ws,
            ws,
            header,
            last,
            anchor=f"A{row + 1}",
            title="العمليات الأكثر ظهوراً",
            color=NEON,
            width=22,
            height=8,
        )
        row += 18
        header, last, row = _write_table(
            ws,
            row,
            ["SHA256", "العدد"],
            [
                [item.get("key"), int(item.get("count", 0) or 0)]
                for item in forensics.get("hashes") or []
            ],
            title="البصمات (Hashes)",
            widths=[60, 14, 14, 28, 30],
            number_cols={1},
            max_last_col=5,
        )
        row += 1
        ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=5)
        cell = ws.cell(
            row=row,
            column=1,
            value=(
                f"متوسط تأخير الاستقبال: {forensics.get('average_latency_seconds', '—')} ثانية — "
                f"أقصى تأخير: {forensics.get('max_latency_seconds', '—')} ثانية — "
                f"عينات الأحداث: {_num(forensics.get('sampled_events', 0))}"
            ),
        )
        cell.font = _font(11, True, ACCENT_DARK)
        cell.alignment = _align()
        return ws
    return None


def _legend_sheet(wb: Workbook, data: dict[str, Any]) -> Any:
    ws = wb.create_sheet(_safe_title("المسرد والمنهجية"))
    row = _init_sheet(
        ws,
        "المسرد والمنهجية",
        "كيف تقرأ هذا المصنف، ومعنى الألوان والرموز ومصدر كل رقم.",
        4,
    )
    _set_widths(ws, [28, 70, 56, 20])
    legend = [
        ["حرج", "أعلى خطورة — يتطلب استجابة فورية", "أحمر"],
        ["مرتفع", "خطورة عالية — مراجعة عاجلة", "برتقالي"],
        ["متوسط", "خطورة متوسطة — متابعة ضمن الدورة", "أصفر"],
        ["منخفض", "خطورة منخفضة — مراقبة روتينية", "أخضر"],
        ["معلوماتي", "سياق أو معلومة لا تتطلب إجراءً", "أزرق"],
    ]
    _, _, row = _write_table(
        ws,
        row,
        ["التصنيف", "المعنى", "اللون"],
        legend,
        title="مسرد الخطورة",
        widths=[28, 70, 56, 20],
        max_last_col=4,
    )
    row += 1
    _, _, row = _write_table(
        ws,
        row,
        ["المصدر", "الوصف"],
        [
            ["نموذج السجل الموحّد", "كل الأحداث تمرّ عبر نفس الحقول قبل التصدير."],
            ["محرك القواعد", "التنبيهات مشتقة من قواعد الكشف وقد تحمل حالة وسكور مخاطر."],
            ["التسليم", "كل اشتراك مستقل؛ تعطيل اشتراك لا يؤثر على غيره."],
            ["التحليل الزمني", "الفترات مبنية على مستوى التفصيل المختار (ساعة/يوم/أسبوع/شهر)."],
        ],
        title="مصادر البيانات",
        widths=[28, 90, 56, 20],
        max_last_col=4,
    )
    row += 1
    _section(ws, row, "ملاحظات مهمة", 4)
    row += 1
    notes = [
        "كل الرسوم في هذا المصنف أصلية وقابلة للتحرير من داخل Excel.",
        "الألوان داخل الجداول مرتبطة بتصنيف الخطورة وليست تنسيقاً عشوائياً.",
        "الأرقام محسوبة لحظة توليد التقرير من نفس استعلامات السجلات والتسليم.",
        "النسخة الاحتياطية ZIP تحفظ الأحداث والتنبيهات والبيانات الوصفية كما هي.",
    ]
    for note in notes:
        ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=4)
        cell = ws.cell(row=row, column=1, value=f"• {note}")
        cell.font = _font(10, False, BODY_TEXT)
        cell.alignment = _align()
        for column in range(1, 5):
            ws.cell(row=row, column=column).fill = _fill(LIGHT)
            ws.cell(row=row, column=column).border = _border()
        ws.row_dimensions[row].height = 22
        row += 1
    return ws


def render_report_xlsx(data: dict[str, Any]) -> bytes:
    wb = Workbook()
    source_ws, source_header, source_last = _source_sheet(wb, data)
    _, severity_range, quality_range = _severity_sheet(wb, data)
    timeline_ws, timeline_header, timeline_last = _timeline_sheet(wb, data)
    top_ranges = _top_values_sheet(wb, data)
    summary_ws = _summary_sheet(wb, data)
    statistics_ws = _statistics_sheet(wb, data)
    _alert_sheet(wb, data)
    _records_sheet(wb, data)
    _record_form_sheet(wb, data)
    _handoff_sheet(wb, data)
    _specialized_sheet(wb, data)
    _legend_sheet(wb, data)
    wb.move_sheet(summary_ws, offset=-(wb.index(summary_ws) - 1))
    wb.move_sheet(statistics_ws, offset=-(wb.index(statistics_ws) - 2))

    ranges = {
        "source": (source_ws, source_header, source_last),
        "severity": severity_range,
        "quality": quality_range,
        "timeline": (timeline_ws, timeline_header, timeline_last),
        "top_hosts": top_ranges["top_hosts"],
    }
    _dashboard_sheet(wb, data, ranges)

    wb.properties.title = data.get("title", "SIME Report")
    wb.properties.creator = "SIME — SOC Platform"
    wb.properties.subject = "تقرير تحليلي موحّد للسجلات والأحداث والتنبيهات"
    wb.properties.description = (
        "مصنف Excel متعدد الأوراق يضم لوحة مؤشرات ورسوماً أصلية وجداول تفصيلية."
    )

    buffer = io.BytesIO()
    wb.save(buffer)
    return buffer.getvalue()
