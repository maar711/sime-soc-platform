"""مُصدِّر PDF احترافي لتقارير SIME.

التصميم مقسّم إلى: غلاف داكن بهوية المنصة، فهرس مرقّم، بطاقة تقرير،
مؤشرات KPI، رسوم توزيع/اتجاه/خطورة مرسومة أصلاً (لا صور)، جداول
تفصيلية قابلة للتقسيم، وتذييل ثابت لكل صفحة.
"""

from __future__ import annotations

import io
from functools import lru_cache
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    Flowable,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

PAGE_W, PAGE_H = A4
MARGIN_X = 15 * mm
CONTENT_W = PAGE_W - 2 * MARGIN_X

DEEP = colors.HexColor("#070D16")
INK = colors.HexColor("#0B1622")
SURFACE = colors.HexColor("#111E2E")
MUTED = colors.HexColor("#5A6B80")
SOFT_MUTED = colors.HexColor("#8A99AD")
PAGE_BG = colors.HexColor("#F4F7FB")
SOFT = colors.HexColor("#EEF3F9")
BORDER = colors.HexColor("#D7E1EC")
WHITE = colors.white

ACCENT = colors.HexColor("#00B8D9")
ACCENT_BRIGHT = colors.HexColor("#00E5FF")
ACCENT2 = colors.HexColor("#D61F9E")
ACCENT2_BRIGHT = colors.HexColor("#FF2BD6")
NEON = colors.HexColor("#0FA968")
CRITICAL = colors.HexColor("#E6395B")
HIGH = colors.HexColor("#F07A2A")
MEDIUM = colors.HexColor("#D9A400")
LOW = colors.HexColor("#0E9F6E")
INFO = colors.HexColor("#4F6BED")

TABLE_HEADER = colors.HexColor("#0B3B4A")
TABLE_TEXT = colors.HexColor("#123A5A")
TABLE_TEXT_MUTED = colors.HexColor("#415A70")

SEVERITY_TEXT = {
    "critical": colors.HexColor("#C0273E"),
    "high": colors.HexColor("#B45309"),
    "medium": colors.HexColor("#8A6400"),
    "low": colors.HexColor("#0A6B3A"),
    "info": colors.HexColor("#1E3A8A"),
    "informational": colors.HexColor("#1E3A8A"),
    "warning": colors.HexColor("#8A6400"),
    "error": colors.HexColor("#C0273E"),
    "حرج": colors.HexColor("#C0273E"),
    "مرتفع": colors.HexColor("#B45309"),
    "متوسط": colors.HexColor("#8A6400"),
    "منخفض": colors.HexColor("#0A6B3A"),
    "معلوماتي": colors.HexColor("#1E3A8A"),
}

SEVERITY_FILL = {
    "critical": colors.HexColor("#FDECEF"),
    "high": colors.HexColor("#FFF1E5"),
    "medium": colors.HexColor("#FFF8E1"),
    "low": colors.HexColor("#E8F7F0"),
    "info": colors.HexColor("#EAF0FF"),
    "informational": colors.HexColor("#EAF0FF"),
    "warning": colors.HexColor("#FFF8E1"),
    "error": colors.HexColor("#FDECEF"),
    "حرج": colors.HexColor("#FDECEF"),
    "مرتفع": colors.HexColor("#FFF1E5"),
    "متوسط": colors.HexColor("#FFF8E1"),
    "منخفض": colors.HexColor("#E8F7F0"),
    "معلوماتي": colors.HexColor("#EAF0FF"),
}

SEVERITY_COLORS = {
    "critical": CRITICAL,
    "high": HIGH,
    "medium": MEDIUM,
    "low": LOW,
    "informational": INFO,
    "info": INFO,
    "warning": MEDIUM,
    "error": CRITICAL,
}

FONT_CANDIDATES = [
    (
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    ),
    ("C:/Windows/Fonts/tahoma.ttf", "C:/Windows/Fonts/tahomabd.ttf"),
    ("C:/Windows/Fonts/arial.ttf", "C:/Windows/Fonts/arialbd.ttf"),
    ("C:/Windows/Fonts/Cairo-Regular.ttf", "C:/Windows/Fonts/Cairo-Bold.ttf"),
    (
        "/usr/share/fonts/truetype/noto/NotoNaskhArabic-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoNaskhArabic-Bold.ttf",
    ),
    (
        "/usr/share/fonts/truetype/noto/NotoSansArabic-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSansArabic-Bold.ttf",
    ),
    (
        "/usr/share/fonts/truetype/amiri/Amiri-Regular.ttf",
        "/usr/share/fonts/truetype/amiri/Amiri-Bold.ttf",
    ),
    (
        "/usr/share/fonts/truetype/hosny-amiri/Amiri-Regular.ttf",
        "/usr/share/fonts/truetype/hosny-amiri/Amiri-Bold.ttf",
    ),
    (
        "/usr/share/fonts/truetype/cairo/Cairo-Regular.ttf",
        "/usr/share/fonts/truetype/cairo/Cairo-Bold.ttf",
    ),
    ("C:/Windows/Fonts/Amiri-Regular.ttf", "C:/Windows/Fonts/Amiri-Bold.ttf"),
]


@lru_cache(maxsize=1)
def _fonts() -> tuple[str, str]:
    for regular, bold in FONT_CANDIDATES:
        if Path(regular).is_file():
            pdfmetrics.registerFont(TTFont("SIME-Report", regular))
            pdfmetrics.registerFont(TTFont("SIME-Report-Bold", bold if Path(bold).is_file() else regular))
            return "SIME-Report", "SIME-Report-Bold"
    return "Helvetica", "Helvetica-Bold"


def _rtl(value: Any) -> str:
    text = "" if value is None else str(value)
    if not text:
        return ""
    if not any("\u0600" <= char <= "\u06FF" for char in text):
        return text
    try:
        import arabic_reshaper
        from bidi.algorithm import get_display

        return get_display(arabic_reshaper.reshape(text))
    except Exception:
        return text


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


def _severity_color(key: Any) -> colors.Color:
    return SEVERITY_COLORS.get(str(key).strip().lower(), MUTED)


def _severity_text_color(key: Any) -> colors.Color:
    return SEVERITY_TEXT.get(str(key).strip().lower(), TABLE_TEXT)


def _severity_fill_color(key: Any) -> colors.Color:
    return SEVERITY_FILL.get(str(key).strip().lower(), SOFT)


def _styles(font: str, bold: str) -> dict[str, ParagraphStyle]:
    return {
        "cover_kicker": ParagraphStyle(
            "cover_kicker", fontName=bold, fontSize=9, leading=13, textColor=ACCENT_BRIGHT, alignment=2
        ),
        "cover_title": ParagraphStyle(
            "cover_title", fontName=bold, fontSize=27, leading=36, textColor=WHITE, alignment=2, wordWrap="RTL"
        ),
        "cover_subtitle": ParagraphStyle(
            "cover_subtitle", fontName=font, fontSize=11, leading=19, textColor=SOFT_MUTED, alignment=2, wordWrap="RTL"
        ),
        "cover_meta": ParagraphStyle(
            "cover_meta", fontName=font, fontSize=8, leading=13, textColor=WHITE, alignment=2, wordWrap="RTL"
        ),
        "cover_meta_label": ParagraphStyle(
            "cover_meta_label", fontName=font, fontSize=7, leading=11, textColor=SOFT_MUTED, alignment=2, wordWrap="RTL"
        ),
        "h1": ParagraphStyle(
            "h1", fontName=bold, fontSize=14, leading=19, textColor=INK, alignment=2, wordWrap="RTL"
        ),
        "h2": ParagraphStyle(
            "h2", fontName=bold, fontSize=11, leading=16, textColor=INK, alignment=2, wordWrap="RTL"
        ),
        "body": ParagraphStyle(
            "body", fontName=font, fontSize=9, leading=15, textColor=INK, alignment=2, wordWrap="RTL"
        ),
        "muted": ParagraphStyle(
            "muted", fontName=font, fontSize=8, leading=13, textColor=MUTED, alignment=2, wordWrap="RTL"
        ),
        "cell": ParagraphStyle(
            "cell", fontName=font, fontSize=7.5, leading=10.5, textColor=TABLE_TEXT, alignment=2, wordWrap="RTL"
        ),
        "cell_left": ParagraphStyle(
            "cell_left", fontName=font, fontSize=7.5, leading=10.5, textColor=TABLE_TEXT, alignment=0, wordWrap="LTR"
        ),
        "head": ParagraphStyle(
            "head", fontName=bold, fontSize=7.5, leading=10.5, textColor=WHITE, alignment=2, wordWrap="RTL"
        ),
        "note": ParagraphStyle(
            "note", fontName=font, fontSize=8, leading=13, textColor=MUTED, alignment=2, wordWrap="RTL"
        ),
        "empty": ParagraphStyle(
            "empty", fontName=font, fontSize=9, leading=16, textColor=MUTED, alignment=2, wordWrap="RTL"
        ),
        "callout_title": ParagraphStyle(
            "callout_title", fontName=bold, fontSize=9.5, leading=14, textColor=WHITE, alignment=2, wordWrap="RTL"
        ),
        "callout_body": ParagraphStyle(
            "callout_body", fontName=font, fontSize=8.5, leading=14, textColor=WHITE, alignment=2, wordWrap="RTL"
        ),
    }


def _draw_cover(canvas: Any, doc: Any) -> None:
    font, bold = _fonts()
    canvas.saveState()
    canvas.setFillColor(DEEP)
    canvas.rect(0, 0, PAGE_W, PAGE_H, fill=1, stroke=0)

    for x in range(0, int(PAGE_W), 26):
        canvas.setStrokeColor(colors.Color(1, 1, 1, alpha=0.035))
        canvas.setLineWidth(0.35)
        canvas.line(x, 0, x, PAGE_H)
    for y in range(0, int(PAGE_H), 26):
        canvas.setStrokeColor(colors.Color(1, 1, 1, alpha=0.03))
        canvas.line(0, y, PAGE_W, y)

    canvas.setFillColor(colors.Color(0.0, 0.9, 1.0, alpha=0.055))
    canvas.circle(PAGE_W - 60, PAGE_H - 145, 175, fill=1, stroke=0)
    canvas.setFillColor(colors.Color(1.0, 0.17, 0.84, alpha=0.045))
    canvas.circle(70, 95, 130, fill=1, stroke=0)

    canvas.setFillColor(ACCENT_BRIGHT)
    canvas.rect(0, PAGE_H - 7, PAGE_W, 7, fill=1, stroke=0)
    canvas.setFillColor(ACCENT2_BRIGHT)
    canvas.rect(0, 0, PAGE_W * 0.46, 5, fill=1, stroke=0)
    canvas.setFillColor(ACCENT2_BRIGHT)
    canvas.rect(PAGE_W - 4, 70, 4, PAGE_H - 140, fill=1, stroke=0)

    canvas.setStrokeColor(colors.Color(0.0, 0.9, 1.0, alpha=0.35))
    canvas.setLineWidth(1.2)
    canvas.line(38, 115, 38, PAGE_H - 160)

    canvas.setFont(bold, 92)
    canvas.setFillColor(colors.Color(1, 1, 1, alpha=0.03))
    canvas.drawString(24, 105, "SIME")

    canvas.setFont(font, 7.5)
    canvas.setFillColor(SOFT_MUTED)
    canvas.drawRightString(PAGE_W - 36, 18, _rtl("سري — للاستخدام الداخلي · SOC Platform"))
    canvas.drawString(36, 18, "SIME · REPORT ENGINE v2")
    canvas.restoreState()


def _draw_page(canvas: Any, doc: Any, data: dict[str, Any], font: str, bold: str) -> None:
    canvas.saveState()
    canvas.setFillColor(PAGE_BG)
    canvas.rect(0, 0, PAGE_W, PAGE_H, fill=1, stroke=0)
    canvas.setFillColor(colors.Color(0.0, 0.72, 0.85, alpha=0.05))
    canvas.circle(PAGE_W - 40, PAGE_H - 30, 120, fill=1, stroke=0)
    canvas.setStrokeColor(ACCENT)
    canvas.setLineWidth(1.1)
    canvas.line(MARGIN_X, PAGE_H - 10 * mm, PAGE_W - MARGIN_X, PAGE_H - 10 * mm)
    canvas.setFont(bold, 7.2)
    canvas.setFillColor(MUTED)
    canvas.drawRightString(PAGE_W - MARGIN_X, PAGE_H - 8 * mm, _rtl(data.get("title", "تقرير SIME")))
    canvas.drawString(MARGIN_X, PAGE_H - 8 * mm, "SIME · SOC PLATFORM")
    canvas.setStrokeColor(BORDER)
    canvas.setLineWidth(0.6)
    canvas.line(MARGIN_X, 12 * mm, PAGE_W - MARGIN_X, 12 * mm)
    canvas.setFont(font, 7.2)
    canvas.setFillColor(MUTED)
    canvas.drawRightString(PAGE_W - MARGIN_X, 7 * mm, _rtl("سري — تقرير أمني داخلي"))
    canvas.drawString(MARGIN_X, 7 * mm, f"{doc.page:02d}")
    canvas.restoreState()


class SectionHeader(Flowable):
    def __init__(self, number: int, title: str, subtitle: str, font: str, bold: str) -> None:
        super().__init__()
        self.number = number
        self.title = title
        self.subtitle = subtitle
        self.font = font
        self.bold = bold
        self.width = CONTENT_W
        self.height = 34

    def wrap(self, avail_width: float, avail_height: float) -> tuple[float, float]:
        self.width = avail_width
        return avail_width, self.height

    def draw(self) -> None:
        canvas = self.canv
        canvas.setFillColor(ACCENT)
        canvas.roundRect(0, 14, 25, 17, 4, fill=1, stroke=0)
        canvas.setFillColor(WHITE)
        canvas.setFont(self.bold, 9)
        canvas.drawCentredString(12.5, 18.5, f"{self.number:02d}")
        canvas.setFillColor(INK)
        canvas.setFont(self.bold, 12.5)
        canvas.drawRightString(self.width, 17, _rtl(self.title))
        if self.subtitle:
            canvas.setFillColor(MUTED)
            canvas.setFont(self.font, 7.6)
            canvas.drawRightString(self.width, 6, _rtl(self.subtitle))
        canvas.setStrokeColor(ACCENT)
        canvas.setLineWidth(1.2)
        canvas.line(0, 1, self.width * 0.30, 1)


class KpiRow(Flowable):
    def __init__(self, items: list[tuple[str, str, colors.Color]], font: str, bold: str) -> None:
        super().__init__()
        self.items = items
        self.font = font
        self.bold = bold
        self.width = CONTENT_W
        self.height = 80

    def wrap(self, avail_width: float, avail_height: float) -> tuple[float, float]:
        self.width = avail_width
        return avail_width, self.height

    def draw(self) -> None:
        canvas = self.canv
        gap = 6
        card_w = (self.width - gap * (len(self.items) - 1)) / max(len(self.items), 1)
        for index, (value, label, color) in enumerate(self.items):
            x = self.width - card_w - index * (card_w + gap)
            canvas.setFillColor(SOFT)
            canvas.roundRect(x, 0, card_w, 72, 7, fill=1, stroke=0)
            canvas.setFillColor(color)
            canvas.roundRect(x, 0, card_w, 4, 2, fill=1, stroke=0)
            canvas.setFillColor(INK)
            canvas.setFont(self.bold, 18)
            canvas.drawCentredString(x + card_w / 2, 38, value)
            canvas.setFillColor(MUTED)
            canvas.setFont(self.font, 7.2)
            canvas.drawCentredString(x + card_w / 2, 14, _rtl(label))


class BarList(Flowable):
    def __init__(self, items: list[dict[str, Any]], font: str, bold: str, accent: colors.Color = ACCENT) -> None:
        super().__init__()
        self.items = items[:8]
        self.font = font
        self.bold = bold
        self.accent = accent
        self.width = CONTENT_W
        self.height = max(24, len(self.items) * 18 + 6)

    def wrap(self, avail_width: float, avail_height: float) -> tuple[float, float]:
        self.width = avail_width
        return avail_width, self.height

    def draw(self) -> None:
        canvas = self.canv
        if not self.items:
            canvas.setFillColor(MUTED)
            canvas.setFont(self.font, 8.5)
            canvas.drawRightString(self.width, self.height - 14, _rtl("لا توجد بيانات كافية لرسم التوزيع"))
            return
        maximum = max(int(item.get("count", 0)) for item in self.items) or 1
        bar_left = 8
        bar_right = self.width * 0.64
        bar_width = max(10, bar_right - bar_left)
        for index, item in enumerate(self.items):
            y = self.height - 15 - index * 18
            label = str(item.get("key", ""))
            value = int(item.get("count", 0))
            ratio = value / maximum
            canvas.setFillColor(INK)
            canvas.setFont(self.bold, 7.2)
            canvas.drawRightString(self.width, y, _rtl(_short(label, 30)))
            canvas.setFillColor(colors.HexColor("#DDE6F0"))
            canvas.roundRect(bar_left, y, bar_width, 6, 3, fill=1, stroke=0)
            fill_w = max(4, bar_width * ratio)
            canvas.setFillColor(self.accent)
            canvas.roundRect(bar_right - fill_w, y, fill_w, 6, 3, fill=1, stroke=0)
            canvas.setFillColor(MUTED)
            canvas.setFont(self.font, 7.2)
            canvas.drawString(bar_left, y - 1, _num(value))


class TrendChart(Flowable):
    def __init__(self, periods: list[dict[str, Any]], font: str, bold: str) -> None:
        super().__init__()
        self.periods = periods[-24:]
        self.font = font
        self.bold = bold
        self.width = CONTENT_W
        self.height = 180

    def wrap(self, avail_width: float, avail_height: float) -> tuple[float, float]:
        self.width = avail_width
        return avail_width, self.height

    def draw(self) -> None:
        canvas = self.canv
        left, right, top, bottom = 8, self.width - 4, self.height - 16, 26
        chart_w = right - left
        chart_h = top - bottom
        if not self.periods:
            canvas.setFillColor(MUTED)
            canvas.setFont(self.font, 9)
            canvas.drawCentredString(self.width / 2, self.height / 2, _rtl("لا توجد فترات لعرضها"))
            return
        max_events = max(int(item.get("events", 0)) for item in self.periods) or 1
        max_alerts = max(int(item.get("alerts", 0)) for item in self.periods) or 1
        step = chart_w / max(len(self.periods) - 1, 1)

        for index in range(5):
            y = bottom + chart_h * index / 4
            canvas.setStrokeColor(colors.Color(0, 0, 0, alpha=0.06))
            canvas.setLineWidth(0.4)
            canvas.line(left, y, right, y)

        def points(key: str, maximum: int) -> list[tuple[float, float]]:
            result = []
            for index, item in enumerate(self.periods):
                x = left + index * step
                y = bottom + chart_h * (int(item.get(key, 0)) / maximum)
                result.append((x, y))
            return result

        event_points = points("events", max_events)
        alert_points = points("alerts", max_alerts)

        fill = canvas.beginPath()
        fill.moveTo(event_points[0][0], bottom)
        for x, y in event_points:
            fill.lineTo(x, y)
        fill.lineTo(event_points[-1][0], bottom)
        fill.close()
        canvas.setFillColor(colors.Color(0.0, 0.72, 0.85, alpha=0.14))
        canvas.drawPath(fill, fill=1, stroke=0)

        canvas.setStrokeColor(ACCENT)
        canvas.setLineWidth(2.2)
        line = canvas.beginPath()
        line.moveTo(event_points[0][0], event_points[0][1])
        for x, y in event_points[1:]:
            line.lineTo(x, y)
        canvas.drawPath(line, fill=0, stroke=1)

        canvas.setStrokeColor(ACCENT2)
        canvas.setLineWidth(1.5)
        alert_line = canvas.beginPath()
        alert_line.moveTo(alert_points[0][0], alert_points[0][1])
        for x, y in alert_points[1:]:
            alert_line.lineTo(x, y)
        canvas.drawPath(alert_line, fill=0, stroke=1)

        for x, y in event_points:
            canvas.setFillColor(ACCENT)
            canvas.circle(x, y, 1.8, fill=1, stroke=0)
        for x, y in alert_points:
            canvas.setFillColor(ACCENT2)
            canvas.circle(x, y, 1.4, fill=1, stroke=0)

        canvas.setFont(self.font, 6.5)
        canvas.setFillColor(MUTED)
        label_step = max(1, len(self.periods) // 6)
        for index, item in enumerate(self.periods):
            if index % label_step == 0 or index == len(self.periods) - 1:
                x = left + index * step
                canvas.drawCentredString(x, 10, _short(item.get("period"), 11))
        canvas.setFont(self.font, 6.5)
        canvas.drawString(left, top + 2, _num(max_events))
        canvas.drawString(left, bottom - 9, "0")
        canvas.setFillColor(ACCENT)
        canvas.circle(right - 84, top + 4, 2, fill=1, stroke=0)
        canvas.setFillColor(MUTED)
        canvas.drawRightString(right - 89, top + 2, _rtl("الأحداث"))
        canvas.setFillColor(ACCENT2)
        canvas.circle(right - 34, top + 4, 2, fill=1, stroke=0)
        canvas.setFillColor(MUTED)
        canvas.drawRightString(right - 39, top + 2, _rtl("التنبيهات"))


class DonutChart(Flowable):
    def __init__(self, items: list[dict[str, Any]], font: str, bold: str) -> None:
        super().__init__()
        self.items = [item for item in items if int(item.get("count", 0)) > 0][:6]
        self.font = font
        self.bold = bold
        self.width = CONTENT_W
        self.height = 170

    def wrap(self, avail_width: float, avail_height: float) -> tuple[float, float]:
        self.width = avail_width
        return avail_width, self.height

    def draw(self) -> None:
        canvas = self.canv
        total = sum(int(item.get("count", 0)) for item in self.items)
        center_x = self.width * 0.30
        center_y = 85
        radius = 62
        if total <= 0:
            canvas.setFillColor(SOFT)
            canvas.circle(center_x, center_y, radius, fill=1, stroke=0)
            canvas.setFillColor(MUTED)
            canvas.setFont(self.font, 9)
            canvas.drawCentredString(center_x, center_y, _rtl("لا توجد بيانات"))
        else:
            start = 90
            for item in self.items:
                extent = 360 * int(item.get("count", 0)) / total
                canvas.setFillColor(_severity_color(item.get("key")))
                canvas.setStrokeColor(WHITE)
                canvas.setLineWidth(1)
                canvas.wedge(
                    center_x - radius,
                    center_y - radius,
                    center_x + radius,
                    center_y + radius,
                    start,
                    -extent,
                    stroke=1,
                    fill=1,
                )
                start -= extent
            canvas.setFillColor(PAGE_BG)
            canvas.circle(center_x, center_y, 34, fill=1, stroke=0)
            canvas.setFillColor(INK)
            canvas.setFont(self.bold, 17)
            canvas.drawCentredString(center_x, center_y + 2, _num(total))
            canvas.setFillColor(MUTED)
            canvas.setFont(self.font, 6.8)
            canvas.drawCentredString(center_x, center_y - 11, _rtl("إجمالي"))

        legend_x = self.width * 0.62
        for index, item in enumerate(self.items):
            y = self.height - 28 - index * 20
            color = _severity_color(item.get("key"))
            canvas.setFillColor(color)
            canvas.circle(legend_x, y + 3, 3.5, fill=1, stroke=0)
            canvas.setFillColor(INK)
            canvas.setFont(self.bold, 7.5)
            canvas.drawRightString(self.width, y, _rtl(str(item.get("key"))))
            canvas.setFillColor(MUTED)
            canvas.setFont(self.font, 7.5)
            value = int(item.get("count", 0))
            percent = (value / total * 100) if total else 0
            canvas.drawString(legend_x + 10, y, f"{_num(value)} · {percent:.0f}%")


class Callout(Flowable):
    def __init__(
        self,
        title: str,
        body: str,
        color: colors.Color,
        font: str,
        bold: str,
        width: float = CONTENT_W,
    ) -> None:
        super().__init__()
        self.title = title
        self.body = body
        self.color = color
        self.font = font
        self.bold = bold
        self.width = width
        self.height = 52

    def wrap(self, avail_width: float, avail_height: float) -> tuple[float, float]:
        self.width = avail_width
        return avail_width, self.height

    def draw(self) -> None:
        canvas = self.canv
        canvas.setFillColor(self.color)
        canvas.roundRect(0, 0, self.width, self.height, 8, fill=1, stroke=0)
        canvas.setFillColor(colors.Color(1, 1, 1, alpha=0.16))
        canvas.roundRect(0, 0, self.width, 4, 2, fill=1, stroke=0)
        canvas.setFillColor(WHITE)
        canvas.setFont(self.bold, 9)
        canvas.drawRightString(self.width - 12, self.height - 19, _rtl(self.title))
        canvas.setFont(self.font, 8)
        canvas.drawRightString(self.width - 12, 10, _rtl(_short(self.body, 120)))


class IndexGrid(Flowable):
    def __init__(self, items: list[dict[str, Any]], font: str, bold: str) -> None:
        super().__init__()
        self.items = items
        self.font = font
        self.bold = bold
        self.width = CONTENT_W
        self.height = 120

    def wrap(self, avail_width: float, avail_height: float) -> tuple[float, float]:
        self.width = avail_width
        rows = max(1, (len(self.items) + 1) // 2)
        self.height = max(60, rows * 28 + 8)
        return avail_width, self.height

    def draw(self) -> None:
        canvas = self.canv
        column_w = self.width / 2
        for index, item in enumerate(self.items):
            column = index % 2
            row = index // 2
            x = self.width - column * column_w
            y = self.height - 24 - row * 28
            canvas.setFillColor(SOFT)
            canvas.roundRect(x - column_w + 4, y - 8, column_w - 8, 22, 5, fill=1, stroke=0)
            canvas.setFillColor(ACCENT)
            canvas.roundRect(x - 26, y - 6, 22, 18, 4, fill=1, stroke=0)
            canvas.setFillColor(WHITE)
            canvas.setFont(self.bold, 8)
            canvas.drawCentredString(x - 15, y - 1, f"{int(item.get('no', index + 1)):02d}")
            canvas.setFillColor(INK)
            canvas.setFont(self.bold, 8.2)
            canvas.drawRightString(x - 34, y - 1, _rtl(_short(item.get("title"), 40)))


def _table(
    headers: list[str],
    rows: list[list[Any]],
    fractions: list[float],
    font: str,
    bold: str,
    *,
    header_bg: colors.Color = TABLE_HEADER,
    font_size: float = 7.5,
    repeat: int = 1,
    severity_columns: tuple[int, ...] = (),
) -> Table:
    cell_style = ParagraphStyle(
        "cell_dynamic",
        fontName=font,
        fontSize=font_size,
        leading=font_size + 3,
        alignment=2,
        textColor=TABLE_TEXT,
        wordWrap="RTL",
        splitLongWords=1,
    )
    head_style = ParagraphStyle(
        "head_dynamic",
        fontName=bold,
        fontSize=font_size,
        leading=font_size + 3,
        alignment=2,
        textColor=WHITE,
        wordWrap="RTL",
        splitLongWords=1,
    )
    severity_styles: dict[str, ParagraphStyle] = {}

    def severity_style(color: colors.Color) -> ParagraphStyle:
        name = f"cell_sev_{color.hexval()[2:]}"
        if name not in severity_styles:
            severity_styles[name] = ParagraphStyle(
                name,
                fontName=bold,
                fontSize=font_size,
                leading=font_size + 3,
                alignment=2,
                textColor=color,
                wordWrap="RTL",
                splitLongWords=1,
            )
        return severity_styles[name]

    data = [[Paragraph(_rtl(header), head_style) for header in headers]]
    commands: list[tuple[Any, ...]] = [
        ("BACKGROUND", (0, 0), (-1, 0), header_bg),
        ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
        ("GRID", (0, 0), (-1, -1), 0.35, BORDER),
        ("BOX", (0, 0), (-1, -1), 0.55, TABLE_HEADER),
        ("LINEBELOW", (0, 0), (-1, 0), 0.8, TABLE_HEADER),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, SOFT]),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
    ]
    for row_index, row in enumerate(rows or [["لا توجد بيانات"] + [""] * (len(headers) - 1)], start=1):
        cells: list[Paragraph] = []
        for column_index, value in enumerate(row):
            if column_index in severity_columns:
                cells.append(Paragraph(_rtl(value), severity_style(_severity_text_color(value))))
                commands.append(
                    (
                        "BACKGROUND",
                        (column_index, row_index),
                        (column_index, row_index),
                        _severity_fill_color(value),
                    )
                )
            else:
                cells.append(Paragraph(_rtl(value), cell_style))
        data.append(cells)
    table = Table(data, colWidths=[CONTENT_W * fraction for fraction in fractions], repeatRows=repeat)
    table.setStyle(TableStyle(commands))
    return table


def _metadata_table(data: dict[str, Any], font: str, bold: str) -> Table:
    time_range = data.get("time_range") or {}
    rows = [
        ["نوع التقرير", data.get("title", "تقرير SIME")],
        ["مستوى التفصيل", (data.get("granularity") or {}).get("label", "—")],
        ["من", time_range.get("from", "—")],
        ["إلى", time_range.get("to", "—")],
        ["تاريخ الإنشاء", data.get("generated_at", "—")],
        ["معرّف التصدير", data.get("export_id", "—")],
        ["عدد السجلات", _num(len(data.get("records") or []))],
        ["عدد التنبيهات", _num(len(data.get("alerts") or []))],
    ]
    return _table(["البند", "القيمة"], rows, [0.28, 0.72], font, bold)


def _unified_rows(data: dict[str, Any], limit: int = 150) -> tuple[list[str], list[list[Any]]]:
    report_type = data.get("report_type")
    records = (data.get("records") or [])[:limit]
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
                    _short(record.get("event_id"), 13),
                    _dt(record.get("@timestamp")),
                    _short((record.get("source") or {}).get("ip")),
                    _short((record.get("destination") or {}).get("ip")),
                    _short((record.get("rule") or {}).get("name") or (record.get("rule") or {}).get("id"), 24),
                    _short(" | ".join(mitre.get("tactics") or []), 22),
                    _short(" | ".join(techniques), 30),
                    _short(record.get("message"), 50),
                ]
            )
        return headers, rows
    if report_type == "p3":
        headers = ["الحدث", "الوقت", "الجهاز", "الملف", "SHA256", "العملية", "التأخير", "الرسالة"]
        rows = []
        for record in records:
            file_data = record.get("file") or {}
            process = record.get("process") or {}
            timeline = record.get("_forensic_timeline") or {}
            hash_value = ""
            if isinstance(file_data.get("hash"), dict):
                hash_value = file_data["hash"].get("sha256", "")
            rows.append(
                [
                    _short(record.get("event_id"), 13),
                    _dt(record.get("@timestamp")),
                    _short((record.get("host") or {}).get("name"), 14),
                    _short(file_data.get("name"), 20),
                    _short(hash_value, 16),
                    _short(process.get("name"), 16),
                    str(timeline.get("latency_seconds") or "—"),
                    _short(record.get("message"), 50),
                ]
            )
        return headers, rows
    headers = ["الوقت", "المصدر", "المضيف", "IP المصدر", "الخطورة", "القاعدة", "الرسالة"]
    rows = [
        [
            _dt(record.get("timestamp")),
            _short(record.get("source_type"), 11),
            _short(record.get("hostname"), 14),
            _short(record.get("source_ip"), 13),
            _short(record.get("severity_label") or record.get("severity"), 9),
            _short(record.get("rule_id"), 10),
            _short(record.get("message"), 64),
        ]
        for record in records
    ]
    return headers, rows


def _alert_rows(data: dict[str, Any], limit: int = 160) -> list[list[Any]]:
    return [
        [
            _short(alert.get("alert_id"), 16),
            _short(alert.get("title"), 34),
            _short(alert.get("severity"), 9),
            _short(alert.get("source_ip") or "—", 15),
            _short(alert.get("asset_host") or "—", 16),
            _dt(alert.get("first_seen")),
        ]
        for alert in (data.get("alerts") or [])[:limit]
    ]


def _period_rows(data: dict[str, Any]) -> list[list[Any]]:
    periods = (data.get("analysis") or {}).get("periods") or []
    active = [bucket for bucket in periods if int(bucket.get("events", 0)) or int(bucket.get("alerts", 0))]
    selected = (active or periods)[-14:]
    rows = []
    for bucket in selected:
        sources = list((bucket.get("by_source") or {}).items())
        sources.sort(key=lambda item: -item[1])
        rows.append(
            [
                bucket.get("period", "—"),
                _num(bucket.get("events", 0)),
                _num(bucket.get("alerts", 0)),
                ", ".join(f"{key}: {_num(value)}" for key, value in sources[:2]) or "—",
            ]
        )
    return rows


def _posture(data: dict[str, Any]) -> tuple[str, str, colors.Color]:
    """حكم الوضع من تصنيف الخطورة الفعلي: «حرج» لتنبيهات critical فقط."""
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


def render_report_pdf(data: dict[str, Any]) -> bytes:
    font, bold = _fonts()
    styles = _styles(font, bold)
    analysis = data.get("analysis") or {}
    index_items = data.get("index") or []
    buffer = io.BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=MARGIN_X,
        leftMargin=MARGIN_X,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title=data.get("title", "SIME Report"),
        author="SIME — SOC Platform",
        subject="تقرير موحّد للسجلات والأحداث ومخرجات التسليم",
    )

    story: list[Any] = []
    story.append(Spacer(1, 42 * mm))
    story.append(Paragraph(_rtl("SIME · SOC PLATFORM · REPORT ENGINE"), styles["cover_kicker"]))
    story.append(Spacer(1, 7 * mm))
    story.append(Paragraph(_rtl(data.get("title", "تقرير SIME")), styles["cover_title"]))
    story.append(Spacer(1, 5 * mm))
    story.append(
        Paragraph(
            _rtl("تقرير موحّد للسجلات والأحداث ومخرجات التسليم إلى المنصتين الثانية والثالثة — نسخة تنفيذية."),
            styles["cover_subtitle"],
        )
    )
    story.append(Spacer(1, 16 * mm))

    time_range = data.get("time_range") or {}
    meta_cards = [
        ("النطاق الزمني", f"{time_range.get('from', '—')}  ←  {time_range.get('to', '—')}"),
        ("مستوى التفصيل", (data.get("granularity") or {}).get("label", "—")),
        ("معرّف التصدير", data.get("export_id", "—")),
        ("تاريخ الإنشاء", data.get("generated_at", "—")),
    ]
    meta_data = [
        [
            Paragraph(_rtl(label), styles["cover_meta_label"]),
            Paragraph(_rtl(value), styles["cover_meta"]),
        ]
        for label, value in meta_cards
    ]
    meta_table = Table(meta_data, colWidths=[CONTENT_W * 0.25, CONTENT_W * 0.75])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.Color(1, 1, 1, alpha=0.04)),
                ("BOX", (0, 0), (-1, -1), 0.4, colors.Color(0.0, 0.9, 1.0, alpha=0.2)),
                ("INNERGRID", (0, 0), (-1, -1), 0.2, colors.Color(1, 1, 1, alpha=0.08)),
                ("LEFTPADDING", (0, 0), (-1, -1), 9),
                ("RIGHTPADDING", (0, 0), (-1, -1), 9),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    story.append(meta_table)
    story.append(Spacer(1, 12 * mm))
    story.append(
        Paragraph(
            _rtl("◈ كل السجلات تمرّ عبر نموذج السجل الموحّد · ◉ P2 صيد التهديدات · ⌖ P3 التحليل الجنائي"),
            styles["cover_kicker"],
        )
    )
    story.append(PageBreak())

    story.append(SectionHeader(0, "فهرس المحتويات", "نفس الترتيب في PDF و PowerPoint", font, bold))
    story.append(Spacer(1, 4))
    story.append(IndexGrid(index_items, font, bold))
    story.append(Spacer(1, 8))
    story.append(
        Callout(
            "كيف تقرأ هذا التقرير؟",
            "الفهرس ثابت، والمؤشرات محسوبة من نفس استعلامات السجلات والتسليم. الصفحات التفصيلية قابلة للتقسيم.",
            SURFACE,
            font,
            bold,
        )
    )
    story.append(PageBreak())

    story.append(SectionHeader(1, "بطاقة التقرير والنطاق الزمني", "هوية التقرير ومصدره ونطاقه", font, bold))
    story.append(Spacer(1, 4))
    story.append(_metadata_table(data, font, bold))
    story.append(Spacer(1, 8))

    story.append(SectionHeader(2, "الملخص التنفيذي والمؤشرات", "قراءة سريعة قبل التفاصيل", font, bold))
    totals = analysis.get("totals") or {}
    story.append(
        KpiRow(
            [
                (_num(totals.get("events", 0)), "الأحداث", ACCENT),
                (_num(totals.get("alerts", 0)), "تنبيهات", ACCENT2),
                (_num(totals.get("hosts", 0)), "مضيفون", INFO),
                (_num(totals.get("source_ips", 0)), "مصادر", NEON),
                (_num(totals.get("rules", 0)), "قواعد", HIGH),
            ],
            font,
            bold,
        )
    )
    story.append(Spacer(1, 8))
    posture_title, posture_body, posture_color = _posture(data)
    story.append(Callout(posture_title, posture_body, posture_color, font, bold))
    story.append(Spacer(1, 8))
    story.append(
        KeepTogether(
            [
                DonutChart(analysis.get("alerts_by_severity") or analysis.get("by_severity") or [], font, bold),
            ]
        )
    )
    story.append(PageBreak())

    story.append(SectionHeader(3, "التوزيع حسب المصدر", "من أين تأتي السجلات؟", font, bold))
    story.append(Spacer(1, 4))
    story.append(BarList(analysis.get("by_source") or [], font, bold, ACCENT))
    story.append(Spacer(1, 10))
    story.append(SectionHeader(4, "التوزيع حسب الخطورة والجودة", "جودة المعالجة ومستوى الخطورة", font, bold))
    story.append(Spacer(1, 4))
    story.append(BarList(analysis.get("by_severity") or [], font, bold, ACCENT2))
    story.append(Spacer(1, 8))
    story.append(BarList(analysis.get("by_quality") or [], font, bold, NEON))
    story.append(PageBreak())

    story.append(SectionHeader(5, "التحليل الزمني المفهرس", "الأحداث والتنبيهات عبر الفترات", font, bold))
    story.append(Spacer(1, 4))
    story.append(TrendChart(analysis.get("periods") or [], font, bold))
    story.append(Spacer(1, 6))
    story.append(
        _table(
            ["الفترة", "الأحداث", "التنبيهات", "أعلى المصادر"],
            _period_rows(data),
            [0.26, 0.14, 0.16, 0.44],
            font,
            bold,
        )
    )
    story.append(PageBreak())

    story.append(SectionHeader(6, "أعلى المضيفين وعناوين IP والقواعد", "أين تتركّز الحركة؟", font, bold))
    story.append(Spacer(1, 4))
    story.append(BarList(analysis.get("top_hosts") or [], font, bold, ACCENT))
    story.append(Spacer(1, 6))
    story.append(BarList(analysis.get("top_source_ips") or [], font, bold, ACCENT2))
    story.append(Spacer(1, 6))
    story.append(BarList(analysis.get("top_rules") or [], font, bold, NEON))
    story.append(PageBreak())

    story.append(SectionHeader(7, "التنبيهات الأمنية", "أعلى المخاطر وحالة التصنيف", font, bold))
    story.append(Spacer(1, 4))
    story.append(BarList(analysis.get("alerts_by_severity") or [], font, bold, CRITICAL))
    story.append(Spacer(1, 6))
    story.append(
        _table(
            ["التنبيه", "العنوان", "الخطورة", "من أين (IP)", "الأصل", "الوقت"],
            _alert_rows(data),
            [0.16, 0.32, 0.10, 0.16, 0.13, 0.13],
            font,
            bold,
            severity_columns=(2,),
        )
    )
    story.append(PageBreak())

    story.append(SectionHeader(8, "نموذج السجل الموحّد", "العقد الذي تخرج به كل الصيغ", font, bold))
    story.append(Spacer(1, 4))
    story.append(
        _table(
            ["الحقل", "الاسم", "النوع", "مطلوب"],
            [
                [field.get("label"), field.get("name"), field.get("type"), "نعم" if field.get("required") else "لا"]
                for field in data.get("record_form") or []
            ],
            [0.33, 0.31, 0.18, 0.18],
            font,
            bold,
        )
    )
    story.append(Spacer(1, 8))
    story.append(
        Callout(
            "جاهز للآخرين",
            "هذه الأسماء والترتيب نفسه في الملفات المصدرة، ولا تُغيَّر إلا بإصدار مخطط جديد.",
            SURFACE,
            font,
            bold,
        )
    )
    story.append(PageBreak())

    story.append(SectionHeader(9, "حالة التسليم إلى المنصتين 2 و 3", "الاشتراكات والقنوات وآخر تسليم", font, bold))
    story.append(Spacer(1, 4))
    story.append(
        _table(
            ["المستهلك", "الاشتراك", "القناة", "الصيغة", "الحالة", "آخر تسليم", "الوقت"],
            [
                [
                    item.get("consumer"),
                    item.get("name"),
                    item.get("channel"),
                    item.get("format"),
                    "نشط" if item.get("is_active") else "معطّل",
                    item.get("last_status"),
                    _short(item.get("last_delivery_at"), 19),
                ]
                for item in analysis.get("handoff") or []
            ],
            [0.12, 0.21, 0.12, 0.09, 0.10, 0.12, 0.24],
            font,
            bold,
        )
    )
    story.append(Spacer(1, 8))
    story.append(
        Callout(
            "التسليم مستقل",
            "لكل منصة اشتراك وموضع ومؤشر مستقل؛ تعطيل أحدهما لا يؤثر على الآخر.",
            ACCENT2,
            font,
            bold,
        )
    )
    story.append(PageBreak())

    if data.get("report_type") == "p2":
        mitre = analysis.get("mitre") or {}
        story.append(SectionHeader(10, "تكتيكات وتقنيات MITRE ATT&CK", "مخرجات المنصة 2 — صيد التهديدات", font, bold))
        story.append(Spacer(1, 4))
        story.append(BarList(mitre.get("tactics") or [], font, bold, ACCENT2))
        story.append(Spacer(1, 6))
        story.append(BarList(mitre.get("techniques") or [], font, bold, HIGH))
        story.append(PageBreak())
    elif data.get("report_type") == "p3":
        forensics = analysis.get("forensics") or {}
        story.append(SectionHeader(10, "الملفات والعمليات والتسلسل الجنائي", "مخرجات المنصة 3 — التحليل الجنائي", font, bold))
        story.append(Spacer(1, 4))
        story.append(BarList(forensics.get("files") or [], font, bold, ACCENT))
        story.append(Spacer(1, 6))
        story.append(
            Callout(
                "التسلسل الجنائي",
                f"متوسط تأخير الاستقبال: {forensics.get('average_latency_seconds', '—')} ثانية · أقصى تأخير: {forensics.get('max_latency_seconds', '—')} ثانية",
                SURFACE,
                font,
                bold,
            )
        )
        story.append(PageBreak())

    headers, rows = _unified_rows(data)
    severity_columns = () if data.get("report_type") in {"p2", "p3"} else (4,)
    story.append(SectionHeader(11, "السجلات التفصيلية", "سجلات موحّدة بحد أقصى 250 صفاً في PDF", font, bold))
    story.append(Spacer(1, 4))
    story.append(
        _table(
            headers,
            rows,
            [1 / len(headers)] * len(headers),
            font,
            bold,
            font_size=6.5,
            severity_columns=severity_columns,
        )
    )
    if data.get("truncated", {}).get("events"):
        story.append(Spacer(1, 4))
        story.append(Paragraph(_rtl("تم اقتطاع السجلات إلى الحد الأقصى للعرض في PDF."), styles["note"]))
    story.append(PageBreak())

    story.append(SectionHeader(12, "تفاصيل التنبيهات", "التنبيهات وحالتها وتكرارها", font, bold))
    story.append(Spacer(1, 4))
    story.append(
        _table(
            ["التنبيه", "العنوان", "الخطورة", "المخاطر", "الحالة", "التكرار"],
            [
                [
                    _short(alert.get("alert_id"), 16),
                    _short(alert.get("title"), 36),
                    _short(alert.get("severity"), 9),
                    _short(alert.get("risk_score"), 6),
                    _short(alert.get("status"), 14),
                    _num(alert.get("occurrence_count", 0)),
                ]
                for alert in (data.get("alerts") or [])[:200]
            ],
            [0.17, 0.35, 0.10, 0.09, 0.15, 0.14],
            font,
            bold,
            severity_columns=(2,),
        )
    )
    story.append(Spacer(1, 10))
    story.append(
        Paragraph(
            _rtl("نهاية التقرير — SIME · SOC Platform · جميع البيانات محسوبة من قاعدة البيانات لحظة التوليد."),
            styles["note"],
        )
    )

    document.build(story, onFirstPage=_draw_cover, onLaterPages=lambda canvas, doc: _draw_page(canvas, doc, data, font, bold))
    return buffer.getvalue()
