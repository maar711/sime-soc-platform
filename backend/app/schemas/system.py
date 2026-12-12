"""نماذج استجابة نظام التشغيل: السلامة والمعلومات والإصدار.

هذه النماذج هي **عقد الـ API** لنقاط نهاية النظام. الواجهة الأمامية تستورد
أنواعها المُولَّدة من OpenAPI — لا تكتب أنواعاً يدوياً من جهتها.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.core.constants import DependencyStatus


class DependencyHealth(BaseModel):
    """حالة اعتمادية خارجية واحدة."""

    name: str = Field(description="اسم الاعتمادية: postgres | redis | elasticsearch")
    status: DependencyStatus
    required: bool = Field(
        default=True,
        description="هل تؤثر هذه الخدمة في الحالة الإجمالية للنظام",
    )
    latency_ms: float | None = Field(
        default=None, description="زمن الاستجابة بالمللي ثانية — None إن تعذّر القياس"
    )
    detail: str | None = Field(
        default=None, description="سبب الفشل أو ملاحظة تشغيلية — لا يحتوي أسراراً"
    )


class HealthResponse(BaseModel):
    """تقرير السلامة الكامل — يعيد دائماً HTTP 200 حتى عند تعطّل الاعتماديات.

    السبب في إعادة 200: التقرير نفسه ناجح، ومحتواه يخبرك بالحالة. أما
    الجاهزية (readiness) فلديها نقطة نهاية منفصلة تُعيد 503.
    """

    status: DependencyStatus = Field(description="الحالة الإجمالية = الأسوأ بين الاعتماديات")
    service: str
    version: str
    environment: str
    timestamp: datetime
    uptime_seconds: float
    dependencies: list[DependencyHealth]


class LivenessResponse(BaseModel):
    """نبضة الحياة — تُجيب بسؤال واحد: هل العملية تعمل؟

    لا تلمس أي اعتمادية خارجية — فحصها يجب أن يكون فورياً دائماً.
    """

    status: Literal["alive"] = "alive"
    service: str
    version: str
    timestamp: datetime


class ReadinessResponse(BaseModel):
    """الجاهزية — هل يمكن لهذه النسخة استقبال طلبات حقيقية؟

    تُعيد HTTP 503 إن لم تكن جاهزة — هذا ما يعتمد عليه المُنسّق (Orchestrator)
    لتوجيه الحركة.
    """

    ready: bool
    blocking: list[str] = Field(
        default_factory=list, description="أسماء الاعتماديات التي تمنع الجاهزية"
    )


class VersionResponse(BaseModel):
    """إصدار الخدمة وإصدار عقد الحدث — منفصلان عن قصد."""

    service_version: str = Field(description="إصدار الكود")
    event_schema_version: str = Field(
        description="إصدار عقد الحدث المُسلَّم للمشروعين 2 و3 — يتغيّر باستقلال عن الكود"
    )
    api_version: str = Field(default="v1", description="إصدار واجهة الـ API")


class InfoResponse(BaseModel):
    """معلومات التشغيل الحيّة — الإعدادات مُقنَّعة الأسرار.

    مفيدة للتشخيص ولإثبات صحة التهيئة في المناقشة، وآمنة للعرض لأن
    `Settings.safe_dump()` يستبدل كل سرّ بـ `***`.
    """

    service: str
    version: str
    environment: str
    debug: bool
    started_at: datetime
    uptime_seconds: float
    config: dict[str, object]
