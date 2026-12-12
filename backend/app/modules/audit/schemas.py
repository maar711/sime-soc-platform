"""نماذج عرض سجل التدقيق.

**لا نموذج مخرج واحد هنا يحمل حقلاً مكتوباً في الـ API.** كل الحقول تُبنى من
صفوف موجودة، ولهذا لا توجد نقطة `POST` في هذه الوحدة: سجل التدقيق يُكتب من
داخل العمليات التي يصفها (`core/audit.py`) — ولا يوجد مسار يسمح لعميل بأن
يُدخل واقعة، لأن واقعة قابلة للإدخال ليست دليلاً.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class LoginAuditOut(BaseModel):
    """محاولة دخول واحدة — كما تُعرض في التحقيق."""

    id: int
    user_id: uuid.UUID | None = Field(
        default=None, description="`NULL` لمحاولة باسم غير موجود — والاسم المحاول محفوظ"
    )
    username_attempted: str = Field(description="ما كُتب فعلاً في الطلب — لا ما وُجد")
    resolved_username: str | None = Field(
        default=None,
        description=(
            "الاسم الحالي للحساب إن وُجد — يُقرأ من `users` عند العرض. "
            "⚠️ يختلف عن `username_attempted` حين يكتب المُهاجم بحالة أحرف مختلفة"
        ),
    )
    result: str
    reason: str | None = None
    ip: str | None = None
    user_agent: str | None = None
    geo_country: str | None = Field(
        default=None, description="⚠️ فارغ دائماً — قاعدة GeoIP محلية لم تُفعَّل بعد"
    )
    geo_city: str | None = None
    created_at: datetime


class AuditLogOut(BaseModel):
    """عملية كتابة واحدة — بالقيمة قبل وبعد."""

    id: int
    user_id: uuid.UUID | None = None
    username: str | None = Field(default=None, description="اسم الفاعل — يُقرأ من `users` عند العرض")
    actor_type: str = Field(description="user / api_key / system")
    api_key_id: uuid.UUID | None = None
    action: str
    resource_type: str
    resource_id: str | None = None
    before: dict[str, Any] | None = None
    after: dict[str, Any] | None = None
    ip: str | None = None
    request_id: str | None = Field(
        default=None, description="مفتاح الربط بسجلات التطبيق — راجع §5 من وثيقة المعمارية"
    )
    created_at: datetime


class LoginAuditListResponse(BaseModel):
    """صفحة تدقيق دخول — بنفس غلاف `Page` المنصوص في ROADMAP."""

    items: list[LoginAuditOut]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)
    has_next: bool


class AuditLogListResponse(BaseModel):
    items: list[AuditLogOut]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)
    has_next: bool


class AuditActionOut(BaseModel):
    """فعل تدقيق من التعداد — مع عدد وقائعه الفعلية.

    ⚠️ لا حقل `description` هنا عن قصد. كان سيُملأ من قاموس مكتوب في الوحدة،
    وهو مصدر ثانٍ للأوصاف يتباعد صامتاً عن `constants.AuditAction` — فيُوصف
    فعل بأنه «حذف أصل» بعد أن صار معناه شيئاً آخر. والاسم نفسه هو العقد،
    والواجهة تعرضه كما هو.

    و`occurrences` يجيب سؤالاً يظهر في كل تحقيق: القائمة تحمل الأفعال
    الممكنة كلها، و`0` تعني «لم يُسجَّل هذا الفعل بعد» لا «لم يُنفَّذ».
    والفرق مهم: صفر وارد قد يعني أن الميزة لم تُستخدم، أو أن تسجيلها معطوب.
    """

    action: str
    occurrences: int = Field(ge=0, description="عدد الصفوف في `audit_log` بهذا الفعل")


class AuditFilterOptions(BaseModel):
    """القيم الفعلية الموجودة في السجل — لملء قوائم المرشّحات.

    ⚠️ مُشتقّة من البيانات لا من التعداد: قائمة مبنية من `AuditAction` تعرض
    قيماً لا صفّ واحد لها، فيختار المحقق مرشّحاً ويحصل على «لا نتائج» —
    فيستنتج أن الواقعة لم تُسجَّل، وهو استنتاج خاطئ يبني عليه قراراً.
    """

    actions: list[str]
    resource_types: list[str]
