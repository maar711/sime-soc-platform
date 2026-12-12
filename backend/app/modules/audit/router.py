"""نقاط نهاية سجل التدقيق — قراءة فقط، خلف `audit:read`.

━━━ ⚠️ لا نقطة كتابة هنا، ولا يجوز أن تُضاف ━━━

سجل التدقيق يُكتب من `core/audit.py` **داخل معاملة العملية التي يصفها**.
ولو وُجد `POST /audit/logs`، لأمكن لعميل أن يُدخل واقعة لم تحدث، أو أن
يُنسب فعلاً إلى فاعل آخر — وواقعة يمكن إدخالها ليست دليلاً.

━━━ الصلاحية: `audit:read` وحدها ━━━

لا تُقبل `users:admin` هنا: من يدير الحسابات لا يحتاج بالضرورة قراءة سجل
كل عملية في المنصة. والسجل يحمل `before`/`after` لأصول وتنبيهات وقواعد —
أي أنه أوسع من نطاق إدارة المستخدمين، فيُلزم بصلاحية تخصّه.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query

from app.core.constants import Permission
from app.core.dependencies import AsyncSessionDep, require_permission
from app.core.pagination import PageParams
from app.modules.audit import service
from app.modules.audit.schemas import (
    AuditActionOut,
    AuditFilterOptions,
    AuditLogListResponse,
    LoginAuditListResponse,
)

router = APIRouter(prefix="/audit", tags=["Audit"])

_read = require_permission(Permission.AUDIT_READ)


@router.get(
    "/logins",
    response_model=LoginAuditListResponse,
    summary="تدقيق محاولات الدخول",
    description=(
        "كل محاولة — ناجحة وفاشلة ومقفولة، **بما فيها محاولة اسم غير موجود**. "
        "مرشّحات: اسم، نتيجة، عنوان، ومجال زمني. الأحدث أولاً."
    ),
    dependencies=[Depends(_read)],
)
async def list_logins(
    session: AsyncSessionDep,
    params: Annotated[PageParams, Depends()],
    username: Annotated[str | None, Query(max_length=64, description="بحث جزئي")] = None,
    result: Annotated[
        str | None,
        Query(max_length=16, description="success / failed / locked / disabled"),
    ] = None,
    ip: Annotated[
        str | None, Query(max_length=45, description="مطابقة تامة — العنوان كما خُزِّن")
    ] = None,
    since: Annotated[datetime | None, Query(description="من هذا الوقت (UTC)")] = None,
    until: Annotated[datetime | None, Query(description="حتى هذا الوقت (UTC)")] = None,
) -> LoginAuditListResponse:
    return await service.list_logins(
        session,
        username=username,
        result=result,
        ip=ip,
        since=since,
        until=until,
        page=params.page,
        page_size=params.page_size,
    )


@router.get(
    "/logs",
    response_model=AuditLogListResponse,
    summary="تدقيق عمليات الكتابة",
    description=(
        "كل عملية كتابة بالقيمة **قبل وبعد**. مرشّحات: فعل، نوع مورد، "
        "مُعرّف مورد، فاعل، ومجال زمني."
    ),
    dependencies=[Depends(_read)],
)
async def list_entries(
    session: AsyncSessionDep,
    params: Annotated[PageParams, Depends()],
    action: Annotated[str | None, Query(max_length=32, description="فعل من `AuditAction`")] = None,
    resource_type: Annotated[str | None, Query(max_length=64)] = None,
    resource_id: Annotated[str | None, Query(max_length=128)] = None,
    user_id: Annotated[uuid.UUID | None, Query(description="الفاعل بعينه")] = None,
    since: Annotated[datetime | None, Query(description="من هذا الوقت (UTC)")] = None,
    until: Annotated[datetime | None, Query(description="حتى هذا الوقت (UTC)")] = None,
) -> AuditLogListResponse:
    return await service.list_entries(
        session,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        user_id=user_id,
        since=since,
        until=until,
        page=params.page,
        page_size=params.page_size,
    )


@router.get(
    "/actions",
    response_model=list[AuditActionOut],
    summary="كتالوج أفعال التدقيق مع عدد وقائعها",
    description=(
        "الأفعال الـ14 كلها، ولكل واحد عدد صفوفه. ⚠️ الصفر يعني «لم يُسجَّل "
        "بعد» — ولا يعني أن العملية لم تُنفَّذ."
    ),
    dependencies=[Depends(_read)],
)
async def list_actions(session: AsyncSessionDep) -> list[AuditActionOut]:
    return await service.list_actions(session)


@router.get(
    "/filters",
    response_model=AuditFilterOptions,
    summary="قيم المرشّحات الفعلية",
    description=(
        "⚠️ مُشتقّة من الصفوف الموجودة لا من التعداد: قائمة مبنية من "
        "`AuditAction` تعرض أفعالاً لا صفّ واحد لها، فيختار المحقق مرشّحاً "
        "ويحصل على «لا نتائج» فيستنتج أن الواقعة لم تُسجَّل."
    ),
    dependencies=[Depends(_read)],
)
async def filter_options(session: AsyncSessionDep) -> AuditFilterOptions:
    return await service.filter_options(session)
