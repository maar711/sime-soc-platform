"""منطق عرض سجل التدقيق — قراءة وتجميع فقط.

━━━ ⚠️ لا دالة في هذا الملف تكتب صفّاً ━━━

جداول التدقيق تُكتب من `core/audit.py` داخل معاملة العملية التي تصفها. ولو
كان في هذه الوحدة مسار كتابة، لأمكن إنتاج واقعة تدقيق من مسار لا يغيّر
شيئاً — أو بمُعرّف فاعل مُمرَّر لا مستخرَج من رمز الوصول. وواقعة يمكن
إدخالها ليست دليلاً.

━━━ ما تفعله هذه الطبقة فعلاً ━━━

تجميع استعلامات في استجابة واحدة: الصفوف، والعدد، والأسماء. والعنوان
المفتاحي هنا هو **تجنّب N+1 في مسار التحقيق** تحديداً: صفحة من 50 محاولة
دخول مع قراءة اسم صاحب كل واحدة كانت 51 استعلاماً — على جدول ينمو بلا حدّ،
وفي المسار الذي يُستعمل بالضبط حين يكون النظام تحت هجوم.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.constants import AuditAction
from app.db.models.identity import AuditLog
from app.modules.audit import repository as repo
from app.modules.audit.schemas import (
    AuditActionOut,
    AuditFilterOptions,
    AuditLogListResponse,
    AuditLogOut,
    LoginAuditListResponse,
    LoginAuditOut,
)


def _has_next(*, total: int, page: int, page_size: int) -> bool:
    """مشتقّ من `total` لا من `len(items)`.

    ⚠️ الصفحة الأخيرة الممتلئة تماماً (`len == page_size`) تبدو بالطول
    كأنها ليست الأخيرة، فتظهر للواجهة «صفحة تالية» فارغة. والخطأ لا يفشل
    شيئاً — يعرض زرّاً لا يعمل، وهو أسوأ من خطأ ظاهر لأنه يُقرأ كخلل بيانات.
    """
    return page * page_size < total


async def list_logins(
    session: AsyncSession,
    *,
    username: str | None = None,
    result: str | None = None,
    ip: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    page: int = 1,
    page_size: int = 50,
) -> LoginAuditListResponse:
    """صفحة من محاولات الدخول — بأسماء أصحاب الحسابات مُضمَّنة.

    ━━━ ⚠️ `username_attempted` و`resolved_username` ليسا تكراراً ━━━

    الأول **ما كُتب في الطلب**، والثاني **الاسم الحالي للحساب** المُشتقّ من
    `user_id`. وهما يختلفان في حالتين حقيقيتين:

        حساب أُعيد تسميته      ← المحاولة القديمة تحمل الاسم السابق
        محاولة بحالة أحرف أخرى ← `Admin` مقابل `admin` (ولا يُطابق أصلاً)

    ودمجهما في حقل واحد كان يُفقد الأولى: السجل يظهر باسم لم يعد موجوداً
    بلا أن يقول إنه قديم. أما في الثانية فالأول يُعرض والثاني `NULL` — وهو
    الوصف الصادق: «كُتب هذا، ولا حساب بهذا الاسم».
    """
    rows, total = await repo.list_login_audit(
        session,
        username=username,
        result=result,
        ip=ip,
        since=since,
        until=until,
        offset=(page - 1) * page_size,
        limit=page_size,
    )

    # استعلام واحد لأسماء الصفحة كلها — لا استعلام لكل صفّ.
    owner_ids = [row.user_id for row in rows if row.user_id is not None]
    owner_map = await repo.usernames_by_ids(session, owner_ids)

    items = [
        LoginAuditOut(
            id=row.id,
            user_id=row.user_id,
            username_attempted=row.username_attempted,
            resolved_username=owner_map.get(row.user_id) if row.user_id else None,
            result=row.result,
            reason=row.reason,
            ip=row.ip,
            user_agent=row.user_agent,
            # ⚠️ فارغان دائماً حتى تُوفَّر قاعدة GeoIP محلية: سكّانهما الآن
            # كان سيعني ادّعاء قدرة غير موجودة. والعمودان موجودان في المخطط
            # فالتفعيل لاحقاً لا يحتاج تهجيراً.
            geo_country=row.geo_country,
            geo_city=row.geo_city,
            created_at=row.created_at,
        )
        for row in rows
    ]

    return LoginAuditListResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        has_next=_has_next(total=total, page=page, page_size=page_size),
    )


async def list_entries(
    session: AsyncSession,
    *,
    action: str | None = None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    user_id: uuid.UUID | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    page: int = 1,
    page_size: int = 50,
) -> AuditLogListResponse:
    """صفحة من عمليات الكتابة — بأسماء الفاعلين مُضمَّنة.

    ⚠️ اسم الفاعل يُقرأ من `users` وقت العرض ولا يُخزَّن في صفّ التدقيق.
    تخزينه كان يجعل السجل يعرض الاسم **لحظة الواقعة** — أدقّ ظاهرياً، لكنه
    يعني أن تغيير اسم مستخدم لا يظهر في السجل أبداً، وأن المستخدم نفسه يظهر
    باسمين مختلفين في تحقيق واحد بلا سبب ظاهر للمراجع.
    """
    rows, total = await repo.list_audit_log(
        session,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        user_id=user_id,
        since=since,
        until=until,
        offset=(page - 1) * page_size,
        limit=page_size,
    )

    actor_ids = [row.user_id for row in rows if row.user_id is not None]
    actor_map = await repo.usernames_by_ids(session, actor_ids)

    items = [
        AuditLogOut(
            id=row.id,
            user_id=row.user_id,
            username=actor_map.get(row.user_id) if row.user_id else None,
            actor_type=row.actor_type,
            api_key_id=row.api_key_id,
            action=row.action,
            resource_type=row.resource_type,
            resource_id=row.resource_id,
            before=row.before,
            after=row.after,
            ip=row.ip,
            request_id=row.request_id,
            created_at=row.created_at,
        )
        for row in rows
    ]

    return AuditLogListResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        has_next=_has_next(total=total, page=page, page_size=page_size),
    )


async def list_actions(session: AsyncSession) -> list[AuditActionOut]:
    """كل فعل مع عدد وقائعه — **عدّ واحد لكل الأفعال** لا استعلام لكل فعل.

    ⚠️ حلقة على 14 فعلاً تُنتج 15 استعلاماً لكل نداء، على جدول ينمو بلا
    حدّ. والمجموعة تُبنى بـ`GROUP BY` واحد ثم تُقرأ في الذاكرة.
    """
    result = await session.execute(
        select(AuditLog.action, func.count()).group_by(AuditLog.action)
    )
    counts = {row[0]: int(row[1]) for row in result.all()}

    return [
        AuditActionOut(action=member.value, occurrences=counts.get(member.value, 0))
        for member in AuditAction
    ]


async def filter_options(session: AsyncSession) -> AuditFilterOptions:
    """قوائم المرشّحات من القيم الفعلية في السجل — راجع `AuditFilterOptions`."""
    return AuditFilterOptions(
        actions=await repo.actions_in_use(session),
        resource_types=await repo.resource_types_in_use(session),
    )
