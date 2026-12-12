"""وصول وحدة التدقيق إلى PostgreSQL — **قراءة فقط**.

━━━ ⚠️ لا دالة كتابة واحدة في هذا الملف، وهذا قرار لا نقص ━━━

جداول التدقيق (`login_audit`، `audit_log`) يكتبها `core/audit.py` داخل معاملة
العملية الأصلية — فإمّا تُسجَّل الواقعة ويُنجح التغيير، أو يفشل الاثنان معاً.
ولو ملكت هذه الوحدة دالة كتابة، لأصبح ممكناً إنتاج واقعة تدقيق من مسار لا
يغيّر شيئاً — أو الأسوأ: كتابة صفّ تدقيق بمُعرّف مُزوَّر، لأن الوحدة لا تعرف
الفاعل الحقيقي بل ما يُمرَّر لها.

والجداول نفسها **مُضافة فقط**: لا `updated_at` ولا `deleted_at`، فالتعديل
والحذف مستحيلان بنيوياً لا بالاتفاق. وهذا ما يجعل سجل التدقيق صالحاً كدليل.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Select, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.identity import AuditLog, LoginAudit, User

_ESCAPE = "\\"


def _like_pattern(term: str) -> str:
    """يُهرّب `%` و`_` قبل بناء النمط — راجع نظيرتها في `users/repository.py`.

    البحث في سجل التدقيق هو الموضع الذي يُجرَّب فيه حقناً يدوياً، ومن يجرّب
    `%` وحده يحصل على السجل كله بلا خطأ — فيظنّ أن المرشّح لا يعمل.
    """
    return (
        term.replace(_ESCAPE, _ESCAPE * 2)
        .replace("%", f"{_ESCAPE}%")
        .replace("_", f"{_ESCAPE}_")
    )


# ═══════════════════════════════════════════════════════════════════
# تدقيق الدخول
# ═══════════════════════════════════════════════════════════════════
def _apply_login_filters(
    statement: Select[tuple[LoginAudit]],
    *,
    username: str | None,
    result: str | None,
    ip: str | None,
    since: datetime | None,
    until: datetime | None,
) -> Select[tuple[LoginAudit]]:
    """المرشّحات في موضع واحد — لأن العدّ والجلب يجب أن يتطابقا.

    ⚠️ تكرارها في استعلامين يُنتج `total` لا يطابق الصفوف المعروضة، وهو خطأ
    لا يظهر في اختبار سلوكي — الصفحة تُعرض سليمة ورقمها غلط.
    """
    if username:
        statement = statement.where(
            LoginAudit.username_attempted.ilike(f"%{_like_pattern(username)}%", escape=_ESCAPE)
        )
    if result:
        statement = statement.where(LoginAudit.result == result)
    if ip:
        # ⚠️ مطابقة تامة لا `ILIKE`: العمود `INET`، ومقارنته بـ`LIKE` تتطلّب
        # تحويلاً نصياً يُلغي استخدام فهرس `ix_login_audit_ip` — فيصير بحث
        # التحقيق مسحاً كاملاً لسجل قد يبلغ ملايين الصفوف.
        statement = statement.where(LoginAudit.ip == ip)
    if since is not None:
        statement = statement.where(LoginAudit.created_at >= since)
    if until is not None:
        statement = statement.where(LoginAudit.created_at <= until)

    return statement


async def list_login_audit(
    session: AsyncSession,
    *,
    username: str | None = None,
    result: str | None = None,
    ip: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    offset: int = 0,
    limit: int = 50,
) -> tuple[list[LoginAudit], int]:
    filters = {
        "username": username,
        "result": result,
        "ip": ip,
        "since": since,
        "until": until,
    }

    rows = await session.execute(
        _apply_login_filters(select(LoginAudit), **filters)
        # الأحدث أولاً: التحقيق يبدأ من آخر ما حدث — والترتيب التصاعدي كان
        # يضع المحاولة التي جاء التحقيق لأجلها في الصفحة الأخيرة.
        .order_by(LoginAudit.created_at.desc(), LoginAudit.id.desc())
        .offset(offset)
        .limit(limit)
    )

    total = await session.execute(
        _apply_login_filters(select(func.count()).select_from(LoginAudit), **filters)
    )
    return list(rows.scalars().all()), int(total.scalar_one())


# ═══════════════════════════════════════════════════════════════════
# تدقيق عمليات الكتابة
# ═══════════════════════════════════════════════════════════════════
def _apply_audit_filters(
    statement: Select[tuple[AuditLog]],
    *,
    action: str | None,
    resource_type: str | None,
    resource_id: str | None,
    user_id: uuid.UUID | None,
    since: datetime | None,
    until: datetime | None,
) -> Select[tuple[AuditLog]]:
    if action:
        statement = statement.where(AuditLog.action == action)
    if resource_type:
        statement = statement.where(AuditLog.resource_type == resource_type)
    if resource_id:
        statement = statement.where(AuditLog.resource_id == resource_id)
    if user_id is not None:
        statement = statement.where(AuditLog.user_id == user_id)
    if since is not None:
        statement = statement.where(AuditLog.created_at >= since)
    if until is not None:
        statement = statement.where(AuditLog.created_at <= until)
    return statement


async def list_audit_log(
    session: AsyncSession,
    *,
    action: str | None = None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    user_id: uuid.UUID | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    offset: int = 0,
    limit: int = 50,
) -> tuple[list[AuditLog], int]:
    filters = {
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "user_id": user_id,
        "since": since,
        "until": until,
    }

    rows = await session.execute(
        _apply_audit_filters(select(AuditLog), **filters)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .offset(offset)
        .limit(limit)
    )
    total = await session.execute(
        _apply_audit_filters(select(func.count()).select_from(AuditLog), **filters)
    )
    return list(rows.scalars().all()), int(total.scalar_one())


async def usernames_by_ids(
    session: AsyncSession, user_ids: list[uuid.UUID]
) -> dict[uuid.UUID, str]:
    """أسماء الفاعلين في الصفحة — استعلام واحد لا استعلام لكل صفّ (N+1).

    ⚠️ اسم الفاعل يُقرأ من `users` وقت العرض لا يُخزَّن في صفّ التدقيق.
    تخزينه كان يجعل السجل يعرض **الاسم لحظة الواقعة** — وهي معلومة أدقّ
    ظاهرياً، لكنها تعني أن تغيير اسم مستخدم لا يظهر في السجل أبداً، وأن
    المستخدم نفسه يظهر باسمين مختلفين في تحقيق واحد بلا سبب ظاهر.
    """
    ids = [user_id for user_id in user_ids if user_id is not None]
    if not ids:
        return {}

    result = await session.execute(select(User.id, User.username).where(User.id.in_(ids)))
    return {row[0]: row[1] for row in result.all()}


async def count_recent_failures(
    session: AsyncSession, *, since: datetime, ip: str | None = None
) -> int:
    """عدد محاولات الدخول الفاشلة منذ لحظة — مؤشّر في اللوحة.

    ⚠️ **مؤشّر لا حارس**: هذه الدالة لا تمنع شيئاً. المنع لكل حساب يقوم به
    عدّاد المستخدم في مسار الدخول. ولو استُخدمت هنا لمنع، لصار الحساب يُقفل
    بسبب فشل **آخرين** من نفس العنوان خلف NAT مشترك.
    """
    statement = (
        select(func.count())
        .select_from(LoginAudit)
        .where(LoginAudit.created_at >= since, LoginAudit.result != "success")
    )
    if ip:
        statement = statement.where(LoginAudit.ip == ip)

    result = await session.execute(statement)
    return int(result.scalar_one())


async def actions_in_use(session: AsyncSession) -> list[str]:
    """الأفعال التي وردت فعلاً في السجل — لملء قائمة المرشّحات في الواجهة.

    ⚠️ لا تُشتقّ من `AuditAction` مباشرةً: القائمة المبنية من التعداد تعرض
    قيماً لا صفّ واحد لها، فيختار المحقق مرشّحاً ويحصل على «لا نتائج» —
    فيستنتج أن الواقعة لم تُسجَّل. والاشتقاق من البيانات يجعل كل خيار معروض
    **قابلاً للإيجاب**.
    """
    result = await session.execute(select(AuditLog.action).distinct().order_by(AuditLog.action))
    return list(result.scalars().all())


async def resource_types_in_use(session: AsyncSession) -> list[str]:
    result = await session.execute(
        select(AuditLog.resource_type).distinct().order_by(AuditLog.resource_type)
    )
    return list(result.scalars().all())
