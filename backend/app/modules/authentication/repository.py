"""وصول وحدة المصادقة إلى PostgreSQL.

━━━ قاعدة هذا الملف ━━━

**لا منطق هنا.** كل دالة تُنفّذ استعلاماً أو تُعدّل صفّاً وتُعيده — والقرار
(متى نقفل، ومتى نبطل، وماذا نُدقّق) في `service.py`. الفصل ليس تنظيماً شكلياً:
وحدة تختبَر بلا قاعدة بيانات تحتاج منطقها معزولاً عن الاستعلامات.

━━━ `Session` الاسم يتكرّر ثلاث مرات في هذا المشروع ━━━

    `AsyncSession`      جلسة SQLAlchemy (اتصال قاعدة بيانات)
    `Session` (الجدول)  جلسة **دخول** مستخدم (رمز تجديد مُهشَّر)
    `LoginSession`      الاسم المُستعار للثاني هنا

الاستعارة إلزامية لا تفضيل أسلوبي: الملف يذكر الاثنين معاً، وبلا استعارة
يصير `session: AsyncSession` و`session: Session` في نفس التوقيع — وهو غموض
يُقرأ خطأً ولا يمنعه أي مدقّق.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.identity import Session as LoginSession
from app.db.models.identity import User


# ═══════════════════════════════════════════════════════════════════
# المستخدمون
# ═══════════════════════════════════════════════════════════════════
async def get_user_by_username(session: AsyncSession, username: str) -> User | None:
    """يبحث باسم الدخول — مطابقة تامة، حسّاسة لحالة الأحرف.

    ━━━ ⚠️ لماذا لا مطابقة غير حسّاسة؟ ━━━

    لأن الفهرس الفريد `uq_users_username_active` **حسّاس لحالة الأحرف**، أي
    أن `Ahmed` و`ahmed` يمكن أن يكونا حسابين مختلفين في قاعدة البيانات. ولو
    بحثنا بـ`lower(username) = lower(:input)`، لكان اسمٌ واحد مُدخَل يطابق
    حسابين — أي أن من يعرف اسم زميله يستطيع أن يحاول الدخول إلى حسابه هو.
    فالمطابقة التامة هي الصحيحة هنا، لا الأحسن في تجربة الاستخدام.

    والبديل (فهرس دالّي على `lower(username)`) تغييرٌ في المخطط لا يستحقّه
    مشكلة تجربة استخدام، ويُذكر في المناقشة كبديل مُراجَع ومرفوض.

    وحساب محذوف ناعماً **لا يُطابق**: `deleted_at IS NULL` — وإلا استطاع
    حساب محذوف أن يُصادَق، وهو نقيض معنى حذفه.
    """
    result = await session.execute(
        select(User).where(User.username == username, User.deleted_at.is_(None))
    )
    return result.scalar_one_or_none()


async def get_user_by_id(session: AsyncSession, user_id: uuid.UUID) -> User | None:
    result = await session.execute(
        select(User).where(User.id == user_id, User.deleted_at.is_(None))
    )
    return result.scalar_one_or_none()


async def get_user_by_email(session: AsyncSession, email: str) -> User | None:
    """يبحث بالبريد — مطابقة تامة، والحساب المحذوف ناعماً لا يُطابق.

    البريد ليس سرّاً، لكن اختلاف حالة الأحرف في النطاق وارد؛ نُطبّق
    `lower()` على الطرفين لأن فهرس البريد في المخطط غير حسّاس لحالة الأحرف.
    """
    result = await session.execute(
        select(User).where(
            func.lower(User.email) == email.strip().lower(),
            User.deleted_at.is_(None),
        )
    )
    return result.scalar_one_or_none()


async def touch_last_login(user: User, now: datetime) -> None:
    """يُسجّل لحظة آخر دخول ناجح — لا يُودع.

    بلا `session`: الدالة تُعدّل كائناً مُحمَّلاً أصلاً، وتمرير الجلسة كان
    سيُوهم أنها تُنفّذ استعلاماً — وحذفها يجعل «هذه عملية في الذاكرة» ظاهراً
    في التوقيع لا مستنتجاً من قراءة الجسم.
    """
    user.last_login_at = now


async def reset_failed_attempts(user: User) -> None:
    """يُصفّر العدّاد ويرفع القفل — يُنادى عند نجاح الدخول فقط.

    التصفير عند النجاح ليس تجميلاً: بدونه يبقى العدّاد مرتفعاً من محاولات
    قديمة، فتُقفل الحساب بعد محاولة فاشلة واحدة بعد شهر من الاستخدام السليم.
    """
    user.failed_attempts = 0
    user.is_locked = False
    user.locked_until = None


async def register_failed_attempt(
    user: User, *, max_attempts: int, lockout_seconds: int, now: datetime
) -> bool:
    """يزيد العدّاد ويقفل الحساب عند بلوغ الحدّ. يُعيد `True` إن قُفل الآن.

    ⚠️ **حدّ القفل `>=` لا `>`.** مع `max_attempts = 5`، المحاولة الخامسة
    الفاشلة هي التي تقفل. لو كان `>`، لاحتاج المهاجم ست محاولات — أي أن
    الحدّ المعلن في `.env` لا يطابق السلوك الفعلي بفرق محاولة كاملة، وهو
    فرق يظهر في المراجعة الأمنية لا في الاختبار.
    """
    user.failed_attempts += 1
    if user.failed_attempts >= max_attempts:
        user.is_locked = True
        user.locked_until = now + timedelta(seconds=lockout_seconds)
        return True
    return False


async def set_password(user: User, *, password_hash: str, now: datetime) -> None:
    """يثبّت هاشاً جديداً ويُسجّل زمن التغيير.

    `password_changed_at` ليس حقل عرض: هو ما يسمح بالسياسة الشائعة «كلمة سر
    أقدم من 90 يوماً تُرفض» لاحقاً، ويجيب في التحقيق عن سؤال «منذ متى وكلمة
    السر هذه فعّالة» بلا مسح سجل التدقيق.
    """
    user.password_hash = password_hash
    user.password_changed_at = now


# ═══════════════════════════════════════════════════════════════════
# جلسات الدخول
# ═══════════════════════════════════════════════════════════════════
async def create_login_session(
    session: AsyncSession,
    *,
    user_id: uuid.UUID,
    refresh_token_hash: str,
    expires_at: datetime,
    ip: str | None,
    user_agent: str | None,
) -> LoginSession:
    """ينشئ صفّ جلسة — **لا يُودع**.

    ⚠️ `ip` يجب أن يكون عنواناً صالحاً أو `None` (عمود `INET`). التنقية في
    `core.audit.coerce_ip` وتُستدعى من الخدمة قبل الوصول إلى هنا.
    """
    row = LoginSession(
        user_id=user_id,
        refresh_token_hash=refresh_token_hash,
        expires_at=expires_at,
        ip=ip,
        user_agent=user_agent,
    )
    session.add(row)
    return row


async def get_session_by_refresh_hash(
    session: AsyncSession, refresh_token_hash: str
) -> LoginSession | None:
    """يبحث عن الجلسة بالهاش — **بما فيها المُبطَلة**.

    ⚠️ لا يُضاف شرط `revoked_at IS NULL` هنا عن قصد، والسبب هو كشف إعادة
    الاستخدام: لو أخفينا المُبطَلة لصار تقديم رمز تجديد مُدوَّر **غير معروف**
    لا **مُعاد استخدامه**، ولضاع الفرق بين «رمز لا وجود له» و«رمز سُرِق
    ويُعاد تقديمه الآن» — وهو الفرق الذي يبني عليه النظام قرار إبطال كل
    جلسات المستخدم. التصفية على الحالة قرارٌ يخصّ الخدمة لا البحث.
    """
    result = await session.execute(
        select(LoginSession).where(LoginSession.refresh_token_hash == refresh_token_hash)
    )
    return result.scalar_one_or_none()


async def list_sessions(
    session: AsyncSession, user_id: uuid.UUID, *, now: datetime
) -> list[LoginSession]:
    """الجلسات النشطة — غير مُبطَلة ولم تنتهِ صلاحيتها."""
    result = await session.execute(
        select(LoginSession)
        .where(
            LoginSession.user_id == user_id,
            LoginSession.revoked_at.is_(None),
            LoginSession.expires_at > now,
        )
        .order_by(LoginSession.created_at.desc())
    )
    return list(result.scalars().all())


async def revoke_session(session: AsyncSession, row: LoginSession, *, now: datetime) -> None:
    """يُبطل جلسة واحدة — لا يُودع."""
    row.revoked_at = now


async def revoke_all_sessions(
    session: AsyncSession, user_id: uuid.UUID, *, now: datetime, except_id: uuid.UUID | None = None
) -> int:
    """يُبطل كل جلسات المستخدم. يُعيد عدد ما أُبطل.

    ⚠️ يُنفَّذ بـ`UPDATE` واحد لا بحلقة على الصفوف: الإبطال الجماعي يقع في
    ثلاثة مواضع حسّاسة (تغيير كلمة السر، كشف إعادة استخدام رمز، تعطيل حساب)
    وكلها لحظات لا يصحّ أن تكون فيها نافذة يفلت منها صفّ بسبب فشل جزئي في
    منتصف حلقة. الجملة الواحدة تُنجح الكل أو لا شيء.

    و`except_id` لاستثناء جلسة بعينها — يُستخدم عندما نريد إبقاء الجلسة
    التي نفّذت العملية.
    """
    statement = (
        update(LoginSession)
        .where(LoginSession.user_id == user_id, LoginSession.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    if except_id is not None:
        statement = statement.where(LoginSession.id != except_id)

    result = await session.execute(statement)
    return int(result.rowcount or 0)


async def count_active_sessions(session: AsyncSession, user_id: uuid.UUID, *, now: datetime) -> int:
    """يُستخدم في القرار «هل أُبطل جلسات أخرى؟» وفي تقرير `/auth/me`."""
    result = await session.execute(
        select(func.count())
        .select_from(LoginSession)
        .where(
            LoginSession.user_id == user_id,
            LoginSession.revoked_at.is_(None),
            LoginSession.expires_at > now,
        )
    )
    return int(result.scalar_one())
