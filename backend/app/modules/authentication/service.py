"""منطق المصادقة — الدخول والتجديد والخروج وتغيير كلمة السر.

━━━ القاعدة التي تحكم كل دالة هنا ━━━

**كل رفض يُسجَّل، وكل تسجيل يُودَع قبل الرفع.** الترتيب ليس تفصيلاً: رافع
الاستثناء يقطع التنفيذ، و`get_db_session` يتراجع عن المعاملة عند أي استثناء
([session.py](backend/app/db/session.py)). فلو رُفع الاستثناء قبل الإيداع
لضاع **سطر التدقيق وعدّاد المحاولات الفاشلة معاً** — ولصار عدّاد القفل
يتصفّر بعد كل محاولة، فلا يُقفل الحساب أبداً، وتبدو الميزة موجودة في الكود
وغائبة في التشغيل. ولهذا كل مسار فشل يمرّ على `_fail` الواحدة.

━━━ ⚠️ خمسة قرارات تُسأل عنها في المناقشة ━━━

**١. ترتيب الفحوص: القفل ← كلمة السر ← التعطيل.**

فحص القفل **قبل** التحقّق من كلمة السر هو غرض القفل نفسه: إيقاف التخمين لا
إبطائه. وفحص التعطيل **بعد** التحقّق من كلمة السر — لأن ردّ 403 «حساب معطَّل»
لمن لا يعرف كلمة السر يُخبره أن الحساب **موجود**، فيصير الحساب المعطَّل قناة
تعداد حسابات. أما من يعرف كلمة السر فإخباره بأن حسابه موقوف هو الغرض: وإلا
ظلّ يعيد المحاولة حتى يُقفل حسابه هو أيضاً.

**٢. `403` «غير مفعَّل» بعد `401` «كلمة سر خطأ» — لا قبلها.** راجع (١).

**٣. تسوية الزمن عند اسم مستخدم غير موجود.** اسم غير موجود يُمرَّر على
`verify_password` بهاش وهمي، فيستهلك التحقّق ~50 مللي ثانية كاسم موجود.
وبدون ذلك يردّ مسار «لا وجود» في ميكروثوانٍ ومسار «موجود وكلمة السر خطأ» في
50 مللي ثانية — وهو فرق **قابل للقياس من الشبكة** يحوّل الـ API إلى أداة
تعداد حسابات بلا أي رسالة خطأ. وفي المقابل لا يُسجَّل الاسم الوهمي بمُعرّف
مستخدم، فيبقى التحقيق قادراً على التمييز.

**٤. `locked_until` فارغ مع `is_locked` صحيح = قفل إداري لا مؤقّت.**

الحالتان مختلفتان ولا يصحّ دمجهما: القفل بمحاولات فاشلة يحمل `locked_until`
وينتهي وحده، والقفل الإداري (مسؤول يوقف حساباً) لا يحمل وقتاً وينتهي بقرار
بشري. فمعالجة الثانية كأولى كانت **تفتح الحساب الموقوف إدارياً تلقائياً**
بعد أول فحص.

**٥. كشف إعادة استخدام رمز مُبطَل يُبطل كل الجلسات.**

هذا هو سبب بقاء صفّ الجلسة المُبطَلة قابلاً للبحث في المستودع (راجع
`get_session_by_refresh_hash`): تقديم رمز مُدوَّر إشارة سرقة، لا خطأ مستخدم.
⚠️ والثمن مقبول ومعلَن: تبويبان يُجدّدان في اللحظة نفسها يُبطلان جلسة أحدهما
— والبديل (نافذة سماح) هو بالضبط ما يحتاجه السارق ليعمل بلا أثر.
"""

from __future__ import annotations

import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import NoReturn

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit, record_login_attempt
from app.core.config import get_settings
from app.core.constants import AuditAction, LoginResult
from app.core.context import RequestContext
from app.core.dependencies import Principal, build_principal, now_utc
from app.core.exceptions import (
    AccountDisabledError,
    AccountLockedError,
    AuthenticationError,
    NotFoundError,
    PasswordPolicyError,
    TokenInvalidError,
)
from app.core.security import (
    create_access_token,
    hash_password,
    hash_refresh_token,
    needs_rehash,
    new_refresh_token,
    password_policy_violations,
    verify_password,
)
from app.db.models.identity import Session as LoginSession
from app.db.models.identity import User
from app.modules.authentication import repository as repo

# ═══════════════════════════════════════════════════════════════════
# أدوات داخلية
# ═══════════════════════════════════════════════════════════════════
_DUMMY_PASSWORD_HASH: str | None = None


def _dummy_password_hash() -> str:
    """هاش وهمي للتحقق الوهمي — يُبنى مرة واحدة عند أول استخدام.

    ⚠️ **لا يُكتب في الكود هاش ثابت.** هاش مكتوب نصاً يحمل معاملات Argon2
    المجمَّدة لحظة كتابته، فرفع `memory_cost` مستقبلاً يجعل التحقّق الوهمي
    أسرع من الحقيقي — فيعود فرق الزمن الذي جاءت الدالة لإخفائه، **بصمت**
    وبلا أي اختبار يفشل. البناء عند التشغيل يبقي المعاملتين متطابقتين بحكم
    أنهما من نفس المُجزِّئ.

    والبناء عند أول نداء لا عند الاستيراد: 64 ميبيبايت و~50 مللي ثانية في
    زمن إقلاع التطبيق ثمنٌ لا داعي له في عملية لا تُصادق أحداً.
    """
    global _DUMMY_PASSWORD_HASH
    if _DUMMY_PASSWORD_HASH is None:
        _DUMMY_PASSWORD_HASH = hash_password(secrets.token_urlsafe(32))
    return _DUMMY_PASSWORD_HASH


def _access_expires_in() -> int:
    return get_settings().jwt.access_ttl_minutes * 60


def _refresh_expiry(now: datetime) -> datetime:
    return now + timedelta(hours=get_settings().jwt.refresh_ttl_hours)


@dataclass(frozen=True, slots=True)
class IssuedAuth:
    """ما يُعاد من الدخول والتجديد — الرموز **والهوية** معاً.

    الهوية تُبنى هنا لا في الراوتر: بناءها يحتاج جلسة قاعدة البيانات،
    وتمرير الجلسة إلى الراوتر ليبنيها بنفسه كان يجعل الراوتر يملك منطقاً.
    وهي مبنية بـ`build_principal` نفسها التي تبني الفاعل في كل طلب محميّ —
    فاستجابة الدخول واستجابة `/auth/me` لا تفترقان أبداً.
    """

    principal: Principal
    access_token: str
    refresh_token: str
    expires_in: int


async def _fail(
    session: AsyncSession,
    *,
    error: Exception,
    username: str,
    result: LoginResult,
    user_id: uuid.UUID | None = None,
    reason: str | None = None,
    context: RequestContext | None = None,
) -> NoReturn:
    """★★ يُسجّل المحاولة، **يُودعها**، ثم يرفع. لا يعود أبداً.

    ━━━ لماذا الإيداع هنا بالذات؟ ━━━

    لأنه لا يوجد تغيير آخر يُودَع مع السطر: مسار الفشل لا يُنشئ جلسة ولا
    يُحدّث مستخدماً ناجحاً. فبلا `commit` صريح يتراجع كل شيء عند رفع
    الاستثناء، ويبقى **عدّاد المحاولات الفاشلة على حاله** — أي أن الحساب
    لا يُقفل مهما بلغت المحاولات، وسجل التدقيق لا يحمل أثراً واحداً عنها.
    والعطل صامت تماماً: كل استجابة تبدو صحيحة.

    والدالة ترفع بعد الإيداع لا قبله، فترتيب السطرين هو الفرق بين حارس يعمل
    وحارس موجود في الكود فقط.

    ━━━ ⚠️ `NoReturn` ليست زينة ━━━

    لأن المُدقّق الثابت (mypy) يعتمد عليها ليضيّق نوع `User | None` بعد كل
    نداء لها. ولو كانت `-> None` لظلّ `user` محتملاً `None` بعد فرع «الاسم
    غير موجود»، فيُبلّغ المُدقّق عن كل سطر يليه — وتُضاف فحوص `None` زائدة
    تُخفي الفحص الحقيقي بينها.
    """
    await record_login_attempt(
        session,
        username=username,
        result=result,
        user_id=user_id,
        reason=reason,
        context=context,
    )
    await session.commit()
    raise error


def _lock_state(user: User, now: datetime) -> str:
    """حالة القفل: `none` أو `temporary` أو `administrative`.

    ⚠️ هذا **القرار الوحيد** في الملف الذي يفصل القفل المؤقّت عن الإداري،
    وله موضع واحد كي لا تتفرّق القاعدة على ثلاثة مواضع تتفق اليوم وتختلف
    غداً. راجع القرار (٤) في رأس الملف.
    """
    if not user.is_locked:
        return "none"
    if user.locked_until is None:
        return "administrative"
    if user.locked_until <= now:
        return "none"  # انتهى القفل المؤقّت — يُفتح ضمناً بلا مهمة صيانة
    return "temporary"


# ═══════════════════════════════════════════════════════════════════
# الدخول
# ═══════════════════════════════════════════════════════════════════
async def login(
    session: AsyncSession,
    *,
    username: str,
    password: str,
    context: RequestContext | None = None,
) -> IssuedAuth:
    """يصادق مستخدماً ويُصدر زوج الرموز — أو يرفع بعد تسجيل المحاولة.

    لا تُلتقط كلمة السر في أي سجل ولا في أي صفّ تدقيق؛ ما يُسجَّل هو
    **النتيجة والسبب** فقط. وقيمة `username` تُسجَّل كما كُتبت لا كما وُجدت.
    """
    settings = get_settings()
    now = now_utc()
    attempted = username.strip()

    user = await repo.get_user_by_username(session, attempted)

    if user is None:
        # ★ تسوية الزمن — راجع القرار (٣). الترتيب مهم: التحقّق الوهمي **قبل**
        # الرفع، وإلا كان فرق الزمن بين الحالتين قابلاً للقياس من الشبكة.
        verify_password(password=password, password_hash=_dummy_password_hash())
        await _fail(
            session,
            error=AuthenticationError("اسم المستخدم أو كلمة السر غير صحيحة"),
            username=attempted,
            result=LoginResult.FAILED,
            reason="unknown_user",
            context=context,
        )

    lock = _lock_state(user, now)

    if lock == "administrative":
        await _fail(
            session,
            error=AccountLockedError("الحساب موقوف إدارياً — راجع مسؤول النظام"),
            username=attempted,
            result=LoginResult.LOCKED,
            user_id=user.id,
            reason="administrative_lock",
            context=context,
        )

    if lock == "temporary":
        await _fail(
            session,
            error=AccountLockedError(_lockout_message(user, now)),
            username=attempted,
            result=LoginResult.LOCKED,
            user_id=user.id,
            reason="locked_out",
            context=context,
        )

    if not verify_password(password=password, password_hash=user.password_hash):
        # ★ القفل يُحسب هنا لا في `_fail`: القرار يخصّ هذه الطبقة، وحدّ
        # المحاولات ومدة القفل يأتيان من الإعداد لا من ثوابت مكتوبة.
        locked_now = await repo.register_failed_attempt(
            user,
            max_attempts=settings.auth.max_failed_attempts,
            lockout_seconds=settings.auth.lockout_minutes * 60,
            now=now,
        )
        await _fail(
            session,
            error=(
                AccountLockedError(_lockout_message(user, now))
                if locked_now
                else AuthenticationError("اسم المستخدم أو كلمة السر غير صحيحة")
            ),
            username=attempted,
            result=LoginResult.LOCKED if locked_now else LoginResult.FAILED,
            user_id=user.id,
            reason="exceeded_attempts" if locked_now else "bad_password",
            context=context,
        )

    # ─── من هنا: كلمة السر صحيحة ───
    if not user.is_active:
        # ★ بعد التحقّق لا قبله — راجع القرارين (١) و(٢). من وصل إلى هنا
        # يملك كلمة السر فعلاً، فإخباره بأن حسابه موقوف لا يكشف شيئاً لغيره.
        await _fail(
            session,
            error=AccountDisabledError("هذا الحساب معطَّل — راجع مسؤول النظام"),
            username=attempted,
            result=LoginResult.FAILED,
            user_id=user.id,
            reason="account_disabled",
            context=context,
        )

    # ترقية صامتة: الهاش القديم يُعاد بناؤه بالمعاملات الحالية ما دامت كلمة
    # السر الصريحة متوفّرة هنا — وهي لا تتوفّر في أي موضع آخر، فلا فرصة
    # ثانية لترقية هاش قديم بلا مطالبة المستخدم بتغيير كلمته.
    if needs_rehash(user.password_hash):
        await repo.set_password(user, password_hash=hash_password(password), now=now)

    await repo.reset_failed_attempts(user)
    await repo.touch_last_login(user, now)

    issued = await _issue(session, user=user, context=context, now=now)

    await record_login_attempt(
        session,
        username=attempted,
        result=LoginResult.SUCCESS,
        user_id=user.id,
        context=context,
    )
    await session.commit()
    return issued


def _lockout_message(user: User, now: datetime) -> str:
    """يقول للمستخدم متى يستطيع المحاولة — بلا كشف ما لا يلزم.

    ذِكر المدة ليس تسريباً: صاحب الحساب يحتاجها ليعرف أن الأمر انتظار لا
    عطل، ومن ليس صاحبه يعرف من الردّ أن الحساب مقفل أصلاً.
    """
    if user.locked_until is None:
        return "الحساب موقوف إدارياً — راجع مسؤول النظام"
    remaining = user.locked_until - now
    minutes = max(1, int(remaining.total_seconds() // 60) + 1)
    return f"الحساب مقفل مؤقتاً بعد محاولات فاشلة — أعد المحاولة بعد {minutes} دقيقة"


async def _issue(
    session: AsyncSession,
    *,
    user: User,
    context: RequestContext | None,
    now: datetime,
) -> IssuedAuth:
    """يُنشئ صفّ جلسة ويُصدر زوج الرموز — **بلا إيداع**.

    ⚠️ الرمز الخام لا يُخزَّن: يُخزَّن `hash_refresh_token(token)` فقط. ولو
    خُزِّن الخام لصار أي اطلاع على قاعدة البيانات — نسخة احتياطية، استعلام
    دعم، تسريب — كافياً لانتحال جلسة كل مستخدم بلا كسر أي تجزئة.
    """
    raw_refresh = new_refresh_token()
    await repo.create_login_session(
        session,
        user_id=user.id,
        refresh_token_hash=hash_refresh_token(raw_refresh),
        expires_at=_refresh_expiry(now),
        # ⚠️ العنوان يأتي من `RequestContext` المُقنَّن أصلاً — تمريره كما
        # جاء من الطلب يُفشل الإدراج في عمود `INET` عند أول بيئة اختبار.
        ip=context.ip if context else None,
        user_agent=context.user_agent if context else None,
    )

    return IssuedAuth(
        principal=await build_principal(session, user),
        access_token=create_access_token(user.id, now=now),
        refresh_token=raw_refresh,
        expires_in=_access_expires_in(),
    )


# ═══════════════════════════════════════════════════════════════════
# التجديد — التدوير وكشف إعادة الاستخدام
# ═══════════════════════════════════════════════════════════════════
async def refresh(
    session: AsyncSession,
    *,
    refresh_token: str,
    context: RequestContext | None = None,
) -> IssuedAuth:
    """يدوّر زوج الرموز — كل تجديد يُنشئ **صفّ جلسة جديداً**.

    ━━━ ⚠️ لماذا صفّ جديد لا تحديث الهاش في مكانه؟ ━━━

    لأن التحديث في المكان يمحو الهاش القديم، فلا يبقى ما يُبحث به عند تقديم
    الرمز القديم لاحقاً — فيصير «رمز مُعاد استخدامه» و«رمز لا وجود له»
    الحالةَ نفسها، ويضيع كشف السرقة كلياً. إبقاء الصفّ القديم مُبطَلاً
    بهاشه هو **الذاكرة** التي يقوم عليها الكشف.

    والرمز المُبطَل والمنتهي يُعاملان معاملة مختلفة عن قصد: الأول يُبطل كل
    الجلسات (القرار ٥)، والثاني يُرفض وحده — لأن انتهاء الصلاحية حالة عادية
    يمرّ بها كل مستخدم، وإبطال كل جلساته لأجلها كان يُخرج المستخدم من كل
    أجهزته كل 8 ساعات.
    """
    now = now_utc()

    row = await repo.get_session_by_refresh_hash(session, hash_refresh_token(refresh_token))
    if row is None:
        raise TokenInvalidError("رمز التجديد غير صالح")

    if row.revoked_at is not None:
        await _handle_token_reuse(session, row=row, now=now, context=context)

    if row.expires_at <= now:
        await repo.revoke_session(session, row, now=now)
        await session.commit()
        raise TokenInvalidError("انتهت صلاحية رمز التجديد — أعد الدخول")

    user = await repo.get_user_by_id(session, row.user_id)
    if user is None:
        # حساب محذوف ناعماً وجلسة قائمة: إبطال الجلسة ورفض صريح. والحساب
        # المحذوف لا يُصادَق — وهو نقيض معنى حذفه. و401 عام لا 404.
        await repo.revoke_session(session, row, now=now)
        await session.commit()
        raise TokenInvalidError("الجلسة لم تعد صالحة")

    if not user.is_active:
        # ★ التعطيل **يقطع** الجلسات القائمة بخلاف القفل — راجع القرار (١)
        # في `core/dependencies.py`: التعطيل قرار إداري غايته سحب الوصول.
        await repo.revoke_all_sessions(session, user.id, now=now)
        await session.commit()
        raise AccountDisabledError("هذا الحساب معطَّل — راجع مسؤول النظام")

    # ⚠️ القفل لا يُفحص هنا: جلوسه أمام شاشة قائمة ثم محاولته التجديد لا
    # يجوز أن تفشل. راجع القرار (١) في `core/dependencies.py`.

    await repo.revoke_session(session, row, now=now)
    issued = await _issue(session, user=user, context=context, now=now)
    await session.commit()
    return issued


async def _handle_token_reuse(
    session: AsyncSession,
    *,
    row: LoginSession,
    now: datetime,
    context: RequestContext | None,
) -> NoReturn:
    """★★ رمز مُدوَّر قُدِّم مرة ثانية ⇒ إبطال كل جلسات صاحبه.

    ━━━ لماذا كل الجلسات لا هذه وحدها؟ ━━━

    لأن وجود الرمز المُبطَل في يد قادِمه يعني أحد أمرين، وكلاهما يستوجب
    الإبطال الكامل: إمّا أنه سُرق (فالسارق يملك نسخة، ولا نعرف أي جلسة
    يملك منها)، أو أن المستخدم نفسه أعاد تقديم رمز قديم من تبويب مهمَل —
    وفي الحالتين إبقاء الجلسات الأخرى قائمة يعني إبقاء وصول قد يكون
    للسارق. والأمان هنا **مُغلَق** لأن كلفة الخطأ غير متماثلة: إخراج
    المستخدم ليس عطلاً، وإبقاء وصول سارق ثغرة.

    والواقعة تُكتب في `audit_log` لا `login_audit`: ليست محاولة دخول بل
    **إجراء** اتُّخذ على الجلسات. و`action = update` على `session` هو الوصف
    الصادق — لم نُنشئ شيئاً ولم نحذف، بل حدّثنا `revoked_at` لمجموعة صفوف.
    ومحاولة تمثيلها بقيمة جديدة في `AuditAction` كانت تحتاج تهجيراً خامساً
    لقيمة لا يطلبها النصّ، والوصف الحالي لا يفقد معلومة.
    """
    revoked = await repo.revoke_all_sessions(session, row.user_id, now=now)

    await record_audit(
        session,
        action=AuditAction.UPDATE,
        resource_type="session",
        resource_id=row.id,
        before={"revoked_at": None},
        after={"revoked_at": str(now), "reason": "refresh_token_reuse", "revoked_count": revoked},
        context=context,
    )
    await session.commit()
    raise TokenInvalidError("رمز التجديد مُبطَل — أُبطلت كل جلسات هذا الحساب")


# ═══════════════════════════════════════════════════════════════════
# الخروج
# ═══════════════════════════════════════════════════════════════════
async def logout(
    session: AsyncSession,
    *,
    principal: Principal,
    refresh_token: str,
    all_sessions: bool = False,
    context: RequestContext | None = None,
) -> int:
    """يُبطل الجلسة الحالية أو كل جلسات المستخدم. يُعيد عدد ما أُبطل.

    ━━━ ⚠️ لماذا يلزم **الاثنان**: رمز وصول صالح ورمز تجديد مطابق؟ ━━━

    لأن كلاً منهما وحده لا يكفي: رمز الوصول لا يحمل مُعرّف جلسته (راجع
    `TokenPair` في `schemas.py`)، فبلا رمز التجديد لا نعرف **أي** جلسة
    نُبطل. ورمز التجديد وحده لا يُثبت أن المُرسِل يملك الجلسة الآن — من
    سرقه يستطيع أن يُبطل جلسة صاحبه. اجتماعهما هو الإثبات.

    ⚠️ ورمز تجديد **مجهول** لا يرفع استثناءً بل يُعيد صفراً: الخروج عملية
    يُفترض أن تنجح دائماً، وقفلها بخطأ يجعل مسار «انسَ الخروج» عالقاً. أما
    رمز تجديد **يخصّ مستخدماً آخر** فيرفع 401 — لأن تقديمه ليس خطأ مستخدم
    بل محاولة استخدام اعتماد لا يملكه.
    """
    now = now_utc()
    revoked = 0

    if all_sessions:
        revoked = await repo.revoke_all_sessions(session, principal.user_id, now=now)
    else:
        row = await repo.get_session_by_refresh_hash(
            session, hash_refresh_token(refresh_token)
        )
        if row is not None and row.user_id != principal.user_id:
            raise TokenInvalidError("رمز التجديد لا يخصّ هذا الحساب")
        if row is not None:
            await repo.revoke_session(session, row, now=now)
            revoked = 1

    await record_audit(
        session,
        action=AuditAction.LOGOUT,
        resource_type="session",
        resource_id=principal.user_id,
        actor=principal,
        before={"revoked_at": None, "active": True},
        after={"revoked_at": str(now), "all_sessions": all_sessions, "revoked_count": revoked},
        context=context,
    )
    await session.commit()
    return revoked


# ═══════════════════════════════════════════════════════════════════
# تغيير كلمة السر
# ═══════════════════════════════════════════════════════════════════
async def change_password(
    session: AsyncSession,
    *,
    principal: Principal,
    current_password: str,
    new_password: str,
    context: RequestContext | None = None,
) -> int:
    """يغيّر كلمة السر ويُبطل **كل** الجلسات. يُعيد عدد ما أُبطل.

    ━━━ ⚠️ لماذا تُبطل الجلسة الحالية نفسها؟ ━━━

    لأن رمز الوصول لا يحمل مُعرّف جلسته، فاستثناؤها يحتاج معرفة أي جلسة
    أصدرته — وهي معلومة لا يملكها النظام أصلاً. وإبقاء الجلسات كلها أسوأ من
    إبطالها كلها: تغيير كلمة السر هو **الإجراء المتوقّع عند الشك في تسرّب
    رمز**، فإبقاء الجلسات ينقض الغرض منه. الثمن إعادة دخول واحدة، وهي
    مقبولة ومعلَنة في `ChangePasswordResponse.sessions_revoked`.

    والتحقّق من الكلمة الحالية إلزامي (راجع `ChangePasswordRequest`): بلا
    إبطال كل شيء، رمزٌ مسروق يستطيع أن يقفل صاحب الحساب خارجاً بطلب واحد.
    """
    now = now_utc()

    user = await repo.get_user_by_id(session, principal.user_id)
    if user is None:
        raise AuthenticationError("الحساب غير موجود")

    if not verify_password(password=current_password, password_hash=user.password_hash):
        # ⚠️ لا `_fail` هنا: هذه ليست محاولة دخول، فلا تُكتب في `login_audit`
        # ولا تُغذّي عدّاد القفل. ولو غذّته لصار حاملُ رمز مسروق قادراً على
        # قفل الحساب بإرسال كلمات سر خاطئة إلى هذه النقطة.
        await _record_password_failure(session, principal=principal, context=context)
        raise AuthenticationError("كلمة السر الحالية غير صحيحة")

    violations = password_policy_violations(
        new_password, username=user.username, email=user.email
    )
    if verify_password(password=new_password, password_hash=user.password_hash):
        # كلمة السر الجديدة = القديمة. ليست مخالفة تعقيد بل مخالفة **معنى**:
        # الطلب جاء ليتغيّر السرّ، وقبوله بلا تغيير يوهم المستخدم أن شيئاً
        # تغيّر — وهو أسوأ من الرفض.
        violations.append("كلمة السر الجديدة مطابقة للحالية — لم يتغيّر شيء")
    if violations:
        raise PasswordPolicyError(violations)

    # ⚠️ القيمة السابقة تُلتقط **قبل** `set_password` لا بعده. قراءتها بعده
    # تُعطي القيمة الجديدة، فيصير `before` مساوياً لـ`after` في السجل — أي
    # واقعة تدقيق تقول «تغيّر من س إلى س». وهي أسوأ من حقل فارغ: تبدو
    # معلومة كاملة وهي ليست كذلك، ولا يفشل أي اختبار سلوكي لأجلها.
    previous_changed_at = _iso(user.password_changed_at)

    await repo.set_password(user, password_hash=hash_password(new_password), now=now)
    revoked = await repo.revoke_all_sessions(session, user.id, now=now)

    await record_audit(
        session,
        action=AuditAction.PASSWORD_CHANGE,
        resource_type="user",
        resource_id=user.id,
        actor=principal,
        # ⚠️ لا يُسجَّل أي هاش — لا القديم ولا الجديد. الحقل الوحيد الذي
        # يتغيّر في السجل هو الزمن؛ وقيمة الهاش في سجل تدقيق تمنح من يقرأ
        # السجل مادة كسر خارج النظام، وهو تسريب لا يقابله أي مكسب.
        before={"password_changed_at": previous_changed_at},
        after={"password_changed_at": str(now), "sessions_revoked": revoked},
        context=context,
    )
    await session.commit()
    return revoked


async def _record_password_failure(
    session: AsyncSession, *, principal: Principal, context: RequestContext | None
) -> None:
    """يسجّل محاولة تغيير كلمة سر فاشلة — ويُودع قبل الرفع.

    ⚠️ تُسجَّل في `audit_log` لا `login_audit`: الفاعل **مُصادَق عليه بالفعل**
    (يملك رمز وصول صالحاً)، فليست محاولة دخول. وهي أهمّ من محاولة دخول فاشلة
    في التحقيق: تعني أن من يحمل رمزاً صالحاً جرّب كلمات سر — أي رمز مسروق
    يُختبر، أو مستخدم يحاول تجاوز حدّ الصلاحيات.
    """
    await record_audit(
        session,
        action=AuditAction.UPDATE,
        resource_type="user",
        resource_id=principal.user_id,
        actor=principal,
        after={"reason": "wrong_current_password", "changed": False},
        context=context,
    )
    await session.commit()


def _iso(value: datetime | None) -> str | None:
    return str(value) if value is not None else None


# ═══════════════════════════════════════════════════════════════════
# الجلسات
# ═══════════════════════════════════════════════════════════════════
async def list_sessions(
    session: AsyncSession, *, principal: Principal
) -> list[LoginSession]:
    """جلسات المستخدم النشطة — **جلساته هو**، والفاعل هو ما يحدّدها.

    ⚠️ `principal.user_id` لا وسيط من الطلب: هذه هي النقطة التي لو أخذت
    مُعرّف مستخدم من المسار لصارت IDOR — أي مستخدم يقرأ جلسات غيره ويعرف
    من أي عنوان دخل ومن أي متصفح. والاختبار الآلي لهذا في `test_auth_api`.
    """
    return await repo.list_sessions(session, principal.user_id, now=now_utc())


async def revoke_session(
    session: AsyncSession,
    *,
    principal: Principal,
    session_id: uuid.UUID,
    context: RequestContext | None = None,
) -> None:
    """يُبطل جلسة بعينها — بشرط أن تكون **لمن يطلب**.

    ⚠️ الشرط `row.user_id != principal.user_id` هو الفرق بين «إدارة جلساتي»
    و«إبطال جلسات أي أحد يعرف مُعرّفه». ولا يُكشف وجود الجلسة لمن لا يملكها:
    404 لا 403 — لأن 403 تعني «الجلسة موجودة لكن ليست لك»، وهي معلومة عن
    جلسات مستخدم آخر لا يصحّ تأكيدها ولا نفيها.
    """
    now = now_utc()
    row = await session.get(LoginSession, session_id)

    if row is None or row.user_id != principal.user_id:
        raise NotFoundError("الجلسة غير موجودة")

    await repo.revoke_session(session, row, now=now)
    await record_audit(
        session,
        action=AuditAction.UPDATE,
        resource_type="session",
        resource_id=row.id,
        actor=principal,
        before={"revoked_at": None},
        # ⚠️ لا `ip` ولا `user_agent` في `before`: هما بيانات الجلسة المُبطَلة،
        # وكتابتهما تنقل تفاصيل جلسة (من أي جهاز) إلى سجل عام يقرأه من يملك
        # `audit:read` فقط. المُعرّف يكفي للربط.
        after={"revoked_at": str(now), "reason": "user_revoked"},
        context=context,
    )
    await session.commit()
