"""كتابة سجلات التدقيق — `login_audit` و`audit_log`.

━━━ القاعدة الوحيدة التي تحكم هذا الملف ━━━

**لا إيداع هنا. أبداً.** الدالتان تضيفان الصفّ إلى الجلسة وتُعيدانه، ثم
يُكمل المستدعي معاملته ويُودعها. السبب ليس أسلوباً في الكتابة بل صحة الدليل:

لو أودعت دالة التدقيق بنفسها، لكان كل تراجع (rollback) في العملية الأصلية
يترك **واقعة تدقيق لعملية لم تحدث** — سجل يقول «عُدّل الأصل» ولا أصل عُدّل.
وسجل تدقيق يحتوي وقائع لم تقع أسوأ من سجل ناقص: الناقص يُعرف أنه ناقص،
والزائد يُبنى عليه قرار.

وفي الاتجاه المقابل: **فشل الدخول يحتاج إيداعاً صريحاً**، لأن لا تغيير آخر
في الطلب يُودَع معه. لذلك تُودع الخدمة صفّ التدقيق قبل رفع الاستثناء — ولو
لم تفعل، لمحا تراجعُ الجلسة كل أثر للمحاولة الفاشلة، ولصار عدّاد القفل
يتصفّر بعد كل محاولة فلا يُقفل الحساب أبداً.

━━━ لماذا `before` و`after` يمرّان على مُنقٍّ (`_jsonable`)؟ ━━━

لأن `UUID` و`datetime` و`StrEnum` **ليست** قابلة للتحويل إلى JSON. وتمرير
كائن SQLAlchemy كما هو إلى عمود JSONB يفشل عند الإدراج بـ`TypeError` غامض
من طبقة التشغيل — أي أن أول عملية تدقيق حقيقية تُسقط الطلب. والتنقية هنا
تجعل `record_audit(after=asset.__dict__)` تعمل بدل أن تنفجر.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from enum import Enum
from typing import Any, Protocol

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.constants import ActorType, AuditAction, LoginResult
from app.core.context import RequestContext
from app.db.models.identity import AuditLog, LoginAudit

# أطوال الأعمدة — مكرّرة هنا عمداً كحدود قصّ لا كمصدر تعريف.
# سبب القصّ: اسم مستخدم من 5000 حرف في `username_attempted` (String(64))
# يُفشل الإدراج بـ`StringDataRightTruncation` — فيتحوّل فشل دخول عادي إلى
# خطأ 500، ويتحوّل التدقيق نفسه إلى نقطة إسقاط. القصّ يجعل التدقيق ينجو.
_USERNAME_MAX = 64
_REASON_MAX = 64
_RESOURCE_ID_MAX = 128


class ActorLike(Protocol):
    """أي كائن يحمل هوية الفاعل — `Principal` في `core/dependencies.py`.

    ⚠️ **`Protocol` هنا لا استيراد.** لو استوردنا `Principal` لصار
    `core/audit` معتمداً على `core/dependencies`، وهو معتمد عليه بدوره
    (تسجيل الدخول والخروج يُدقَّقان) — فتنشأ دورة استيراد تُسقط الإقلاع.
    النوع البنيوي (Structural Typing) يكسر الدورة ويُبقي التحقّق ساكناً:
    أي كائن يملك هذه الحقول الثلاثة يعمل، ولا يُشترط أن يرث شيئاً.
    """

    user_id: uuid.UUID | None
    api_key_id: uuid.UUID | None
    actor_type: ActorType


# ═══════════════════════════════════════════════════════════════════
# مُنقّي القيم — من كائن بايثون إلى JSONB
# ═══════════════════════════════════════════════════════════════════
def _jsonable(value: Any) -> Any:
    """يحوّل قيمة إلى ما يقبله `jsonb` — تكرارياً وعلى القواميس والقوائم.

    فحص `Enum` **أولاً** مقصود لا اعتباطي: `StrEnum` عضو في `str`، فلو
    تأخّر لالتقطه فحص النصوص وأُعيد الكائن نفسه — فيمرّ إلى JSON لأن
    `StrEnum` يُسلسَل نصاً، لكن بالمصادفة لا بالتصميم. و`IntEnum` كان
    سيصل إلى `json` كعدد صحيح بلا أن يُسلسَل، فيظهر في السجل رقماً مكان
    الاسم. الفحص الصريح أولاً يجعل السلوك واحداً لكل أنواع التعدادات.

    وما لا يُعرف نوعه يُحوَّل بـ`str` بدل أن يُرفض: سجل تدقيق يحمل
    `"<Asset object at 0x...>"` سجل رديء، لكن فقدان الواقعة كلها أسوأ.
    """
    if isinstance(value, Enum):
        return value.value
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (uuid.UUID, datetime, date)):
        return str(value)
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_jsonable(v) for v in value]
    return str(value)


def _coerce_resource_id(value: str | uuid.UUID | int | None) -> str | None:
    """يحوّل مُعرّف المورد إلى نص — العمود `String(128)` لا UUID.

    يخدم مباشرةً وجود موارد مُعرّفاتها نصّية (`alert_id`, `rule_id`) في
    نفس العمود، بلا حاجة إلى عمودين أو إلى جدول ربط.
    """
    if value is None:
        return None
    return str(value)[:_RESOURCE_ID_MAX]


# ═══════════════════════════════════════════════════════════════════
# التدقيق
# ═══════════════════════════════════════════════════════════════════
async def record_login_attempt(
    session: AsyncSession,
    *,
    username: str,
    result: LoginResult,
    user_id: uuid.UUID | None = None,
    reason: str | None = None,
    context: RequestContext | None = None,
) -> LoginAudit:
    """يسجّل **كل** محاولة دخول — نجحت أو فشلت أو قُفل الحساب.

    ⚠️ `username` هو **ما كُتب فعلاً** لا ما وُجد في قاعدة البيانات:
    `user_id` يبقى `None` لمحاولة باسم غير موجود، والاسم المحاول يبقى
    محفوظاً. لو سجّلنا المحاولات الناجحة فقط، لصار الجدول عديم القيمة في
    التحقيق — لأن التحقيق يبدأ من المحاولات التي لم تنجح.

    ولهذا أيضاً لا يوجد أي مسار في هذه الدالة يرفع استثناءً عند فشل
    الدخول: هي تُسجّل الفشل، ولا تُحدثه.
    """
    attempt = LoginAudit(
        user_id=user_id,
        username_attempted=username[:_USERNAME_MAX],
        result=str(result),
        reason=reason[:_REASON_MAX] if reason else None,
        ip=context.ip if context else None,
        user_agent=context.user_agent if context else None,
    )
    session.add(attempt)
    return attempt


async def record_audit(
    session: AsyncSession,
    *,
    action: AuditAction,
    resource_type: str,
    resource_id: str | uuid.UUID | int | None = None,
    actor: ActorLike | None = None,
    actor_type: ActorType | None = None,
    api_key_id: uuid.UUID | None = None,
    before: Any = None,
    after: Any = None,
    context: RequestContext | None = None,
) -> AuditLog:
    """يسجّل عملية كتابة واحدة — بالقيمة **قبل** وبعد.

    ━━━ لماذا `before` و`after` كاملين لا فرقاً بينهما؟ ━━━

    لأن سؤال التحقيق ليس «ماذا تغيّر» بل **«ما كانت القيمة لحظة القرار»**.
    فرقٌ يقول `criticality: 3 → 5` لا يجيب عن «أكان الأصل حرجاً حين أُغلق
    التنبيه؟». والصفّ الكامل يجيب.

    ━━━ ترتيب الأولوية بين `actor` و`actor_type` ━━━

    `actor` يفوز لأنه يحمل الثلاثة معاً. و`actor_type` منفصلاً موجود لفعل
    النظام (`ActorType.SYSTEM`) حيث لا مستخدم ولا مفتاح — وهو حالة حقيقية:
    التسليم الآلي للمشروعين 2 و3 ومهامّ الصيانة الدورية تكتب في قاعدة
    البيانات بلا فاعل بشري، ونسبتها إلى مستخدم ما كان سيجعل السجل يكذب.

    ⚠️ لا إيداع هنا — راجع رأس الملف.
    """
    if actor is not None:
        resolved_user_id = actor.user_id
        resolved_api_key_id = actor.api_key_id
        resolved_actor_type = actor.actor_type
    else:
        resolved_user_id = None
        resolved_api_key_id = api_key_id
        resolved_actor_type = actor_type or ActorType.SYSTEM

    entry = AuditLog(
        user_id=resolved_user_id,
        actor_type=str(resolved_actor_type),
        api_key_id=resolved_api_key_id,
        action=str(action),
        resource_type=resource_type,
        resource_id=_coerce_resource_id(resource_id),
        before=_jsonable(before) if before is not None else None,
        after=_jsonable(after) if after is not None else None,
        ip=context.ip if context else None,
        request_id=context.request_id if context else None,
    )
    session.add(entry)
    return entry


async def record_audit_for_actor(
    session: AsyncSession,
    actor: ActorLike,
    *,
    action: AuditAction,
    resource_type: str,
    resource_id: str | uuid.UUID | int | None = None,
    before: Any = None,
    after: Any = None,
    context: RequestContext | None = None,
) -> AuditLog:
    """اختصار الاستخدام الغالب: الفاعل موجود دائماً في نقاط النهاية المحميّة.

    وجودها كدالة مستقلة لا كوسيط افتراضي في `record_audit` مقصود: الترتيب
    `(session, actor, *, ...)` يمنع تمرير الفاعل موضعياً خطأً مكان
    `resource_type` — وهو خطأ يكتب في سجل التدقيق نوعَ مورد غريباً بدل أن
    يفشل.
    """
    return await record_audit(
        session,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        actor=actor,
        before=before,
        after=after,
        context=context,
    )
