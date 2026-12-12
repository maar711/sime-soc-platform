"""استعادة كلمة السر برمز مؤقّت أحادي الاستخدام.

الرمز **لا يُخزَّن خاماً** ولا يُعاد في الاستجابة افتراضياً. التخزين في Redis
بـ`TTL`، والمفتاح `sha256(token)` — فمن يقرأ الذاكرة أو نسخة احتياطية لا
يستطيع إعادة استخدام الرمز. وبعد الاستخدام يُحذف فوراً، فلا يصلح مرتين.

━━━ لماذا لا جدول في PostgreSQL؟ ━━━

لأن الرمز حالة عابرة عمرها دقائق، و`TTL` في Redis يُنفّذ الانتهاء بلا مهمة
تنظيف ولا صفوف ميتة. والجدول يبقى للبيانات التي تحتاج تدقيقاً دائماً
(المستخدمون، الجلسات، سجل التدقيق) — لا كل شيء.
"""

from __future__ import annotations

import time
import uuid
from threading import Lock

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit
from app.core.config import get_settings
from app.core.constants import ActorType, AuditAction
from app.core.context import RequestContext
from app.core.dependencies import now_utc
from app.core.exceptions import PasswordPolicyError, ValidationFailedError
from app.core.logging import get_logger
from app.core.security import (
    hash_password,
    hash_password_reset_token,
    new_password_reset_token,
    password_policy_violations,
)
from app.modules.authentication import repository as repo

logger = get_logger(__name__)

_memory: dict[str, tuple[str, float]] = {}
_memory_lock = Lock()


def _memory_set(key: str, value: str, ttl: int) -> None:
    with _memory_lock:
        _memory[key] = (value, time.monotonic() + ttl)


def _memory_pop(key: str) -> str | None:
    with _memory_lock:
        value, expires = _memory.pop(key, ("", 0.0))
        if not value or expires <= time.monotonic():
            return None
        return value


async def _store_set(key: str, value: str, ttl: int) -> None:
    try:
        from app.core.clients import get_redis

        await get_redis().set(key, value, ex=ttl)
    except Exception:
        _memory_set(key, value, ttl)


async def _store_pop(key: str) -> str | None:
    try:
        from app.core.clients import get_redis

        redis = get_redis()
        try:
            value = await redis.getdel(key)
        except Exception:
            value = await redis.get(key)
            if value is not None:
                await redis.delete(key)
        return value
    except Exception:
        return _memory_pop(key)


async def _throttle(identifier: str, limit: int, window: int) -> bool:
    """يُعيد True إن كان الطلب مسموحاً — حدّ لكل هوية لا لكل IP فقط."""
    key = f"pwdreset:req:{hash_password_reset_token(identifier)}"
    try:
        from app.core.clients import get_redis

        redis = get_redis()
        count = int(await redis.incr(key))
        if count == 1:
            await redis.expire(key, window)
        return count <= limit
    except Exception:
        return True


async def request_password_reset(
    session: AsyncSession,
    *,
    identifier: str,
    context: RequestContext | None = None,
) -> str | None:
    """يُنشئ رمزاً إن وُجد الحساب. يُعيد الرمز الخام **للاختبار فقط**.

    الراوتر يُعيد استجابة عامة دائماً. إعادة الرمز مشروطة بـ
    `AUTH_EXPOSE_RESET_TOKEN=true` في بيئة تطوير معزولة؛ وإلا فالقناة
    الخارجية (بريد/رسالة) هي المسؤولة عن التسليم.
    """
    settings = get_settings()
    identifier = identifier.strip()
    if not identifier:
        return None

    allowed = await _throttle(
        identifier,
        settings.auth.password_reset_max_per_hour,
        window=3600,
    )
    if not allowed:
        logger.warning(
            "password_reset_throttled",
            identifier_hash=hash_password_reset_token(identifier)[:12],
        )
        return None

    user = await repo.get_user_by_username(session, identifier)
    if user is None:
        user = await repo.get_user_by_email(session, identifier)

    # الحساب غير الموجود أو المعطَّل: لا رمز، ولا فرق ظاهر في الاستجابة.
    if user is None or not user.is_active:
        return None

    token = new_password_reset_token(
        token_bytes=settings.auth.password_reset_token_bytes
    )
    await _store_set(
        f"pwdreset:{hash_password_reset_token(token)}",
        str(user.id),
        ttl=settings.auth.password_reset_ttl_seconds,
    )

    logger.info(
        "password_reset_requested",
        user_id=str(user.id),
        ttl_minutes=settings.auth.password_reset_ttl_minutes,
    )

    if settings.auth.expose_reset_token:
        return token
    return None


async def confirm_password_reset(
    session: AsyncSession,
    *,
    token: str,
    new_password: str,
    context: RequestContext | None = None,
) -> tuple[uuid.UUID, int]:
    """يستهلك الرمز ويغيّر كلمة السر ويُبطل كل الجلسات.

    يُعيد `(user_id, revoked_sessions)`.
    """
    token = token.strip()
    if not token:
        raise ValidationFailedError("رمز الاستعادة مطلوب")

    user_id_raw = await _store_pop(f"pwdreset:{hash_password_reset_token(token)}")
    if not user_id_raw:
        raise ValidationFailedError("رمز الاستعادة غير صالح أو منتهي — اطلب رمزاً جديداً")

    try:
        user_id = uuid.UUID(user_id_raw)
    except ValueError as exc:
        raise ValidationFailedError("رمز الاستعادة غير صالح") from exc

    user = await repo.get_user_by_id(session, user_id)
    if user is None or not user.is_active:
        raise ValidationFailedError("رمز الاستعادة غير صالح")

    violations = password_policy_violations(
        new_password, username=user.username, email=user.email
    )
    if violations:
        raise PasswordPolicyError(violations)

    now = now_utc()
    await repo.set_password(user, password_hash=hash_password(new_password), now=now)
    revoked = await repo.revoke_all_sessions(session, user.id, now=now)

    await record_audit(
        session,
        action=AuditAction.PASSWORD_CHANGE,
        resource_type="user",
        resource_id=user.id,
        actor_type=ActorType.SYSTEM,
        before={"password_changed_at": str(user.password_changed_at)},
        after={
            "password_changed_at": str(now),
            "reason": "password_reset",
            "sessions_revoked": revoked,
        },
        context=context,
    )
    await session.commit()

    logger.info("password_reset_completed", user_id=str(user.id), revoked=revoked)
    return user.id, revoked


def reset_password_reset_state() -> None:
    """يفرّغ المخزن المحلي — للاختبارات فقط."""
    with _memory_lock:
        _memory.clear()
