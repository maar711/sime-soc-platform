"""مصادقة وكلاء SIME المُنصَّبين على أجهزة الشبكة.

━━━ لماذا رمز مشترك لا حساب مستخدم؟ ━━━

الوكيل يقرأ سجلات الجهاز ويرسلها فقط. إعطاؤه حساب مستخدم كامل — بكلمة سر
تُخزَّن على كل جهاز — يوسّع سطح الهجوم إلى قراءة الأحداث وإدارة المنصة. الرمز
المشترك يمنح مسار الإدخال وحده، ويُدوَّر من ملف بيئة الخادم بلا لمس أي جهاز
ما دامت الوكلاء تحدَّث بنفس القيمة.

المقارنة بـ`hmac.compare_digest` لا بـ`==`: مقارنة السلاسل العادية تتوقف عند
أول بايت مختلف، فتُسرّب زمن الاستجابة معلومات عن البادئة الصحيحة.

⚠️ الوكيل لا يمرّ عبر `require_permission`: لا `Principal` ولا قاعدة بيانات هنا.
هذا مقصود — التحقق من السر لا يحتاج استعلاماً، والفشل يقع قبل أي عمل ثقيل.
"""

from __future__ import annotations

import hashlib
import hmac

from fastapi import Request

from app.core.config import get_settings
from app.core.exceptions import AuthenticationError, DependencyUnavailableError

_BEARER_PREFIX = "bearer "
_ENROLLMENT_CONTEXT = "sime-agent-v1:"


def derive_agent_token(master: str, agent_id: str) -> str:
    """Derive a stable per-agent token from a server-side master secret.

    Deterministic on purpose: re-enrollment returns the same token, so an agent
    can recover its credential after a reinstall without a server-side store.
    The master secret never leaves the platform.
    """
    message = f"{_ENROLLMENT_CONTEXT}{agent_id}".encode()
    return hmac.new(master.encode(), message, hashlib.sha256).hexdigest()


def _presented_token(request: Request) -> str:
    """يستخرج السر من `Authorization: Bearer` أو `X-SIME-Agent-Token`."""
    header = request.headers.get("Authorization")
    if header and header.lower().startswith(_BEARER_PREFIX):
        value = header[len(_BEARER_PREFIX) :].strip()
        if value:
            return value
    return (request.headers.get("X-SIME-Agent-Token") or "").strip()


def _presented_agent_id(request: Request) -> str:
    """The agent identifies itself so its derived token can be verified."""
    return (request.headers.get("X-SIME-Agent-Id") or "").strip()[:64]


async def require_agent_token(request: Request) -> None:
    """اعتمادية مسارات `/ingest/agent/*` — ترفض بلا سر صالح.

    ترتيب الفحص مقصود: التعطيل أولاً (503 مفهوم للمشغّل)، ثم عدم التهيئة
    (503 مع خطوة إصلاح)، ثم السر. لا نكشف إن كان الرمز «قريباً» من الصحيح.
    """
    settings = get_settings().agent_ingest
    if not settings.enabled:
        raise DependencyUnavailableError(
            "استقبال وكلاء SIME معطَّل — اضبط SIME_AGENT_ENABLED=true"
        )
    if not settings.is_configured:
        raise DependencyUnavailableError(
            "لم يُضبط مفتاح وكلاء SIME — أضف SIME_AGENT_TOKEN أو "
            "SIME_AGENT_ENROLLMENT_KEY إلى بيئة الخادم وشغّل المنصة"
        )

    presented = _presented_token(request)
    if not presented:
        raise AuthenticationError("رمز وكيل SIME مطلوب في ترويسة Authorization")

    # Legacy shared token (current and previous during rotation).
    for candidate in settings.valid_tokens():
        if hmac.compare_digest(presented, candidate):
            return

    # Per-agent token issued by /ingest/agent/enroll. The agent declares its id
    # in X-SIME-Agent-Id so the server can recompute the derived token.
    agent_id = _presented_agent_id(request)
    master = settings.master_secret()
    if agent_id and master:
        expected = derive_agent_token(master, agent_id)
        if hmac.compare_digest(presented, expected):
            return

    raise AuthenticationError("رمز وكيل SIME غير صالح")

