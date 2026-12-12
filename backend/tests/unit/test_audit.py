"""اختبارات كتابة التدقيق — بلا قاعدة بيانات وبلا تطبيق.

━━━ ما يُختبَر هنا، وما لا يُختبَر ━━━

لا يُختبَر أن الصفّ وصل إلى PostgreSQL: ذلك اختبار تكامل معلَّق حتى يعمل
Docker. ويُختبَر ما يسبق الإدراج ويفشل بصمت أو بانفجار غامض:

    UUID/datetime في JSONB   ← أول عملية تدقيق حقيقية تُسقط الطلب بـTypeError
    اسم مستخدم من 5000 حرف   ← فشل دخول عادي يتحوّل إلى 500
    إيداع داخل دالة التدقيق  ← واقعة تدقيق لعملية تراجعت

والأخيرة ليست اختبار سلوك بل **حارس قرار** كـ`test_token_carries_no_authorization_data`:
مرورها يعني أن السجل صار يحتمل وقائع لم تقع.

⚠️ واختبارات استخراج العنوان و`X-Forwarded-For` انتقلت إلى `test_context.py`
مع الكود نفسه: `coerce_ip` و`RequestContext` صارا في `core/context.py` لقطع
دورة الاستيراد بين `audit` و`dependencies`، والاختبار يتبع الكود لا العكس.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any, cast

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import (
    _jsonable,
    record_audit,
    record_audit_for_actor,
    record_login_attempt,
)
from app.core.constants import ActorType, AuditAction, LoginResult
from app.core.context import RequestContext

_USER_ID = uuid.UUID("01900000-0000-7000-8000-00000000abcd")
_CONTEXT = RequestContext(ip="203.0.113.7", user_agent="Mozilla/5.0", request_id="req-abc-123")


# ═══════════════════════════════════════════════════════════════════
# أدوات الاختبار
# ═══════════════════════════════════════════════════════════════════
class _RecordingSession:
    """جلسة وهمية تسجّل ما أُضيف، **وترفض أي إيداع**.

    `commit` و`flush` ترفعان استثناءً لا تكتفيان بالصمت: لو أودعت دالة
    التدقيق بنفسها لكان الاختبار قد **مرّ** — وهذا أسوأ من عدم اختباره.
    الرفض الصريح يجعل خرق القاعدة فشلاً لا مفاجأة.
    """

    def __init__(self) -> None:
        self.added: list[Any] = []

    def add(self, obj: Any) -> None:
        self.added.append(obj)

    async def commit(self) -> None:
        raise AssertionError("دالة التدقيق أودعت — وهي لا تملك المعاملة")

    async def flush(self) -> None:
        raise AssertionError("دالة التدقيق دفعت — وهي لا تملك المعاملة")


# ═══════════════════════════════════════════════════════════════════
# مُنقّي القيم — JSONB لا يقبل كائنات بايثون
# ═══════════════════════════════════════════════════════════════════
def test_uuid_and_datetime_become_strings() -> None:
    """★ أول عملية تدقيق حقيقية كان ستفشل هنا.

    `record_audit(after=asset.__dict__)` يمرّر `id` كـUUID و`updated_at`
    كـdatetime — وكليهما غير قابل للتحويل إلى JSON. الفشل يظهر كـ`TypeError`
    من طبقة التشغيل لا من عمود JSONB، فيضيع وقت في الاتجاه الخطأ.
    """
    assert _jsonable(_USER_ID) == str(_USER_ID)
    assert _jsonable(datetime(2026, 9, 22, 10, 30, tzinfo=UTC)) == "2026-09-22 10:30:00+00:00"


def test_enum_members_become_their_declared_value() -> None:
    """`StrEnum` يُسلسَل نصاً بالمصادفة؛ هذا الاختبار يجعلها بالتصميم.

    والأهم: `AuditAction` تُخزَّن بصورتها القانونية لا كـ`AuditAction.CREATE`
    — لأن قيد `ck_audit_log_action` في قاعدة البيانات يقارن بالقيمة، فسجل
    يقول `"AuditAction.CREATE"` مرفوض من قاعدة البيانات لا من الكود.
    """
    assert _jsonable(AuditAction.CREATE) == "create"
    assert _jsonable(ActorType.API_KEY) == "api_key"
    assert _jsonable(LoginResult.SUCCESS) == "success"


def test_bool_stays_bool_not_a_number() -> None:
    """`True` يجب أن يبقى `True`.

    `isinstance(True, int)` صحيحة في بايثون، فأي مُنقٍّ يمرّ على `int` أولاً
    بتحويل صريح كان يحوّل `is_active` إلى `1` في سجل التدقيق — وهو فرق
    يُربك المراجع («هل عُطّل أم تُرك مفعَّلاً؟») بلا أن يكسر أي شيء آخر.
    """
    assert _jsonable(True) is True
    assert _jsonable(False) is False
    assert _jsonable(0) == 0


def test_nested_structures_are_walked_recursively() -> None:
    """`before`/`after` قواميس متداخلة عملياً، لا حقول مسطّحة."""
    result = _jsonable(
        {"tags": ["edge", "dmz"], "owner": {"id": _USER_ID, "name": "ahmed"}, "count": 3}
    )

    assert result == {
        "tags": ["edge", "dmz"],
        "owner": {"id": str(_USER_ID), "name": "ahmed"},
        "count": 3,
    }


def test_an_empty_optional_is_json_null_not_a_crash() -> None:
    """`None` يمرّ كما هو — `before=None` يعني «لا قيمة سابقة»، لا «قيمة فارغة»."""
    assert _jsonable(None) is None
    assert _jsonable({"locked_until": None}) == {"locked_until": None}


def test_non_empty_containers_of_unknown_types_do_not_crash() -> None:
    """كائن SQLAlchemy يُحوَّل بـ`str` بدل أن يُرفض.

    سجل تدقيق يحمل `"<Asset object at 0x...>"` سجل رديء — لكن فقدان الواقعة
    كلها أسوأ. والاختبار يثبّت أن التنقية لا ترفع أبداً، لأن رفعها يعني أن
    عملية تدقيق تُسقط العملية الأصلية التي جاءت لتُسجَّل.
    """

    class _Opaque:
        def __str__(self) -> str:
            return "<Asset object>"

    assert _jsonable({"a": _Opaque()}) == {"a": "<Asset object>"}
    assert _jsonable({1, 2}) in ([1, 2], [2, 1])  # مجموعة → قائمة


# ═══════════════════════════════════════════════════════════════════
# تدقيق الدخول
# ═══════════════════════════════════════════════════════════════════
async def test_login_attempt_records_a_failed_attempt_for_an_unknown_username() -> None:
    """★ المحاولة باسم غير موجود تُسجَّل بـ`user_id = None` والاسم كما كُتب.

    لو سجّلنا المحاولات الناجحة فقط لصار الجدول عديم القيمة في التحقيق —
    لأن التحقيق يبدأ من المحاولات التي لم تنجح، وأولها محاولة باسم لا وجود
    له تُكشف محاولة التخمين من نمطها.
    """
    session = _RecordingSession()

    await record_login_attempt(
        cast(AsyncSession, session),
        username="does-not-exist",
        result=LoginResult.FAILED,
        context=_CONTEXT,
    )

    (attempt,) = session.added
    assert attempt.user_id is None
    assert attempt.username_attempted == "does-not-exist"
    assert attempt.result == "failed"
    assert attempt.reason is None
    assert attempt.ip == "203.0.113.7"


async def test_login_attempt_stores_the_reason_and_a_real_user_id() -> None:
    session = _RecordingSession()

    await record_login_attempt(
        cast(AsyncSession, session),
        username="ahmed",
        result=LoginResult.LOCKED,
        user_id=_USER_ID,
        reason="exceeded_attempts",
        context=_CONTEXT,
    )

    (attempt,) = session.added
    assert attempt.user_id == _USER_ID
    assert attempt.result == "locked"
    assert attempt.reason == "exceeded_attempts"
    assert attempt.user_agent == "Mozilla/5.0"


async def test_an_overlong_username_is_truncated_not_rejected() -> None:
    """★ 5000 حرف في `String(64)` = `StringDataRightTruncation` = استجابة 500.

    أي أن محاولة تخمين باسم طويل تُحوّل فشل دخول عادي إلى خطأ خادم، **وتُسقط
    سطر التدقيق نفسه** — فيصير التدقيق نفسه نقطة إسقاط. القصّ يجعل السطر ينجو.
    """
    session = _RecordingSession()

    await record_login_attempt(
        cast(AsyncSession, session),
        username="a" * 5000,
        result=LoginResult.FAILED,
        reason="r" * 500,
    )

    (attempt,) = session.added
    assert len(attempt.username_attempted) == 64
    assert len(attempt.reason) == 64


async def test_login_attempt_works_without_a_context() -> None:
    """الفعل من داخل المهمة أو الـ CLI بلا طلب HTTP — لا انفجار على `None`.

    والعنوان يبقى `NULL` لا صفراً ولا نصاً بديلاً: «لا أعرف من أين جاء»
    وصفٌ صادق، وأي قيمة مكانه في سجل تدقيق تكون معلومة مخترعة.
    """
    session = _RecordingSession()

    await record_login_attempt(
        cast(AsyncSession, session), username="cli", result=LoginResult.SUCCESS, context=None
    )

    (attempt,) = session.added
    assert attempt.ip is None
    assert attempt.user_agent is None


# ═══════════════════════════════════════════════════════════════════
# تدقيق عمليات الكتابة
# ═══════════════════════════════════════════════════════════════════
async def test_audit_entry_carries_before_and_after_and_the_request_id() -> None:
    session = _RecordingSession()

    await record_audit(
        cast(AsyncSession, session),
        action=AuditAction.UPDATE,
        resource_type="asset",
        resource_id=_USER_ID,
        actor_type=ActorType.SYSTEM,
        before={"status": "active", "criticality": 3},
        after={"status": "maintenance", "criticality": 3},
        context=_CONTEXT,
    )

    (entry,) = session.added
    assert entry.action == "update"
    assert entry.resource_type == "asset"
    assert entry.resource_id == str(_USER_ID)
    assert entry.before == {"status": "active", "criticality": 3}
    assert entry.after == {"status": "maintenance", "criticality": 3}
    assert entry.request_id == "req-abc-123"
    assert entry.ip == "203.0.113.7"


async def test_a_system_action_is_not_attributed_to_a_human() -> None:
    """★ التسليم الآلي والمهام الدورية تكتب بلا فاعل بشري.

    نسبتُها إلى مستخدم ما كانت ستجعل السجل يكذب، ويسأل المدقّق «لماذا عدّل
    أحمد 4000 صفّ الليلة؟» ولا جواب. `actor_type = system` مع `user_id = NULL`
    هو الوصف الصادق.
    """
    session = _RecordingSession()

    await record_audit(
        cast(AsyncSession, session),
        action=AuditAction.HANDOFF_DELIVER,
        resource_type="handoff_batch",
    )

    (entry,) = session.added
    assert entry.actor_type == "system"
    assert entry.user_id is None
    assert entry.api_key_id is None


async def test_an_explicit_actor_overrides_the_actor_type() -> None:
    """`actor` يحمل الثلاثة معاً فيفوز — والاختبار يثبّت الأولوية.

    لو كان الفصل معكوساً لسُجّل فعل مفتاح API باسم النظام، ولضاع `api_key_id`
    الذي هو السؤال الحقيقي عند التحقيق في تسليم آلي: **أي** مفتاح سلّم.
    """

    class _Actor:
        user_id = _USER_ID
        api_key_id = uuid.UUID("01900000-0000-7000-8000-00000000beef")
        actor_type = ActorType.API_KEY

    session = _RecordingSession()

    await record_audit(
        cast(AsyncSession, session),
        action=AuditAction.EXPORT,
        resource_type="events",
        actor=_Actor(),
        actor_type=ActorType.SYSTEM,  # تُتجاهل عن قصد
    )

    (entry,) = session.added
    assert entry.user_id == _USER_ID
    assert entry.api_key_id == _Actor.api_key_id
    assert entry.actor_type == "api_key"


async def test_the_actor_shorthand_keeps_the_human_attribution() -> None:
    """★ الاختصار المستخدم في نقاط النهاية المحميّة — وهو الأكثر استعمالاً.

    وجوده كدالة مستقلة (لا وسيطاً افتراضياً) مقصود: الترتيب `(session, actor, ...)`
    يجعل تمرير الفاعل موضعياً خطأً مستحيلاً، والاختبار يثبّت أن الاختصار لا
    يُفقد `api_key_id` ولا يقلب `actor_type` إلى `system`.
    """

    class _Actor:
        user_id = _USER_ID
        api_key_id = None
        actor_type = ActorType.USER

    session = _RecordingSession()

    await record_audit_for_actor(
        cast(AsyncSession, session),
        _Actor(),
        action=AuditAction.PASSWORD_CHANGE,
        resource_type="user",
        resource_id=_USER_ID,
        before={"password_changed_at": None},
        after={"password_changed_at": "2026-09-22T10:30:00+00:00"},
    )

    (entry,) = session.added
    assert entry.user_id == _USER_ID
    assert entry.actor_type == "user"
    assert entry.action == "password_change"
    assert entry.before == {"password_changed_at": None}


async def test_a_text_resource_id_is_kept_as_is() -> None:
    """`resource_id` نصّ لا UUID: بعض الموارد مُعرّفاتها نصّية (`alert_id`)."""
    session = _RecordingSession()

    await record_audit(
        cast(AsyncSession, session),
        action=AuditAction.ACKNOWLEDGE,
        resource_type="alert",
        resource_id="alert-2026-0042",
    )

    (entry,) = session.added
    assert entry.resource_id == "alert-2026-0042"


@pytest.mark.parametrize("function_name", ["login", "audit", "audit_for_actor"])
async def test_recording_never_commits(function_name: str) -> None:
    """★★ حارس القرار: **لا إيداع داخل دوال التدقيق**.

    ━━━ لماذا هذا أهم اختبار في الملف؟ ━━━

    لأنه يحرس ما لا يكشفه أي اختبار سلوكي: لو أودعت الدالة بنفسها، لمرّت
    كل الاختبارات الأخرى بنجاح. والعطل يظهر فقط عند **تراجع** العملية
    الأصلية — فيبقى في السجل صفّ يقول «عُدّل الأصل» ولا أصل عُدّل. وسجل
    تدقيق فيه وقائع لم تقع أسوأ من سجل ناقص: الناقص يُعرف أنه ناقص،
    والزائد يُبنى عليه قرار.

    و`_RecordingSession.commit` ترفع استثناءً لا تكتفي بالصمت — فخرق القاعدة
    يصير فشلاً لا مفاجأة.
    """
    session = _RecordingSession()

    if function_name == "login":
        await record_login_attempt(
            cast(AsyncSession, session), username="ahmed", result=LoginResult.SUCCESS
        )
    elif function_name == "audit":
        await record_audit(
            cast(AsyncSession, session), action=AuditAction.CREATE, resource_type="asset"
        )
    else:
        await record_audit_for_actor(
            cast(AsyncSession, session),
            type("_A", (), {"user_id": _USER_ID, "api_key_id": None, "actor_type": ActorType.USER})(),
            action=AuditAction.CREATE,
            resource_type="asset",
        )

    assert len(session.added) == 1  # أُضيف إلى الجلسة فعلاً — لا أنه لم يفعل شيئاً
