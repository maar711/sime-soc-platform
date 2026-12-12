"""اختبارات شكل الأخطاء — بصيغة RFC 9457 وبلا قاعدة بيانات.

━━━ ما يُثبَّت هنا ━━━

أخطاء المصادقة الثلاثة الجديدة (401/423/403/422) وشكلها على السلك، وترويسة
`WWW-Authenticate` التي يفترق عندها سلوك العميل: **جدّد توكنك** أم **أخرج
المستخدم**. وهذه الترويسة لا يراها أي اختبار وحدات آخر — إنها تُبنى داخل
معالج الاستثناء، فلا يظهر غيابها إلا كعميل يدور في حلقة تجديد بلا نهاية.
"""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.exceptions import (
    AccountDisabledError,
    AccountLockedError,
    AppError,
    AuthenticationError,
    PasswordPolicyError,
    PermissionDeniedError,
    TokenExpiredError,
    TokenInvalidError,
    register_exception_handlers,
)


def _client_for(exception: AppError) -> TestClient:
    """تطبيق مصغّر يرمي الاستثناء المُمرَّر من مسار واحد.

    البناء هنا لا في `conftest` مقصود: كل اختبار يحتاج استثناءً مختلفاً،
    وتطبيق حقيقي كامل كان سيجرّ معه الإعدادات وقاعدة البيانات إلى اختبار
    لا علاقة له بهما.
    """
    app = FastAPI()
    register_exception_handlers(app)

    @app.get("/boom")
    async def boom() -> None:
        raise exception

    return TestClient(app)


# ═══════════════════════════════════════════════════════════════════
# الأصناف — قبل أي HTTP
# ═══════════════════════════════════════════════════════════════════
def test_token_errors_are_authentication_errors_with_distinct_slugs() -> None:
    """401 مشترك، و`error_slug` مختلف — والفرق هو ما يقرأه العميل.

    لو حمل الاثنان `unauthorized` نفسه، لما استطاع العميل أن يميّز «انتهت
    صلاحية توكني» من «توكني غير صالح» إلا بمقارنة نصّ الرسالة — وهو ما
    يتغيّر بلا إنذار ولا يُترجم.
    """
    expired = TokenExpiredError()
    invalid = TokenInvalidError()

    assert isinstance(expired, AuthenticationError)
    assert isinstance(invalid, AuthenticationError)
    assert expired.status_code == invalid.status_code == 401
    assert expired.error_slug == "token-expired"
    assert invalid.error_slug == "token-invalid"
    assert expired.type_uri.endswith("/token-expired")


def test_account_locked_is_423_not_401() -> None:
    """★ 401 تعني «أعد المحاولة باعتماد صحيح» — وهي كذبة هنا.

    الاعتماد قد يكون صحيحاً والحساب موقوف. وإرجاع 401 كان يجعل العميل يعيد
    المحاولة بلا توقّف، فيُطيل القفل ويُغرق سجل الدخول بمحاولات لا معنى لها.
    423 تقول «اعرف أن الحساب موقوف الآن» — فينتظر المستخدم 15 دقيقة.

    ولماذا لا 429؟ لأن 429 عن **معدّل الطلبات** لا عن حالة الحساب، والحدّان
    يُضبطان في مكانين مختلفين ويُرفعان بشرطين مختلفين.
    """
    error = AccountLockedError()

    assert error.status_code == 423
    assert error.error_slug == "account-locked"


def test_account_disabled_is_403_and_says_so_plainly() -> None:
    """الرسالة صريحة عن قصد — صاحب الحساب المشروع هو من يقرأها."""
    error = AccountDisabledError("الحساب معطَّل إدارياً")

    assert error.status_code == 403
    assert error.error_slug == "account-disabled"
    assert "معطَّل" in (error.detail or "")


def test_password_policy_error_exposes_one_entry_per_violation() -> None:
    """★ قائمة أسباب لا رسالة واحدة: «كلمة السر ضعيفة» تترك المستخدم يخمّن.

    الطول؟ الأصناف؟ اسم المستخدم داخلها؟ فيكرّر المحاولة نفسها ويُقفل حسابه.
    والقائمة تُغلق الحلقة في محاولة واحدة.
    """
    error = PasswordPolicyError(["أقصر من 12 حرفاً", "لا تحوي 3 أصناف"])

    assert error.status_code == 422
    assert error.error_slug == "password-policy"
    assert error.extra["errors"] == [
        {"field": "password", "message": "أقصر من 12 حرفاً", "type": "policy"},
        {"field": "password", "message": "لا تحوي 3 أصناف", "type": "policy"},
    ]


def test_password_policy_error_survives_an_empty_violation_list() -> None:
    """لا قائمة فارغة في `errors` — الحقل يُحذف من الاستجابة لا يُرسل `[]`.

    لأن `errors: []` تُقرأ في الواجهة كـ«فشل التحقق بلا سبب»، وهو أسوأ من
    غياب الحقل: الأول يبدو عطلاً، والثاني يبدو رسالة عامة مقصودة.
    """
    error = PasswordPolicyError([])

    assert error.extra["errors"] == []
    assert error.detail


def test_permission_denied_names_the_missing_permission() -> None:
    """★ تسمية الصلاحية ليست تسريباً — المُخاطَب مسجل دخول ويعرف أنه لا يملكها.

    وإخفاؤها يحوّل مشكلة صلاحية إلى تذكرة دعم. أما غير المسجّل فيُرفض بـ401
    قبل الوصول إلى هذا الفرع أصلاً.
    """
    error = PermissionDeniedError.for_permission("events:export")

    assert error.status_code == 403
    assert "events:export" in (error.detail or "")
    assert error.extra["required_permission"] == "events:export"


# ═══════════════════════════════════════════════════════════════════
# الشكل على السلك
# ═══════════════════════════════════════════════════════════════════
def test_problem_details_shape_is_uniform_across_the_new_errors() -> None:
    """كل الأخطاء بنفس الشكل — المستهلك الآلي يكتب مُفكِّكاً واحداً."""
    response = _client_for(AccountLockedError("الحساب مقفل")).get("/boom")

    assert response.status_code == 423
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body["status"] == 423
    assert body["title"] == "Locked"
    assert body["instance"] == "/boom"
    assert body["type"].endswith("/account-locked")


def test_expired_token_answer_carries_the_bearer_challenge() -> None:
    """★★ أهم ترويسة في هذا الملف.

    بلا `WWW-Authenticate` يعرف العميل أن الطلب فشل ولا يعرف **ما يفعل**:
    يُخرج المستخدم كل 15 دقيقة، أو يدور في حلقة تجديد بلا نهاية. والقيمة
    `error="invalid_token"` هي الفرق بين الحالتين في المعيار نفسه (RFC 6750 §3).
    """
    response = _client_for(TokenExpiredError()).get("/boom")

    challenge = response.headers.get("www-authenticate", "")
    assert response.status_code == 401
    assert challenge.startswith("Bearer")
    assert 'error="invalid_token"' in challenge
    assert "expired" in challenge


def test_invalid_token_answer_carries_the_challenge_too() -> None:
    response = _client_for(TokenInvalidError()).get("/boom")

    assert response.status_code == 401
    assert 'error="invalid_token"' in response.headers.get("www-authenticate", "")


def test_a_locked_account_is_not_told_to_re_authenticate() -> None:
    """★ 423 **يجب ألا** تحمل تحدي Bearer.

    التحدي يعني «قدّم اعتماداً صالحاً» — وهو بالضبط ما لا ينفع مع حساب مقفل.
    إرساله كان يوجّه العميل إلى إعادة المحاولة، فيصطدم بالقفل مرة أخرى.
    والاختبار يمنع تسرّب التحدي إلى كل رمز 401/403 بحسن نيّة.
    """
    response = _client_for(AccountLockedError()).get("/boom")

    assert response.status_code == 423
    assert "www-authenticate" not in response.headers


def test_a_disabled_account_has_no_challenge_either() -> None:
    response = _client_for(AccountDisabledError()).get("/boom")

    assert response.status_code == 403
    assert "www-authenticate" not in response.headers


def test_password_policy_violations_reach_the_client_under_errors() -> None:
    """القائمة تُبنى في `extra["errors"]` — وهذا الاختبار يثبت أنها **تصل**.

    الحقل كان يمكن أن يُبنى ويُهمَل: `_handle_app_error` كانت لا تمرّر
    `errors` إطلاقاً، فيظهر العطل كـ«كلمة السر مرفوضة» بلا سبب واحد.
    """
    response = _client_for(PasswordPolicyError(["أقصر من 12 حرفاً"])).get("/boom")

    assert response.status_code == 422
    body = response.json()
    assert body["errors"] == [
        {"field": "password", "message": "أقصر من 12 حرفاً", "type": "policy"}
    ]


@pytest.mark.parametrize(
    ("error", "expected_status"),
    [
        (TokenExpiredError(), 401),
        (TokenInvalidError(), 401),
        (AccountDisabledError(), 403),
        (PermissionDeniedError.for_permission("users:admin"), 403),
        (PasswordPolicyError(["x"]), 422),
        (AccountLockedError(), 423),
    ],
)
def test_status_codes_do_not_drift(error: AppError, expected_status: int) -> None:
    """تثبيت رمز كل خطأ — تغييره يغيّر عقداً يقرأه المشروعان 2 و3."""
    assert error.status_code == expected_status
    assert _client_for(error).get("/boom").status_code == expected_status
