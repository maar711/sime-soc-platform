"""اختبارات النواة الأمنية — تُنفَّذ بلا قاعدة بيانات ولا أي خدمة تعمل.

━━━ لماذا لا يوجد اختبار «أن الدالة تعمل»؟ ━━━

لأن تجزئة كلمة السر «تعمل» بتعريف تافه: `return password`. وكل شيء في هذا
الملف يمرّ بذلك التعريف لو كُتب الاختبار بالطريقة المعتادة. فكل اختبار هنا
يستهدف **خاصية أمنية بعينها**، وكل خاصية لو سقطت لما ظهر الخطأ في التشغيل
العادي — بل عند أول مهاجم أو في المناقشة:

    Argon2id لا SHA          ← لا يُلاحَظ في التشغيل إطلاقاً
    `alg: none` مرفوض        ← لا يظهر إلا لمن يجرّبه
    ملح مختلف لكل تجزئة      ← يظهر عند تسرّب جدول واحد فقط
    الرموز لا تُقبل بمفتاح آخر ← يظهر عند تسرّب مفتاح التطبيق
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from collections.abc import Callable, Iterator

import pytest
from pydantic import ValidationError

from app.core import security
from app.core.config import SECRET_PLACEHOLDER, Settings, get_settings
from app.core.exceptions import TokenExpiredError, TokenInvalidError

_STRONG_PASSWORD = "Str0ng-Passphrase-42"

# نوع التجهيزة: تُنادى بمتغيّرات بيئة، وتُفرّغ الذاكرة، وتُعيد الإعدادات.
SettingsOverride = Callable[..., Settings]


# ═══════════════════════════════════════════════════════════════════
# التجهيزات
# ═══════════════════════════════════════════════════════════════════
@pytest.fixture
def fresh_settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[SettingsOverride]:
    """يضبط متغيّرات بيئة ثم يعيد قراءة الإعدادات من جديد.

    ⚠️ `get_settings` مخزَّنة بـ`lru_cache` — فـ`monkeypatch.setenv` وحدها
    لا تكفي: الاختبار سيقرأ إعداداً قديماً و«ينجح» على قيمة لم يضبطها هو.
    والتفريغ إلزامي في النهاية أيضاً، وإلا تسرّب إعداد اختبار إلى التالي.
    """

    def _apply(**env: str) -> Settings:
        for key, value in env.items():
            monkeypatch.setenv(key, value)
        get_settings.cache_clear()
        return get_settings()

    yield _apply
    get_settings.cache_clear()


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unsigned_token(claims: dict[str, object]) -> str:
    """توكن بترويسة `alg: none` وتوقيع فارغ — **مبنيّ يدوياً لا بمكتبة**.

    البناء اليدوي مقصود لا كسلاً: `jwt.encode(..., algorithm="none")` ترفضه
    بعض إصدارات PyJWT، فيصير الاختبار «ناجحاً» لأنه لم يُنشئ الهجوم أصلاً.
    هنا يُبنى الهجوم حرفياً كما يبنيه المهاجم: `header.payload.`
    """
    header = _b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    payload = _b64url(json.dumps(claims).encode())
    return f"{header}.{payload}."


# ═══════════════════════════════════════════════════════════════════
# تجزئة كلمة السر
# ═══════════════════════════════════════════════════════════════════
def test_hash_is_argon2id_and_does_not_contain_the_password() -> None:
    """★ `$argon2id$` لا `$2b$` (bcrypt) ولا نصّ صريح.

    فحص البادئة هو الفرق الوحيد القابل للقياس بين تجزئة صحيحة وأخرى
    كارثية — فكلمة سر مُخزَّنة كنصّ صريح «تعمل» في كل اختبار سلوكي.
    """
    encoded = security.hash_password(_STRONG_PASSWORD)

    assert encoded.startswith("$argon2id$"), encoded
    assert _STRONG_PASSWORD not in encoded


def test_same_password_yields_different_hashes() -> None:
    """الملح العشوائي: كلمتان متطابقتان لا تنتجان نفس الهاش.

    لو تكرّر الهاش، لكشف جدول `users` — بلا كسر أي تجزئة — من يعيش كلمته
    على كلمة زميله، ومن يستخدم كلمة سر مطابقة لكلمة سر مسرّبة من نظام آخر.
    """
    first = security.hash_password(_STRONG_PASSWORD)
    second = security.hash_password(_STRONG_PASSWORD)

    assert first != second
    assert security.verify_password(password=_STRONG_PASSWORD, password_hash=first)
    assert security.verify_password(password=_STRONG_PASSWORD, password_hash=second)


def test_verify_accepts_the_right_password_and_rejects_the_wrong_one() -> None:
    encoded = security.hash_password(_STRONG_PASSWORD)

    assert security.verify_password(password=_STRONG_PASSWORD, password_hash=encoded) is True
    assert security.verify_password(password=_STRONG_PASSWORD + "x", password_hash=encoded) is False
    assert security.verify_password(password="", password_hash=encoded) is False


@pytest.mark.parametrize("broken", ["", "not-a-hash", "$argon2id$truncated"])
def test_verify_returns_false_instead_of_raising_on_a_broken_hash(broken: str) -> None:
    """هاش تالف يعطي 401 لا 500.

    الرفع هنا كان سيُسقط الطلب بـ500 ويُخبر المهاجم أن الصفّ تالف لا أن
    كلمته خطأ — وهو فرق يوجّه الهجوم إلى حساب بعينه.
    """
    assert security.verify_password(password=_STRONG_PASSWORD, password_hash=broken) is False


def test_needs_rehash_reflects_the_current_parameters() -> None:
    assert security.needs_rehash(security.hash_password(_STRONG_PASSWORD)) is False
    assert security.needs_rehash("not-a-hash") is True


def test_hash_fits_the_password_hash_column() -> None:
    """الهاش المُرمَّز يتّسع في `String(255)` المحجوز له.

    يبدو فحصاً شكلياً وهو حارس: رفع `memory_cost` أو `parallelism` يطيل
    الناتج، وقصّه الصامت في PostgreSQL يعني كلمات سر لا تُتحقَّق أبداً —
    بلا خطأ واحد في السجلّات.
    """
    assert len(security.hash_password(_STRONG_PASSWORD)) <= 255


# ═══════════════════════════════════════════════════════════════════
# سياسة تعقيد كلمة السر
# ═══════════════════════════════════════════════════════════════════
def test_password_policy_accepts_a_strong_password() -> None:
    assert security.password_policy_violations(_STRONG_PASSWORD) == []


def test_password_policy_rejects_a_short_password() -> None:
    violations = security.password_policy_violations("Sh0rt!")
    assert any("أقصر من" in violation for violation in violations)


def test_password_policy_rejects_low_variety_even_when_long() -> None:
    """الطول وحده ليس تعقيداً: 20 حرفاً كلها صغيرة تخمينها أرخص من 12 متنوعة."""
    violations = security.password_policy_violations("onlylowercaseletters")
    assert any("أصناف" in violation for violation in violations)


def test_password_policy_rejects_the_username_inside_the_password() -> None:
    violations = security.password_policy_violations(
        "Ahmed-Secure-2026!", username="ahmed"
    )
    assert any("اسم المستخدم" in violation for violation in violations)


def test_password_policy_ignores_names_shorter_than_the_threshold() -> None:
    """★ `ng` موجودة فعلاً داخل `str0ng` — وتُتجاهل عمداً.

    اسم من حرفين يظهر في كل كلمة تقريباً، فاعتباره يرفض كلمات سليمة بلا
    سبب. والاختبار يفشل لو رُفع الحدّ الأدنى أو أُلغي، لأن الاسم **فعلاً**
    جزء من كلمة السر هنا.
    """
    assert "ng" in _STRONG_PASSWORD.lower()
    assert security.password_policy_violations(_STRONG_PASSWORD, username="ng") == []


# ═══════════════════════════════════════════════════════════════════
# رمز الوصول
# ═══════════════════════════════════════════════════════════════════
def test_access_token_round_trips() -> None:
    payload = security.decode_access_token(security.create_access_token("user-1"))

    assert payload["sub"] == "user-1"
    assert payload["typ"] == "access"
    assert payload["jti"]


def test_token_carries_no_authorization_data() -> None:
    """★★ حارس قرار معماري: التوكن لا يحمل الصلاحيات ولا الأدوار.

    الاختبار لا يحرس سلوكاً بل **قراراً**. إضافة `permissions` إلى الحمولة
    تمرّ بلا أن تكسر أي شيء، وتُعيد بالضبط العطل الذي مُنع لأجله القرار:
    صلاحية مسحوبة تبقى سارية حتى انتهاء التوكن. فالاختبار يفشل عند
    **الإضافة** لا عند الخطأ — وهذا أقرب ما يُمكن من حارس آلي لقرار تصميم.
    """
    payload = security.decode_access_token(security.create_access_token("user-1"))

    assert "permissions" not in payload
    assert "roles" not in payload
    assert set(payload) == {"sub", "jti", "typ", "iss", "aud", "iat", "exp"}


def test_jti_differs_between_two_tokens_for_the_same_user() -> None:
    """نفس المستخدم في نفس الثانية — مُعرّفان مختلفان.

    بدونه يصير كل توكن نسخة طبق الأصل من سابقه، ويستحيل إبطال واحد بعينه
    أو تمييز جلستين في سجل التدقيق.
    """
    first = security.decode_access_token(security.create_access_token("user-1"))
    second = security.decode_access_token(security.create_access_token("user-1"))

    assert first["jti"] != second["jti"]


def test_expired_token_raises_token_expired() -> None:
    """منتهي الصلاحية حالة تشغيل عادية — وله استثناء خاص به لا استثناء عام."""
    token = security.create_access_token("user-1", ttl_minutes=-1)

    with pytest.raises(TokenExpiredError):
        security.decode_access_token(token)


def test_token_signed_with_another_secret_is_rejected(fresh_settings: SettingsOverride) -> None:
    signer = fresh_settings(JWT_SECRET_KEY="1" * 64).jwt
    verifier = fresh_settings(JWT_SECRET_KEY="2" * 64).jwt

    token = security.create_access_token("user-1", settings=signer)

    with pytest.raises(TokenInvalidError):
        security.decode_access_token(token, settings=verifier)


def test_unsigned_token_with_alg_none_is_rejected(fresh_settings: SettingsOverride) -> None:
    """★★★ أهم اختبار في هذا الملف.

    توكن بلا توقيع يزعم أي هوية. لو مرّ، لصار إنشاء حساب مدير طلباً
    واحداً بلا كلمة سر ولا مفتاح. والقائمة الصريحة
    `algorithms=[config.algorithm]` هي الحارس — ولو كُتبت `algorithms=[]`
    أو اشتُقّت من ترويسة التوكن نفسه، لمرّ الهجوم بلا أن يفشل اختبار آخر.
    """
    config = fresh_settings().jwt
    now = int(time.time())

    forged = _unsigned_token(
        {
            "sub": "00000000-0000-7000-8000-000000000000",
            "jti": "forged",
            "typ": "access",
            "iss": config.issuer,
            "aud": config.audience,
            "iat": now,
            "exp": now + 3600,
        }
    )

    with pytest.raises(TokenInvalidError):
        security.decode_access_token(forged, settings=config)


def test_token_with_the_wrong_audience_or_issuer_is_rejected(
    fresh_settings: SettingsOverride,
) -> None:
    """توكن صالح لمشروع آخر لا يصلح هنا — والاستهلاك المتبادل هو المقصود.

    ⚠️ إعادة الضبط صريحة لا ضمنية: `monkeypatch` يبقى مفعَّلاً حتى نهاية
    الاختبار، فـ`fresh_settings()` بلا وسائط كانت ستُعيد **نفس** القيم
    المضبوطة أعلاه — فينجح الفكّ ويفشل الاختبار على سلوك سليم.
    """
    foreign = fresh_settings(JWT_AUDIENCE="another-service", JWT_ISSUER="another-service").jwt
    ours = fresh_settings(JWT_AUDIENCE="soc-platform-api", JWT_ISSUER="soc-platform").jwt

    token = security.create_access_token("user-1", settings=foreign)

    with pytest.raises(TokenInvalidError):
        security.decode_access_token(token, settings=ours)


# ═══════════════════════════════════════════════════════════════════
# رمز التجديد
# ═══════════════════════════════════════════════════════════════════
def test_refresh_token_is_opaque_and_not_a_jwt() -> None:
    """شفّاف لا JWT — لأنه يُقرأ من قاعدة البيانات، فحمولته بلا وظيفة.

    وكل حقل في حمولة JWT يجب التحقّق منه، وكل تحقّق ناقص ثغرة. فحمولة
    بلا وظيفة = سطح هجوم بلا مقابل.
    """
    token = security.new_refresh_token()

    assert "." not in token
    assert len(token) >= 40


def test_refresh_tokens_are_unique() -> None:
    assert len({security.new_refresh_token() for _ in range(500)}) == 500


def test_refresh_token_hash_is_deterministic_and_column_sized() -> None:
    """الهاش ثابت للمدخل نفسه، بطول يتّسع في `String(128)` بضعف الحجم."""
    token = security.new_refresh_token()
    digest = security.hash_refresh_token(token)

    assert digest == hashlib.sha256(token.encode()).hexdigest()
    assert len(digest) == 64
    assert security.hash_refresh_token(token) == digest
    assert security.hash_refresh_token(security.new_refresh_token()) != digest


# ═══════════════════════════════════════════════════════════════════
# الإعدادات — الحرّاس لا القيم
# ═══════════════════════════════════════════════════════════════════
def test_jwt_algorithm_is_pinned_to_hs256(fresh_settings: SettingsOverride) -> None:
    """★ قيمة أخرى تُفشل الإقلاع — القيد في طبقة الإعداد لا في الكود.

    الغرض: يبقى الحارس قائماً حتى لو نُسي في موضع الاستخدام، ويمنع هجوم
    خلط الخوارزميات من المصدر.
    """
    with pytest.raises(ValidationError) as exc:
        fresh_settings(JWT_ALGORITHM="RS256")

    assert "algorithm" in str(exc.value)


def test_production_refuses_the_default_jwt_secret(fresh_settings: SettingsOverride) -> None:
    """إقلاع إنتاج بمفتاح تطوير موثَّق في المستودع = كل توكن قابل للتزوير.

    ونُثبّت أن الحارس المُفعَّل هو حارس JWT لا حارس `SOC_SECRET_KEY` —
    لذلك يُمرَّر مفتاح تطبيق سليم مع مفتاح JWT افتراضي.
    """
    with pytest.raises(ValidationError) as exc:
        fresh_settings(
            SOC_ENV="production",
            SOC_SECRET_KEY="a-real-app-key-for-this-test",
            JWT_SECRET_KEY=SECRET_PLACEHOLDER,
        )

    assert "JWT_SECRET_KEY" in str(exc.value)


def test_jwt_secret_is_independent_of_the_app_secret(fresh_settings: SettingsOverride) -> None:
    """فصل المفاتيح: التوكن يُوقَّع بمفتاح JWT، ومفتاح التطبيق لا يفكّه."""
    settings = fresh_settings(SOC_SECRET_KEY="app-secret", JWT_SECRET_KEY="jwt-secret")

    assert settings.app.secret_key == "app-secret"
    assert settings.jwt.secret_key == "jwt-secret"

    token = security.create_access_token("user-1", settings=settings.jwt)
    confusable = settings.jwt.model_copy(update={"secret_key": settings.app.secret_key})

    with pytest.raises(TokenInvalidError):
        security.decode_access_token(token, settings=confusable)


def test_safe_dump_masks_the_jwt_secret(fresh_settings: SettingsOverride) -> None:
    """`/system/info` يعرض سياسة التوكن بلا أن يعرض مفتاحه."""
    dumped = fresh_settings(JWT_SECRET_KEY="j" * 64).safe_dump()

    jwt_dump = dumped["jwt"]
    assert isinstance(jwt_dump, dict)
    assert jwt_dump["secret_key"] == "***"
    assert jwt_dump["algorithm"] == "HS256"


def test_lockout_and_password_policy_read_from_env(fresh_settings: SettingsOverride) -> None:
    """الحدود الأمنية قابلة للضبط من البيئة — وهذا ما يجعلها قابلة للتدقيق.

    الطول المطلوب (24) **أطول من `_STRONG_PASSWORD` (20 حرفاً)** عمداً: لو
    كان أقصر لنجح الاختبار على سياسة لم تُختبَر أصلاً.
    """
    settings = fresh_settings(
        AUTH_MAX_FAILED_ATTEMPTS="7",
        AUTH_LOCKOUT_MINUTES="30",
        AUTH_PASSWORD_MIN_LENGTH="24",
    )

    assert settings.auth.max_failed_attempts == 7
    assert settings.auth.lockout_seconds == 1800
    assert len(_STRONG_PASSWORD) < settings.auth.password_min_length

    violations = security.password_policy_violations(_STRONG_PASSWORD, settings=settings.auth)
    assert any("أقصر من 24" in violation for violation in violations)
