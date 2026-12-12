"""التجزئة والرموز — كل ما يمسّ سرّ المستخدم أو جلسته يعيش هنا.

━━━ قاعدة هذا الملف: لا منطق مجال، ولا وصول إلى قاعدة بيانات ━━━

هذه دوال خالصة: تأخذ نصّاً وتُعيد نصّاً أو ترفع استثناءً. لا تعرف `User`
ولا `Session`، ولا تفتح جلسة SQLAlchemy. السبب ليس التجميل: الطبقة التي
تُخزَّن فيها الأسرار يجب أن تكون قابلة للاختبار **بلا أي خدمة تعمل**، لأن
أخطر الأخطاء هنا (تجزئة ضعيفة، خوارزمية مقبولة خطأً) لا تظهر في التشغيل —
تظهر في المناقشة، أو لا تظهر أبداً.

━━━ قرارات يجب الدفاع عنها ━━━

**١. Argon2id لا bcrypt ولا SHA.** كلمة السر تجزئة **بطيئة ومملوءة بالذاكرة**
عمداً. و`password_hash` في `identity.py` معلَّق عليه صراحةً «لا MD5 ولا SHA
ولا bcrypt» — والقيد هنا يطابقه.

**٢. رمز التجديد ليس JWT، ويُهشَّر بـ SHA-256 لا بـ Argon2id.** يبدو تناقضاً
مع القرار الأول، وليس كذلك: الفرق في **مصدر العشوائية**. كلمة السر يختارها
إنسان، فقوّتها غير مضمونة فتحتاج تجزئة بطيئة. أما رمز التجديد فـ256 بت
عشوائية من `secrets` — لا توجد قاموس يهاجمه، فتجزئة سريعة كافية. واستخدام
Argon2id عليه كان سيضيف ~64 ميبيبايت و~50 مللي ثانية على **كل** طلب تجديد،
مقابل صفر مكسب أمني.

**٣. رمز الوصول لا يحمل الصلاحيات ولا الأدوار.** يحمل `sub` و`jti` فقط.
توكن يحمل صلاحياته يبقى صالحاً بها حتى انتهائه، فيصير سحب صلاحية من محلل
قراراً يستغرق 15 دقيقة لينفذ. الثمن استعلام لكل طلب — مقبول على بيانات
وصفية بحجم 10³–10⁵ صف. راجع `core/dependencies.py` حيث تُقرأ فعلاً.

**٤. `algorithms=[...]` قائمة صريحة لأنها ليست تفصيلاً شكلياً.** هي الفرق بين
نظام يقبل `alg: none` (أي «توكن» بلا توقيع يزوّر أي هوية) ونظام يرفضه.
والقائمة تأتي من الإعداد المقيَّد بـ`Literal["HS256"]` — فالقيد مطبَّق في
موضعين: عند الإقلاع، وعند فكّ كل توكن.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from argon2.low_level import Type

from app.core.config import AuthSettings, JwtSettings, get_settings
from app.core.exceptions import TokenExpiredError, TokenInvalidError

# ═══════════════════════════════════════════════════════════════════
# تجزئة كلمة السر — Argon2id
# ═══════════════════════════════════════════════════════════════════
# المعاملات صريحة لا افتراضية، ولو طابقت الافتراضي اليوم: القيمة الافتراضية
# تتبع **إصدار المكتبة**، وهذه إعدادات أمنية يجب أن تتبع قرار المشروع.
# (تعديلها لاحقاً لا يُبطل الهاشات القديمة — الهاش يحمل معاملاته بداخله،
# و`needs_rehash` هو ما يكشف الحاجة إلى التجديد.)
ARGON2_TIME_COST = 3          # عدد الجولات
ARGON2_MEMORY_COST = 64 * 1024  # 64 ميبيبايت — الحائط الحقيقي في وجه الكسر
ARGON2_PARALLELISM = 4        # خيوط متوازية

_HASHER = PasswordHasher(
    time_cost=ARGON2_TIME_COST,
    memory_cost=ARGON2_MEMORY_COST,
    parallelism=ARGON2_PARALLELISM,
    type=Type.ID,  # ← argon2**id**: الهجين المقاوم لهجومين مختلفين
)

# عرض عمود `users.password_hash`
_PASSWORD_HASH_MAX_LENGTH = 255


def hash_password(password: str) -> str:
    """يُجزّئ كلمة السر بـ Argon2id ويعيد النصّ المُرمَّز (يحمل الملح والمعاملات)."""
    encoded = _HASHER.hash(password)

    # حارس لا يُفعَّل عملياً — لكنه يُفعَّل بصمت لو رُفع `memory_cost` مثلاً
    # فتجاوز الناتج عرض العمود، فقُصّ الناتج وضاعت كل كلمة سر بلا خطأ ظاهر.
    if len(encoded) > _PASSWORD_HASH_MAX_LENGTH:
        raise ValueError(
            f"تجزئة Argon2id تجاوزت {_PASSWORD_HASH_MAX_LENGTH} حرفاً "
            f"({len(encoded)}) — عمود users.password_hash سيقصّها. "
            "خفّض المعاملات أو وسّع العمود بتهجير."
        )
    return encoded


def verify_password(*, password: str, password_hash: str) -> bool:
    """يتحقّق من كلمة السر. **وسائط كلمات مفتاحية إلزامية** — عمداً.

    `verify_password(password, password_hash)` و`verify_password(password_hash, password)`
    يُقرآن صحيحين بالعين عند نقطة النداء، وخطأ القلب بينهما لا يُنتج استثناءً
    بل نتيجة `False` صامتة. الأسماء هنا تُلزم الكاتب بذكر ما يمرّره.
    """
    try:
        _HASHER.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        # `VerifyMismatchError` كلمة سر خاطئة، والاثنان الآخران هاش تالف أو
        # غير مقروء. كلها `False`: الاستثناء هنا كان سيُسقط الطلب بـ500
        # بدل 401، ويُخبر المهاجم أن الصفّ تالف لا أن كلمته خطأ.
        return False
    return True


def needs_rehash(password_hash: str) -> bool:
    """هل جُزّئت هذه الكلمة بمعاملات أقدم من المعتمدة الآن؟

    يُستدعى **بعد** نجاح التحقق فقط: إعادة التجزئة تحتاج كلمة السر الصريحة،
    ولا تُقرأ من هاش قديم.
    """
    try:
        return _HASHER.check_needs_rehash(password_hash)
    except InvalidHashError:
        # هاش غير مقروء لا يمكن التحقق منه أصلاً — إرجاع True يجعل أي مسار
        # تجديد يعيد بناءه بدل أن يمرّ عليه بلا ملاحظة.
        return True


# ═══════════════════════════════════════════════════════════════════
# سياسة تعقيد كلمة السر
# ═══════════════════════════════════════════════════════════════════
_UPPER = re.compile(r"[A-Z]")
_LOWER = re.compile(r"[a-z]")
_DIGIT = re.compile(r"\d")
_SYMBOL = re.compile(r"[^A-Za-z0-9]")

# أقلّ طول لاسم يُبحث عنه داخل كلمة السر. اسم من حرفين موجود في كل كلمة
# تقريباً، فيرفض كلمات سليمة بلا سبب.
_MIN_MEANINGFUL_NAME = 3


def password_policy_violations(
    password: str,
    *,
    username: str | None = None,
    email: str | None = None,
    settings: AuthSettings | None = None,
) -> list[str]:
    """يعيد قائمة مخالفات سياسة كلمة السر — **قائمة فارغة تعني قبولاً**.

    يعيد القائمة لا قيمة منطقية، لأن المعالجة تحتاج أن تقول للمستخدم **ما
    الخطأ تحديداً**. رفض بـ«كلمة السر غير صالحة» يجعل المستخدم يخمّن، ويجعل
    دعم المنصة بلا جواب.

    ورفض كلمة سر تحوي اسم المستخدم ليس ترفاً: هي أول ما يجرّبه من يحاول
    تخمين كلمة سر زميله.
    """
    rules = settings or get_settings().auth
    violations: list[str] = []

    if len(password) < rules.password_min_length:
        violations.append(
            f"كلمة السر أقصر من {rules.password_min_length} حرفاً (الطول الحالي {len(password)})"
        )

    classes = sum(
        bool(pattern.search(password)) for pattern in (_UPPER, _LOWER, _DIGIT, _SYMBOL)
    )
    if classes < rules.password_min_classes:
        violations.append(
            f"كلمة السر تجمع {classes} أصناف من 4 (كبيرة، صغيرة، رقم، رمز) — "
            f"المطلوب {rules.password_min_classes} على الأقل"
        )

    for label, candidate in (("اسم المستخدم", username), ("البريد", email)):
        if not candidate:
            continue
        needle = candidate.split("@")[0] if "@" in candidate else candidate
        if len(needle) < _MIN_MEANINGFUL_NAME:
            continue
        if needle.lower() in password.lower():
            violations.append(f"كلمة السر تحوي {label} — أول ما يُجرَّب في التخمين")

    return violations


# ═══════════════════════════════════════════════════════════════════
# رمز الوصول — JWT قصير العمر
# ═══════════════════════════════════════════════════════════════════
_TOKEN_TYPE_ACCESS = "access"


def create_access_token(
    subject: str | uuid.UUID,
    *,
    now: datetime | None = None,
    ttl_minutes: int | None = None,
    settings: JwtSettings | None = None,
) -> str:
    """يُصدر رمز وصول موقّعاً.

    `now` و`ttl_minutes` موجودان للاختبار: التحقق من رفض الرمز المنتهي لا
    يحتاج انتظار 15 دقيقة، ولا `sleep` في مجموعة اختبارات.
    """
    config = settings or get_settings().jwt
    issued_at = now or datetime.now(UTC)
    lifetime = timedelta(
        minutes=ttl_minutes if ttl_minutes is not None else config.access_ttl_minutes
    )

    payload: dict[str, Any] = {
        "sub": str(subject),
        # `jti` ليس زينة: هو ما يسمح بإبطال رمز بعينه قبل انتهائه لو
        # احتاج الأمر (قائمة إبطال)، وبفضله يمكن ربط رمزين متشابهين بسجلّين.
        "jti": secrets.token_hex(16),
        "typ": _TOKEN_TYPE_ACCESS,
        "iss": config.issuer,
        "aud": config.audience,
        "iat": issued_at,
        "exp": issued_at + lifetime,
    }
    return jwt.encode(payload, config.secret_key, algorithm=config.algorithm)


def decode_access_token(
    token: str, *, settings: JwtSettings | None = None
) -> dict[str, Any]:
    """يفكّ رمز الوصول ويتحقّق من توقيعه ومُصدِره وجمهوره ونوعه.

    يرفع `TokenExpiredError` للرمز المنتهي، و`TokenInvalidError` لما عداه.
    والفصل مقصود: الأول **حالة تشغيل عادية** يعالجها العميل بالتجديد،
    والثاني إشارة إلى تلاعب. تسجيلهما بنفس الرسالة يجعل تحقيقاً حقيقياً
    يبحث في ضجيج انتهاء صلاحيات طبيعي.
    """
    config = settings or get_settings().jwt
    try:
        payload: dict[str, Any] = jwt.decode(
            token,
            config.secret_key,
            # ⚠️ القائمة الصريحة هي حارس `alg: none` وهجوم خلط الخوارزميات.
            # نطاق فارغ أو `config.algorithm` كنصّ مفرد هنا = ثغرة.
            algorithms=[config.algorithm],
            audience=config.audience,
            issuer=config.issuer,
            options={"require": ["exp", "iat", "sub", "jti", "iss", "aud"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise TokenExpiredError("انتهت صلاحية رمز الوصول") from exc
    except jwt.PyJWTError as exc:
        raise TokenInvalidError("رمز الوصول غير صالح") from exc

    # فحص النوع بعد التحقّق لا قبله: لا معنى لقراءة حقل من حمولة لم تُثبَت.
    if payload.get("typ") != _TOKEN_TYPE_ACCESS:
        raise TokenInvalidError("نوع الرمز ليس رمز وصول")

    return payload


# ═══════════════════════════════════════════════════════════════════
# رمز التجديد — عشوائي شفّاف لا JWT
# ═══════════════════════════════════════════════════════════════════
REFRESH_TOKEN_BYTES = 32  # ← 256 بت عشوائية


def new_refresh_token() -> str:
    """يولّد رمز تجديد جديداً.

    شفّاف لا JWT عمداً: الرمز **يُقرأ من قاعدة البيانات** في كل تجديد
    (للتأكّد أنه غير مُبطَل)، فحمولته الذاتية بلا قيمة توفّر شيئاً — بينما
    تُضيف سطحاً: كل حقل في JWT يجب التحقّق منه، وكل تحقّق ناقص ثغرة.
    """
    return secrets.token_urlsafe(REFRESH_TOKEN_BYTES)


def hash_refresh_token(token: str) -> str:
    """يُهشّر رمز التجديد للتخزين — الرمز الخام لا يُخزَّن إطلاقاً.

    SHA-256 لاحقاً بـ`.hexdigest()` يعطي 64 حرفاً، وهو ما يتّسع له
    `sessions.refresh_token_hash` (`String(128)`) بضعف الحجم.
    """
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


# ═══════════════════════════════════════════════════════════════════
# رمز استعادة كلمة السر — مؤقّت وأحادي الاستخدام
# ═══════════════════════════════════════════════════════════════════
# العشوائية من `secrets` فلا حاجة لتجزئة بطيئة: الرمز 256 بت ولا قاموس
# يهاجمه. والتخزين في Redis بمفتاح مُهشَّر يمنع من يقرأ الذاكرة من إعادة
# استخدام الرمز، وTTL يجعله ينتهي وحده بلا مهمة تنظيف.
def new_password_reset_token(*, token_bytes: int = 32) -> str:
    return secrets.token_urlsafe(token_bytes)


def hash_password_reset_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
