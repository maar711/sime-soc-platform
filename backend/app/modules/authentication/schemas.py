"""نماذج المدخل والمخرج لوحدة المصادقة.

━━━ قاعدتان تحكمان هذا الملف ━━━

**1. لا يُعاد أي هاش أو سرّ في أي نموذج مخرج.** `password_hash` و`mfa_secret`
يُحجبان على مستوى النموذج لا في الواجهة — حجب في الواجهة ثغرة تُكتشف بفتح
أدوات المتصفح. ولا يوجد في هذا الملف نموذج يعرض صفّ `users` كاملاً: النماذج
تُبنى حقلاً حقلاً، فيستحيل أن يُضاف عمود حسّاس إلى الاستجابة بالنسيان.

**٢. سياسة كلمة السر **لا** تُفرض على الدخول.** نموذج `LoginRequest` يقبل
أي كلمة سر غير فارغة، حتى لو كانت أقصر من الحدّ الحالي. السبب: السياسة
تتغيّر، وكلمة سر قديمة سليمة صارت أقصر من الحدّ الجديد يجب أن تظلّ تُصادَق
— وإلا صار تغيير السياسة قفلاً جماعياً على كل الحسابات القديمة. فرض السياسة
موضعه: إنشاء حساب، وتغيير كلمة سر.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


# ═══════════════════════════════════════════════════════════════════
# المدخل
# ═══════════════════════════════════════════════════════════════════
class LoginRequest(BaseModel):
    """بيانات الدخول.

    ⚠️ `max_length` على كلمة السر ليس تجميلاً: بدون سقف يستطيع عميل إرسال
    جسم بحجم ميغابايتات، فيُنفَق زمن المعالج على التجزئة قبل أن يُرفض الطلب.
    والسقف مرتفع جداً مقارنة بأي كلمة سر حقيقية (1024) حتى لا يرفض شيئاً
    مشروعاً — غايته منع الإساءة لا فرض سياسة.
    """

    model_config = ConfigDict(
        json_schema_extra={"example": {"username": "ahmed", "password": "Str0ng-Passphrase-42"}}
    )

    # `min_length=1` لا 3: محاولة باسم من حرفين يجب أن **تُسجَّل** كمحاولة
    # فاشلة لا أن تُرفض بـ422 قبل التدقيق. والحدّ الأدنى الحقيقي (3) قيدٌ على
    # الإنشاء في `users`، لا على محاولة الدخول.
    username: str = Field(min_length=1, max_length=256, description="اسم الدخول")
    password: str = Field(min_length=1, max_length=1024, description="كلمة السر")


class RefreshRequest(BaseModel):
    """طلب تجديد — الرمز شفّاف لا JWT.

    `refresh_token` اختياري: المتصفح يرسله في كوكي `HttpOnly`، والعملاء
    البرمجيون يرسلونه في الجسم. وجوده في الجسم يبقى للتوافق الخلفي.
    """

    refresh_token: str | None = Field(default=None, min_length=16, max_length=512)


class LogoutRequest(BaseModel):
    """طلب خروج.

    `all_sessions` للخروج من **كل** الأجهزة — وهو إجراء أمني شائع عند الشك
    في تسرّب رمز. والرمز الحالي يبقى مطلوباً في الحالتين: هو ما يُثبت أن
    المُرسِل يملك الجلسة فعلاً، لا أنه يملك مُعرّف مستخدم.
    """

    refresh_token: str | None = Field(default=None, min_length=16, max_length=512)
    all_sessions: bool = Field(
        default=False, description="أُبطل كل جلسات هذا المستخدم لا هذه الجلسة وحدها"
    )


class ChangePasswordRequest(BaseModel):
    """تغيير كلمة السر — يتطلّب الكلمة الحالية دائماً.

    ⚠️ **لا يكفي التوكن وحده.** من يحمل توكناً مسروقاً كان يستطيع تغيير كلمة
    السر وقفل صاحب الحساب خارجاً إلى الأبد بطلب واحد. طلب الكلمة الحالية
    يجعل التوكين المسروق عديم القيمة لهذا الغرض — وهي أرخص دفاع ممكن مقابل
    أغلى عطل.
    """

    current_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=1, max_length=1024)


# ═══════════════════════════════════════════════════════════════════
# المخرج
# ═══════════════════════════════════════════════════════════════════
class TokenPair(BaseModel):
    """زوج الرموز — يُعاد في الدخول والتجديد.

    ━━━ رمز التجديد: الجسم + كوكي `HttpOnly` معاً ━━━

    يُعاد في الجسم للتوافق مع العملاء البرمجيين، ويُثبَّت أيضاً في كوكي
    `HttpOnly; SameSite=Strict; Secure` (في الإنتاج). الكوكي يمنع XSS من
    قراءة الرمز، و`SameSite` + رمز CSRF مزدوج الإرسال يمنعان CSRF. والواجهة
    تُبقي الرمز في الذاكرة لا في `localStorage`.
    """

    access_token: str = Field(description="JWT قصير العمر — لا يُخزَّن في قاعدة البيانات")
    refresh_token: str = Field(description="رمز عشوائي شفّاف — يُخزَّن مُهشَّراً فقط")
    token_type: Literal["bearer"] = "bearer"
    expires_in: int = Field(description="عمر رمز الوصول بالثواني — يحسب به العميل موعد التجديد")


class SessionOut(BaseModel):
    """جلسة نشطة — كما تُعرض في «أجهزتي»."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    ip: str | None = None
    user_agent: str | None = None
    created_at: datetime = Field(description="لحظة الإصدار")
    expires_at: datetime
    is_current: bool = Field(
        default=False,
        description=(
            "هل هذه الجلسة هي التي أُصدر بها رمز الوصول الحالي؟ "
            "⚠️ دائماً false حالياً: رمز الوصول لا يحمل مُعرّف جلسته — راجع README"
        ),
    )


class MeResponse(BaseModel):
    """هوية الفاعل وصلاحياته الفعلية — تُقرأ من قاعدة البيانات لا من التوكن.

    ⚠️ `permissions` هنا **حالة لحظية لا محتوى توكن**: تُقرأ من قاعدة
    البيانات في كل نداء. فسحب صلاحية من مستخدم يظهر في هذه الاستجابة فوراً،
    ولو كانت الصلاحيات مضمَّنة في التوكن لبقي هذا الحقل يعرض صلاحيات مسحوبة
    حتى انتهاء صلاحية الرمز — أي أن الواجهة كانت ستُظهر أزراراً لا تعمل.
    """

    id: uuid.UUID
    username: str
    email: str | None
    full_name: str | None
    roles: list[str]
    permissions: list[str]
    severity_max: str | None = Field(description="سقف الخطورة المسموح — NULL يعني بلا سقف")
    is_unrestricted: bool = Field(
        description="هل نطاق بياناته مفتوح (عضوية grp-all)؟ false تعني مقيَّداً بمجموعات محدّدة"
    )
    data_scope_group_ids: list[uuid.UUID] | None = Field(
        description="مجموعات الأصول المسموحة — NULL يعني بلا قيد"
    )


class LoginResponse(TokenPair):
    """استجابة الدخول: الرموز + الهوية، في نداء واحد.

    دمج الهوية مع الرموز مقصود: بدونه تحتاج الواجهة طلبين لتُرسم — والثاني
    (`/auth/me`) يجب أن ينتظر وصول الأول، فتظهر شاشة فارغة لحظةً بعد الدخول.
    """

    user: MeResponse


class ChangePasswordResponse(BaseModel):
    changed: bool = True
    sessions_revoked: int = Field(
        description=(
            "عدد الجلسات التي أُبطلت — يشمل الجلسة الحالية. "
            "⚠️ على العميل إعادة الدخول بعد هذا النداء"
        )
    )


class LogoutResponse(BaseModel):
    revoked: int = Field(description="عدد الجلسات المُبطَلة")


class SessionsResponse(BaseModel):
    """قائمة الجلسات — بلا ترقيم: العدد بطبيعته صغير (أجهزة مستخدم واحد)."""

    items: list[SessionOut]
    total: int


# ═══════════════════════════════════════════════════════════════════
# استعادة كلمة السر — طلب ورمز مؤقّت
# ═══════════════════════════════════════════════════════════════════
class PasswordResetRequest(BaseModel):
    """طلب استعادة: اسم مستخدم أو بريد.

    الاستجابة **عامة دائماً**؛ لا تكشف هذه النقطة وجود الحساب من عدمه.
    """

    model_config = ConfigDict(str_strip_whitespace=True)

    identifier: str = Field(
        min_length=1,
        max_length=254,
        description="اسم المستخدم أو البريد الإلكتروني",
    )


class PasswordResetIssued(BaseModel):
    """استجابة عامة — الرمز اختياري ولا يُعاد إلا في بيئة تطوير معزولة."""

    accepted: bool = True
    message: str = "إن كان الحساب موجوداً فسيُرسَل رمز استعادة صالح لفترة محدودة."
    reset_token: str | None = Field(
        default=None,
        description="يظهر فقط عند AUTH_EXPOSE_RESET_TOKEN=true — للاختبار الآلي",
    )
    expires_in_minutes: int | None = None


class PasswordResetConfirm(BaseModel):
    """إتمام الاستعادة برمز مؤقّت وكلمة سر جديدة."""

    model_config = ConfigDict(str_strip_whitespace=True)

    token: str = Field(min_length=20, max_length=256)
    new_password: str = Field(min_length=8, max_length=1024)


class CsrfTokenResponse(BaseModel):
    """رمز CSRF لمزدوج الإرسال — يُقرأ مع كوكي `soc_csrf`."""

    csrf_token: str
    header_name: str = "X-CSRF-Token"
    cookie_name: str = "soc_csrf"
