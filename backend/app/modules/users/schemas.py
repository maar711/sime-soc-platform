"""نماذج إدارة المستخدمين.

**قاعدة واحدة تحكم هذا الملف: لا يُعاد `password_hash` ولا `mfa_secret` في
أي نموذج مخرج.** الحجب على مستوى النموذج لا في الواجهة — لأن الحجب في
الواجهة ثغرة تُكتشف بفتح أدوات المتصفح. ولا يوجد هنا نموذج يعرض صفّ `users`
كاملاً (`from_attributes` على `User` مباشرةً): النماذج تُبنى حقلاً حقلاً،
فيستحيل أن يُضاف عمود حسّاس إلى الاستجابة بالنسيان.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field

# ═══════════════════════════════════════════════════════════════════
# المخرج
# ═══════════════════════════════════════════════════════════════════
class UserOut(BaseModel):
    """مستخدم كما يُعرض في الإدارة — بلا أي حقل سرّي.

    ━━━ ⚠️ ولماذا `failed_attempts` و`locked_until` ظاهران؟ ━━━

    لأنهما **حالة تشغيلية** لا سرّ: المسؤول يحتاج أن يرى «هذا الحساب تحت
    تخمين الآن» ليتصرّف — وهذا هو الفرق بين لوحة إدارة ولوحة عرض. أما
    `is_locked` وحده فيقول «مقفل» بلا أن يقول «لماذا» ولا «حتى متى».
    """

    id: uuid.UUID
    username: str
    email: str
    full_name: str | None = None

    is_active: bool = Field(description="مُفعَّل / معطَّل إدارياً")
    is_locked: bool = Field(description="مقفل بعد محاولات فاشلة")
    failed_attempts: int = Field(ge=0, description="عدّاد منذ آخر دخول ناجح")
    locked_until: datetime | None = Field(
        default=None, description="انتهاء القفل المؤقّت — `NULL` مع قفل قائم يعني قفلاً إدارياً"
    )

    last_login_at: datetime | None = None
    password_changed_at: datetime | None = None
    mfa_enabled: bool = False

    roles: list[str] = Field(default_factory=list, description="أسماء الأدوار الممنوحة")

    created_at: datetime
    updated_at: datetime | None = None


class UserCreatedResponse(UserOut):
    """استجابة الإنشاء — تحمل كلمة السر المُولَّدة **مرة واحدة** إن لم تُقدَّم.

    ━━━ ⚠️ لماذا تُعاد كلمة السر في الاستجابة وهذا يخالف القاعدة؟ ━━━

    القاعدة المطلقة «لا يُعاد أي سرّ» تنطبق على ما يُقرأ **بعد** الإنشاء.
    أما هذا الحقل فهو القناة **الوحيدة** التي تصل بها كلمة السر المُولَّدة
    إلى المسؤول: لا تُخزَّن نصاً (يُخزَّن هاشها فقط)، ولا تُطبع في سجلّ، ولا
    تُرسل بالبريد. فحجبها هنا لا يحميها — يمنع إنشاء الحساب أصلاً.

    و`None` يعني أن المسؤول قدّم كلمة السر بنفسه، فلا شيء يُعاد.
    """

    initial_password: str | None = Field(
        default=None,
        description="كلمة السر المُولَّدة — تُعرض مرة واحدة فقط ولا يمكن استرجاعها",
    )


# ═══════════════════════════════════════════════════════════════════
# المدخل
# ═══════════════════════════════════════════════════════════════════
class UserCreate(BaseModel):
    """إنشاء حساب.

    ⚠️ `password` اختيارية: تركها فارغة يولّد كلمة سر عشوائية قوية تُعاد
    مرة واحدة. السبب أن أسوأ عادة إدارية هي اختيار كلمة سر مبدئية ضعيفة
    **مشتركة** بين الحسابات الجديدة («Welcome123») — والخيار الافتراضي هنا
    يجعل الاختيار السيئ يحتاج جهداً.
    """

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "username": "sara",
                "email": "sara@example.org",
                "full_name": "سارة العتيبي",
                "roles": ["SOC_Analyst_L1"],
            }
        }
    )

    # الحدود تطابق قيد قاعدة البيانات `char_length(username) BETWEEN 3 AND 64`.
    # تكراره هنا مقصود: قيد قاعدة البيانات يُنتج 500 عند الخرق، وهذا يُنتج
    # 422 برسالة مفهومة — والقيد يبقى في قاعدة البيانات كخطّ دفاع أخير.
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    email: EmailStr = Field(max_length=254)
    full_name: str | None = Field(default=None, max_length=128)
    password: str | None = Field(
        default=None, min_length=1, max_length=1024, description="اتركها فارغة للتوليد التلقائي"
    )
    roles: list[str] = Field(default_factory=list, description="أسماء أدوار — تُتحقّق جميعها")


class UserUpdate(BaseModel):
    """تعديل الحساب — **الحالة ليست هنا**.

    ⚠️ لا `is_active` ولا `is_locked` في هذا النموذج عن قصد: تغييرهما له
    نقاط نهاية مخصّصة (`/activate`, `/deactivate`, `/unlock`) لها أثر جانبي
    — إبطال الجلسات، وسطر تدقيق بفعل مختلف. وتمريرهما في `PATCH` عام كان
    يجعل الأثر الجانبي اختيارياً بحسب الحقل المُرسَل، وهو بالضبط نوع العطل
    الذي لا يظهر في أي اختبار سلوكي.
    """

    email: EmailStr | None = Field(default=None, max_length=254)
    full_name: str | None = Field(default=None, max_length=128)


class UserRolesUpdate(BaseModel):
    """استبدال أدوار المستخدم بالكامل — لا إضافة.

    ⚠️ القائمة الفارغة **مشروعة** ومعناها «اسحب كل الأدوار». وهذا ليس
    تفصيلاً: منعها كان يجعل تجريد حساب من صلاحياته عند إنهاء خدمة موظّف
    يحتاج حذف الحساب بدل تجريده.
    """

    roles: list[str] = Field(default_factory=list)


class UserListResponse(BaseModel):
    """صفحة مستخدمين — نفس غلاف `Page` لكن بأدوار مُضمَّنة.

    ⚠️ **لماذا غلاف خاص لا `Page[UserOut]`؟** لأن `UserOut` يحمل `roles`،
    وتعبئتها تتطلّب استعلاماً جماعياً منفصلاً عن استعلام الصفحة. الغلاف
    هنا يجعل موضع التعبئة صريحاً في الخدمة بدل أن يكون تفصيلاً مخفياً في
    التسلسل. والمستهلك الآلي يرى الشكل نفسه: `items` و`total` و`has_next`.
    """

    items: list[UserOut]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)
    has_next: bool
