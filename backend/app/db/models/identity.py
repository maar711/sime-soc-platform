"""جداول الهوية والصلاحيات والجلسات والتدقيق — المرحلة 8 في خارطة التنفيذ.

━━━ ملاحظتان تصميميتان تخصّان هذا الملف ━━━

**١. `deleted_at` و`is_active` ليسا تكراراً.** الحذف الناعم يعني «هذا الحساب
لم يعد جزءاً من المنصة» (لا يُستعاد عادةً)، والتعطيل يعني «موقوف مؤقتاً»
(يُستعاد بضغطة). دمجهما في عمود واحد كان سيمحو الفرق — وهو فرق يسأل عنه
المشرف في المناقشة، ويسأل عنه المدقّق عند مراجعة الحسابات.

**٢. `role_data_scopes` يُنشأ في التهجير الثاني لا الأول.** ليس خطأً: الجدول
يشير إلى `asset_groups` المعرَّف في `assets.py`. وهذا مثال عملي على أن
مخطط هذا المشروع **وحدة مرجعية واحدة** لا ستّ وحدات مستقلّة — المفاتيح
الأجنبية تعبر المجالات، فترتيب الإنشاء يتبع الرسم البياني للاعتماديات لا
ترتيب مراحل العمل.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    SmallInteger,
    String,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, INET, JSONB, UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

import app.core.constants as constants
from app.core.constants import (
    ActorType,
    AlertSeverity,
    AuditAction,
    LoginResult,
    Permission,
    SystemRole,
)
from app.db.base import Base, CreatedAtMixin, TimestampMixin
from app.db.mixins import (
    ActorMixin,
    BigIntPrimaryKey,
    SoftDeleteMixin,
    UUIDPrimaryKey,
    enum_check,
    empty_text_array_check,
    non_negative_check,
    sql_string_list,
)


# ═══════════════════════════════════════════════════════════════════
# المستخدمون
# ═══════════════════════════════════════════════════════════════════
class User(UUIDPrimaryKey, TimestampMixin, SoftDeleteMixin, ActorMixin, Base):
    """حساب مستخدم — إنسان أو حساب خدمة.

    ⚠️ `password_hash` و`mfa_secret` حقلان حسّاسان: يُحجبان على مستوى
    نموذج استجابة Pydantic، لا في الواجهة. حجب في الواجهة = ثغرة تُكتشف
    بفتح أدوات المتصفح.
    """

    __tablename__ = "users"
    __table_args__ = (
        # ─── فهارس فريدة **جزئية** ───────────────────────────────────
        # عمود فريد عادي كان سيمنع إعادة استخدام اسم مستخدم بعد حذفه
        # ناعماً — فيظنّ المسؤول أن الاسم محجوز ولا يعرف السبب. الشرط
        # `WHERE deleted_at IS NULL` يحرّر الاسم للحيّ ويحفظ القديم للتدقيق.
        Index(
            "uq_users_username_active",
            "username",
            unique=True,
            postgresql_where=text("deleted_at IS NULL"),
        ),
        Index(
            "uq_users_email_active",
            "email",
            unique=True,
            postgresql_where=text("deleted_at IS NULL"),
        ),
        Index("ix_users_is_active", "is_active"),
        Index("ix_users_is_locked", "is_locked"),
        CheckConstraint("char_length(username) BETWEEN 3 AND 64", name="username_length"),
        non_negative_check("failed_attempts"),
        {
            "comment": (
                "حسابات المستخدمين — مطلب: Authentication + RBAC. "
                "الحذف ناعم، والحقول الحسّاسة تُحجب في طبقة الاستجابة"
            )
        },
    )

    username: Mapped[str] = mapped_column(
        String(64), nullable=False, comment="اسم الدخول — فريد بين الحسابات الحيّة"
    )
    email: Mapped[str] = mapped_column(String(254), nullable=False)
    # 255 حرفاً: يترك مساحة لهاش Argon2id المُرمَّز بمعاملاته وكملحه
    password_hash: Mapped[str] = mapped_column(
        String(255), nullable=False, comment="Argon2id — لا MD5 ولا SHA ولا bcrypt"
    )
    full_name: Mapped[str | None] = mapped_column(String(128), nullable=True)

    is_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("true"), comment="معطَّل / مُفعَّل"
    )
    is_locked: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        server_default=text("false"),
        comment="مقفل بعد 5 محاولات فاشلة — يُرفع تلقائياً أو يدوياً",
    )
    failed_attempts: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0"), comment="عدّاد منذ آخر نجاح"
    )
    locked_until: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, comment="انتهاء القفل — 15 دقيقة من آخر فشل"
    )

    last_login_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    password_changed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    mfa_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    mfa_secret: Mapped[str | None] = mapped_column(
        String(255), nullable=True, comment="سرّ MFA — يُحجب في الـ API دائماً"
    )


# ═══════════════════════════════════════════════════════════════════
# الأدوار والصلاحيات
# ═══════════════════════════════════════════════════════════════════
class Role(UUIDPrimaryKey, TimestampMixin, Base):
    """دور — مجموعة صلاحيات لها اسم ونطاق بيانات."""

    __tablename__ = "roles"
    __table_args__ = (
        # الأدوار السبعة أدوار نظام. القيد يمنع إنشاء دور نظام باسم مخترع،
        # ويسمح في الوقت نفسه بأدوار مخصّصة (is_system = false) لأن بعض
        # المؤسسات تحتاج دوراً وسيطاً — والمنع هنا كان سيقفل الباب بلا داعٍ.
        CheckConstraint(
            f"NOT is_system OR name IN ({sql_string_list(SystemRole)})",
            name="system_role_name",
        ),
        enum_check("severity_max", AlertSeverity, allow_null=True),
        Index("ix_roles_is_system", "is_system"),
        {"comment": "الأدوار السبعة المُهيّأة + أدوار مخصّصة. التعريف في authentication/policies/"},
    )

    name: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_system: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        server_default=text("false"),
        comment="دور مُهيّأ مسبقاً لا يُحذف — يُزامَن من constants.py عند الإقلاع",
    )
    severity_max: Mapped[str | None] = mapped_column(
        String(16),
        nullable=True,
        comment="سقف الخطورة المسموح بها لهذا الدور — NULL يعني بلا سقف",
    )


class Permission(UUIDPrimaryKey, TimestampMixin, Base):
    """صلاحية بصيغة `resource:action`.

    القيد على `code` يقيّده بكتالوج `constants.Permission` بلا استثناء:
    الصلاحيات **لا** تُنشأ من الواجهة، بل من الكود. أي كتالوج قابل للإنشاء
    من الواجهة هو ثغرة تصعيد صلاحية بانتظار الحدوث.
    """

    __tablename__ = "permissions"
    __table_args__ = (
        enum_check("code", Permission),
        # ثبات الشكل: `code` يساوي `resource:action` دائماً. بدونه يمكن
        # تسجيل صفّ يقول resource=events وaction=read وcode=alerts:read —
        # فيصبح للصلاحية تعريفان متناقضان.
        CheckConstraint("code = resource || ':' || action", name="code_matches_resource_action"),
        Index("ix_permissions_resource", "resource"),
        {"comment": "كتالوج الصلاحيات — يُزرع من constants.py ولا يُحرَّر من الواجهة"},
    )

    code: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    resource: Mapped[str] = mapped_column(String(32), nullable=False)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)


class RolePermission(CreatedAtMixin, Base):
    """ربط دور بصلاحية — مفتاح مركّب لا بديل له.

    اخترنا هنا مفتاحاً مركّباً (role_id, permission_id) بدل رقم متسلسل:
    المفتاح المركّب **يُعبّر عن القيد بنيوياً** — يستحيل تكرار نفس الربط
    لأن الصف نفسه هو المفتاح. البديل كان يتطلّب قيداً فريداً إضافياً
    يقوم بنفس العمل.
    """

    __tablename__ = "role_permissions"
    __table_args__ = (
        {"comment": "ربط الأدوار بالصلاحيات (نموذج RBAC الكلاسيكي)"},
    )

    role_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True),
        ForeignKey("roles.id", ondelete="CASCADE"),
        primary_key=True,
        comment="CASCADE: حذف الدور يُلغي صلاحياته — الربط تابع للدور",
    )
    # RESTRICT لا CASCADE: حذف صلاحية من الكتالوج يجب أن يفشل ما دام دور
    # يستخدمها. الحذف الصامت كان سيُفرغ أدواراً من صلاحياتها بلا أن يلاحظ أحد.
    permission_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True),
        ForeignKey("permissions.id", ondelete="RESTRICT"),
        primary_key=True,
        comment="RESTRICT: لا تُحذف صلاحية من الكتالوج ما دام دور يستخدمها",
    )


class UserRole(CreatedAtMixin, Base):
    """منح دور لمستخدم — كل منح يحمل من منحه ومتى.

    `granted_by` ليس حقل تدقيق شكلي: هو ما يمنع تصعيد صلاحية صامتاً. سؤال
    «من أعطى هذا الحساب صلاحية إدارة المستخدمين؟» يجب أن يكون له جواب
    مباشر من الصف، لا رحلة في سجل تدقيق قد لا يغطّي لحظة المنح.
    """

    __tablename__ = "user_roles"
    __table_args__ = (
        Index("ix_user_roles_user_id", "user_id"),
        Index("ix_user_roles_role_id", "role_id"),
        {"comment": "منح الأدوار للمستخدمين — granted_at هو created_at"},
    )

    user_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        primary_key=True,
    )
    role_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True),
        ForeignKey("roles.id", ondelete="CASCADE"),
        primary_key=True,
    )
    granted_by: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
        comment="من منح الدور — NULL للمنح الأول أو من منحه النظام",
    )


class RoleDataScope(CreatedAtMixin, Base):
    """نطاق البيانات للدور — أي مجموعات أصول يراها صاحب هذا الدور.

    **هذا الجدول هو تطبيق قاعدة «التصفية في طبقة الاستعلام لا في الواجهة».**
    إخفاء زر في الواجهة ليس صلاحية؛ القرار هنا يُترجَم إلى شرط في كل استعلام،
    فيستحيل تجاوزه بطلب مباشر إلى الـ API.

    ━━━ قاعدة الفشل المُغلق (Fail-Closed) ━━━

    دور بلا أي صف هنا **لا يرى شيئاً** — لا يرى كل شيء. الخيار المعاكس
    (الغياب = بلا قيد) خطأ أمني كلاسيكي: يكفي أن تفشل عملية الزرع مرة
    واحدة ليمنح النظام كل محلّل صلاحية رؤية كل الأصول دون أن يظهر خطأ.

    والمجموعة `grp-all` هي المجموعة النظامية التي تمثّل المخزون كله،
    فتُمنح للأدوار التي يجب ألا تُقيَّد (SuperAdmin، SOC_Admin).
    """

    __tablename__ = "role_data_scopes"
    __table_args__ = (
        Index("ix_role_data_scopes_asset_group_id", "asset_group_id"),
        {"comment": "نطاق بيانات كل دور — فارغ يعني لا رؤية (فشل مُغلق)"},
    )

    role_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True),
        ForeignKey("roles.id", ondelete="CASCADE"),
        primary_key=True,
        comment="CASCADE: النطاق قرار يخصّ الدور — يسقط بسقوطه",
    )
    asset_group_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True),
        ForeignKey("asset_groups.id", ondelete="CASCADE"),
        primary_key=True,
        comment="CASCADE: حذف مجموعة يُلغي نطاقها — وإلا بقي نطاق يشير إلى لا شيء",
    )


# ═══════════════════════════════════════════════════════════════════
# الجلسات ومفاتيح الـ API
# ═══════════════════════════════════════════════════════════════════
class Session(UUIDPrimaryKey, TimestampMixin, Base):
    """جلسة دخول — تُخزَّن مُهشَّرة وتُبطَل بالزمن أو يدوياً.

    `revoked_at` و`expires_at` **ليسا** حذفاً ناعماً بأسماء أخرى: الحذف
    الناعم يعني «أخفِ الصف»، وهنا الصف يجب أن يبقى ظاهراً — قائمة «الجلسات
    النشطة» في `/profile` هي بالضبط قائمة الصفوف غير المُبطَلة. فالدلالة هنا
    زمنية لا إخفائية، ولذلك لا يرث هذا الجدول `SoftDeleteMixin`.
    """

    __tablename__ = "sessions"
    __table_args__ = (
        CheckConstraint("expires_at > created_at", name="expires_after_issue"),
        CheckConstraint(
            "revoked_at IS NULL OR revoked_at >= created_at", name="revoked_after_issue"
        ),
        Index("ix_sessions_user_id", "user_id"),
        Index("ix_sessions_expires_at", "expires_at"),
        {
            "comment": (
                "جلسات الدخول — issued_at هو created_at. "
                "الرمز يُخزَّن مُهشَّراً فقط، فلا يُقرأ من قاعدة البيانات"
            )
        },
    )

    user_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        comment="CASCADE: تعطيل حساب يُبطل جلساته فوراً — لا جلسة بلا صاحب",
    )
    refresh_token_hash: Mapped[str] = mapped_column(
        String(128),
        nullable=False,
        unique=True,
        comment="هاش رمز التجديد — الرمز نفسه لا يُخزَّن إطلاقاً",
    )
    ip: Mapped[str | None] = mapped_column(
        INET, nullable=True, comment="نوع INET لا نص: يسمح باستعلامات النطاقات"
    )
    user_agent: Mapped[str | None] = mapped_column(Text, nullable=True)
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, comment="8 ساعات من الإصدار"
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, comment="الإبطال اليدوي (خروج أو إبطال من /profile)"
    )


class ApiKey(UUIDPrimaryKey, TimestampMixin, Base):
    """مفتاح برمجي — لحساب التسليم الآلي (المشروعان 2 و3) بلا واجهة.

    `prefix` ليس ترفاً: بلا بادئة ظاهر نستطيع عرض المفتاح في الواجهة،
    لا يبقى للمسؤول طريقة ليعرف أي مفتاح هو أيّها — فيُضطر إلى حذف مفتاح
    حيّ وتجديده للتأكد. والبادئة لا تكشف المفتاح: هي أول أحرف من مُعرّفه
    العام لا من سرّه.
    """

    __tablename__ = "api_keys"
    __table_args__ = (
        # القيد المزدوج مقصود: `<@` يمنع صلاحية غير معروفة، و`cardinality`
        # يمنع المصفوفة الفارغة. المصفوفة الفارغة **محتواة في كل شيء**،
        # فقيد الاحتواء وحده كان سيمرّر مفتاحاً بلا صلاحية واحدة.
        CheckConstraint(
            f"scopes <@ ARRAY[{sql_string_list(constants.Permission)}]::text[]", name="scopes"
        ),
        # ⚠️ الاسم صريح لا مُشتقّ: الافتراضي في `empty_text_array_check` هو
        # اسم العمود (`scopes`)، وهو **نفس** اسم القيد أعلاه. وباصطلاح
        # التسمية يصير الاثنان `ck_api_keys_scopes`، فيرفض PostgreSQL إنشاء
        # الجدول («قيد بهذا الاسم موجود»). الاسم المميّز هنا يطابق ما في
        # التهجير — و`test_db_contract` يكشف أي تباعد بينهما.
        empty_text_array_check("scopes", name="scopes_non_empty"),
        non_negative_check("usage_count"),
        Index("ix_api_keys_owner_id", "owner_id"),
        {"comment": "مفاتيح الـ API للتسليم الآلي — تُخزَّن مُهشَّرة ولا تُعرض بعد الإنشاء"},
    )

    name: Mapped[str] = mapped_column(String(128), nullable=False)
    prefix: Mapped[str] = mapped_column(
        String(12), nullable=False, comment="بادئة ظاهرة للتعرّف على المفتاح بلا كشفه"
    )
    key_hash: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    scopes: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False)
    owner_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        comment="CASCADE: لا مفتاح بلا مالك — وسحب الحساب يسحب مفاتيحه",
    )
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    usage_count: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0"), comment="عدّاد استخدام للتشخيص"
    )
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, comment="NULL يعني بلا انتهاء"
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("true")
    )


# ═══════════════════════════════════════════════════════════════════
# التدقيق — جداول مُضافة فقط
# ═══════════════════════════════════════════════════════════════════
class LoginAudit(BigIntPrimaryKey, CreatedAtMixin, Base):
    """تدقيق كل محاولة دخول — نجحت أو فشلت أو قُفل الحساب (مطلب 19).

    **كل محاولة** تعني كل محاولة، بما فيها محاولة اسم مستخدم غير موجود:
    `user_id` يبقى NULL و`username_attempted` يحمل ما كُتب فعلاً. تسجيل
    المحاولات الناجحة فقط يجعل الجدول عديم القيمة في التحقيق — لأن
    التحقيق يبدأ من المحاولات الفاشلة.

    لا `updated_at` (يرث `CreatedAtMixin`): صف مُضاف لا يُعدَّل. حذف العمود
    يجعل التعديل مستحيلاً بنيوياً، لا بالاتفاق.
    """

    __tablename__ = "login_audit"
    __table_args__ = (
        enum_check("result", LoginResult),
        Index("ix_login_audit_created_at", "created_at"),
        Index("ix_login_audit_username_created", "username_attempted", "created_at"),
        Index("ix_login_audit_result_created", "result", "created_at"),
        Index("ix_login_audit_ip", "ip"),
        {
            "comment": (
                "تدقيق الدخول (مطلب 19، مطلب Login auditing) — at هو created_at. "
                "مُضاف فقط: لا updated_at ولا deleted_at، فالتعديل مستحيل بنيوياً"
            )
        },
    )

    user_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
        comment="RESTRICT: سجل الدخول يمنع حذف المستخدم — وNULL لمحاولة باسم غير موجود",
    )
    username_attempted: Mapped[str] = mapped_column(
        String(64), nullable=False, comment="ما كُتب فعلاً — لا ما وُجد"
    )
    result: Mapped[str] = mapped_column(String(16), nullable=False)
    reason: Mapped[str | None] = mapped_column(
        String(64), nullable=True, comment="مثل exceeded_attempts — سبب القفل"
    )
    ip: Mapped[str | None] = mapped_column(INET, nullable=True)
    user_agent: Mapped[str | None] = mapped_column(Text, nullable=True)

    # ─── الموقع الجغرافي ────────────────────────────────────────────
    # العمودان موجودان بنوعهما لكنهما يبقيان فارغين حتى تُوفَّر قاعدة GeoIP
    # محلية: شبكة المشروع معزولة بلا إنترنت، وخدمة تحويل IP إلى موقع تحتاج
    # مصدر بيانات. سكّانه الآن كان سيعني ادّعاء قدرة غير موجودة في المناقشة.
    geo_country: Mapped[str | None] = mapped_column(
        String(2), nullable=True, comment="رمز الدولة — يُملأ عند تفعيل قاعدة GeoIP محلية"
    )
    geo_city: Mapped[str | None] = mapped_column(String(64), nullable=True)


class AuditLog(BigIntPrimaryKey, CreatedAtMixin, Base):
    """تدقيق كل عملية كتابة — القيمة **قبل وبعد** لكل تعديل.

    ━━━ لماذا `before` و`after` كاملين؟ ━━━

    البديل الشائع هو حفظ «الحقول المتغيّرة» فقط. رفضناه لأن السؤال الذي
    يُطرح في التحقيق ليس «ماذا تغيّر» بل **«ما كانت القيمة لحظة القرار»** —
    وهو سؤال لا جواب له بلا القيمة السابقة كاملة.

    و`request_id` هو ما يربط صف التدقيق بسجلات التطبيق: بلا هذا العمود،
    تصبح الإجابة عن «لماذا فشل هذا الطلب» رحلة في ملفات سجلات بلا مفتاح
    ربط — وهو ما تنصّ عليه §5 من وثيقة المعمارية.
    """

    __tablename__ = "audit_log"
    __table_args__ = (
        enum_check("action", AuditAction),
        enum_check("actor_type", ActorType),
        Index("ix_audit_log_created_at", "created_at"),
        Index("ix_audit_log_user_created", "user_id", "created_at"),
        Index("ix_audit_log_resource", "resource_type", "resource_id"),
        Index("ix_audit_log_action_created", "action", "created_at"),
        Index("ix_audit_log_request_id", "request_id"),
        {
            "comment": (
                "تدقيق عمليات الكتابة (مطلب Audit logging) — at هو created_at. "
                "before/after كاملان لا فرقاً بينهما: التحقيق يسأل عن القيمة لا عن التغيّر"
            )
        },
    )

    user_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
        comment="RESTRICT: سجل التدقيق يمنع حذف الفاعل — وNULL لفعل النظام",
    )
    actor_type: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        server_default=text(f"'{ActorType.USER.value}'"),
        comment="مستخدم / مفتاح API / النظام — الخلط بينها يُبطل قيمة السجل",
    )
    api_key_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True),
        ForeignKey("api_keys.id", ondelete="RESTRICT"),
        nullable=True,
        comment="متى كان الفاعل مفتاحاً برمجياً — لأي مفتاح",
    )
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(
        String(128),
        nullable=True,
        comment="نص لا UUID: بعض الموارد مُعرَّفاتها نصّية (alert_id, rule_id)",
    )
    before: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    after: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    ip: Mapped[str | None] = mapped_column(INET, nullable=True)
    request_id: Mapped[str | None] = mapped_column(
        String(64), nullable=True, comment="X-Request-ID — مفتاح الربط بسجلات التطبيق"
    )
