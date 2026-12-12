"""تجَمُّع النماذج — **نقطة الاستيراد الوحيدة التي يعرفها Alembic**.

━━━ لماذا هذا الملف موجود ━━━

`--autogenerate` و`alembic check` يقارنان `Base.metadata` بقاعدة البيانات.
و`Base.metadata` **لا يعرف شيئاً** عن الجداول حتى تُستورد أصنافها — فالنموذج
المكتوب وغير المستورد هنا جدول لا يراه Alembic.

وهذه ليست مشكلة نظرية بل فشل صامت: يُكتب جدول، ويُنسى استيراده، فيبدو
`alembic check` نظيفاً لأن Alembic لا يعرف أن الجدول موجود أصلاً. ولهذا
يستورد `database/migrations/env.py` هذا الملف **لا** `app.db.base` وحده.

━━━ ترتيب الاستيراد ━━━

مرتَّب بحسب الاعتماديات لا أبجدياً، حتى يقرأ المراجع الرسم البياني:
الهوية أولاً (المستخدمون مرجع كل حقل تدقيق)، ثم الأصول، ثم ما يشير إليهما.
الأمر ليس شرطاً تقنياً — SQLAlchemy يحلّ المفاتيح الأجنبية النصّية عند
الاستخدام — لكنه يجعل الملف نفسه وثيقة عن بنية المخطط.
"""

from __future__ import annotations

# ─── ١. الهوية والصلاحيات — مرجع حقول التدقيق في كل الجداول الأخرى ──
from app.db.models.identity import (
    ApiKey,
    AuditLog,
    LoginAudit,
    Permission,
    Role,
    RoleDataScope,
    RolePermission,
    Session,
    User,
    UserRole,
)

# ─── ٢. الأصول — الجسر بين الأحداث وأجهزتها ─────────────────────────
from app.db.models.assets import (
    Asset,
    AssetGroup,
    AssetGroupMember,
    AssetIdentifier,
)

# ─── ٣. المصادر والمُجمِّعات ─────────────────────────────────────────
from app.db.models.sources import Collector, LogSource

# ─── ٤. القواعد ─────────────────────────────────────────────────────
from app.db.models.rules import Rule

# ─── ٥. التنبيه الأوّلي ودورة حياته ─────────────────────────────────
from app.db.models.alerts import AlertNote, AlertState, FpFeedback

# ─── ٦. جودة الحدث ──────────────────────────────────────────────────
from app.db.models.quality import DlqRecord

# ─── ٦.١ الأحداث المركزية الموحّدة (SIME) ─────────────────────────
from app.db.models.events import NormalizedEvent, RawEvent

# ─── ٧. التسليم الآلي للمشروعين 2 و3 ───────────────────────────────
from app.db.models.handoff import HandoffSubscription

# ─── ٨. إعدادات النظام والتكاملات ───────────────────────────────────
from app.db.models.system import Integration, SystemSetting

__all__ = [
    # الهوية
    "User",
    "Role",
    "Permission",
    "RolePermission",
    "UserRole",
    "RoleDataScope",
    "Session",
    "ApiKey",
    "LoginAudit",
    "AuditLog",
    # الأصول
    "Asset",
    "AssetGroup",
    "AssetIdentifier",
    "AssetGroupMember",
    # المصادر
    "Collector",
    "LogSource",
    # القواعد
    "Rule",
    # التنبيهات
    "AlertState",
    "AlertNote",
    "FpFeedback",
    # الجودة
    "DlqRecord",
    # الأحداث المركزية
    "NormalizedEvent",
    "RawEvent",
    # التسليم
    "HandoffSubscription",
    # النظام
    "SystemSetting",
    "Integration",
]
