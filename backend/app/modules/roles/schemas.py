"""نماذج الأدوار والصلاحيات.

**الأدوار تُعرَّف بالاسم لا بالمُعرّف في المدخل** — لأن مصدر الأدوار في هذا
المشروع `constants.SystemRole`، والاسم هو ما يظهر في ملفات السياسة
(`authentication/policies/roles.yml`) وفي `UserOut.roles`. وطلبٌ بمُعرّف
UUID يجعل النداء غير قابل للقراءة (`"roles": ["01a3f..."]`) وغير قابل
للمراجعة في سجل التدقيق.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


# ═══════════════════════════════════════════════════════════════════
# الصلاحيات
# ═══════════════════════════════════════════════════════════════════
class PermissionOut(BaseModel):
    """صلاحية من الكتالوج.

    ⚠️ الكتالوج **يُقرأ ولا يُكتب**: `permissions` تُزرع من `constants.py`،
    والقيد `ck_permissions_code` في قاعدة البيانات يرفض أي كود خارج التعداد.
    فلا توجد نقطة نهاية لإنشاء صلاحية — ولا يجوز أن توجد: كتالوج صلاحيات
    قابل للإنشاء من الواجهة ثغرة تصعيد بانتظار الحدوث.
    """

    code: str
    resource: str
    action: str
    description: str | None = None


# ═══════════════════════════════════════════════════════════════════
# الأدوار
# ═══════════════════════════════════════════════════════════════════
class RoleOut(BaseModel):
    """دور كما يُعرض — مع صلاحياته وعدد حامليه."""

    id: uuid.UUID
    name: str
    description: str | None = None
    is_system: bool = Field(
        description="دور نظامي مصدره `constants.py` — لا تُحرَّر صلاحياته من الـ API"
    )
    severity_max: str | None = Field(
        default=None, description="سقف الخطورة — `NULL` يعني بلا سقف"
    )
    permissions: list[str] = Field(default_factory=list, description="أكواد الصلاحيات")
    data_scope_group_ids: list[uuid.UUID] = Field(
        default_factory=list,
        description="مجموعات الأصول المسموحة — قائمة فارغة تعني **لا رؤية** (فشل مُغلق)",
    )
    member_count: int = Field(default=0, ge=0, description="عدد المستخدمين الحاملين له")
    created_at: datetime


class RoleCreate(BaseModel):
    """إنشاء دور مخصّص.

    ⚠️ `is_system` غير موجود هنا عن قصد — راجع `repository.create_role`.
    ولا `data_scope_group_ids`: نطاق البيانات قرار يُتّخذ في مرحلة الأصول
    حين توجد مجموعات فعلية. تمريره الآن يُنشئ أدواراً بنطاق يشير إلى مجموعات
    لم تُنشأ، وهي بالضبط القيمة التي تعني «لا يرى شيئاً» في الفشل المُغلق.
    """

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "name": "SOC_Analyst_Tier2",
                "description": "محلل من الطبقة الثانية — قراءة وتصدير",
                "severity_max": "high",
                "permissions": ["events:read", "events:export", "alerts:read"],
            }
        }
    )

    name: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")
    description: str | None = Field(default=None, max_length=500)
    severity_max: str | None = Field(default=None, max_length=16)
    permissions: list[str] = Field(default_factory=list, description="أكواد صلاحيات من الكتالوج")


class RolePermissionsUpdate(BaseModel):
    """استبدال صلاحيات دور — القائمة الفارغة تعني «اسحب كل الصلاحيات»."""

    permissions: list[str] = Field(default_factory=list)


class RoleListResponse(BaseModel):
    """قائمة الأدوار — بلا ترقيم: العدد صغير بطبيعته، والواجهة تعرضها كاملة."""

    items: list[RoleOut]
    total: int = Field(ge=0)
