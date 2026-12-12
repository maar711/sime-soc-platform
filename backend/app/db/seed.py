"""بذر البيانات الوصفية النظامية عند الإقلاع — يُنفَّذ من `main.lifespan`.

━━━ المشكلة التي يحلّها هذا الملف ━━━

قاعدة البيانات الفارغة منصة **لا يستطيع أحد الدخول إليها**: لا صلاحيات في
الكتالوج، ولا أدوار، ولا نطاق بيانات. فالتثبيت الجديد يبدأ بخطوة يدوية
تُنسى — ومن ينسى كتابتها باليد يكتبها ناقصة.

فالبذر هنا ليس «بيانات تجريبية»، بل **استكمال للمخطط**: القيم التي يعرفها
الكود ولا معنى لقاعدة بيانات بدونها. ولذلك لا يوجد ملف SQL بذر مُعَدّ
يدوياً في `database/`: مصدر الحقيقة `constants.py`، وهذا الملف يترجمه.
لو كان البذر ملفاً منفصلاً لكان لدينا موضع ثانٍ نكتب فيه أسماء الأدوار —
وهو بالضبط ما منعناه في القيود.

━━━ قاعدة البذر: يستعيد البنية ولا يمسّ السياسة ━━━

هذا أهم قرار في الملف، وهو نفس القرار المتّخذ في جدول `rules` («المزامنة
لا تكتب في `severity_override`»): **البذر يستعيد ما هو بنيوي، ويترك ما هو
قرار بشري.** والدليل على أن القاعدة مطبَّقة — لا مُعلَنة — هو الفرق في
السلوك بين الجداول الثلاثة:

    permissions       تُحدَّث بالكامل     كتالوج يملكه الكود، ولا يُحرَّر من الواجهة
    roles             يُحدَّث `is_system`  علم بنيوي؛ و`description` ملك المحلل فلا يُلمس
    role_permissions  تُطابَق تماماً      مجموعة صلاحيات دور نظام = عقد مُسلَّم لا تفضيل
    role_data_scopes  تُزرع مرة واحدة     ★ لا تُلمس بعدها إطلاقاً

━━━ ★ ولماذا `role_data_scopes` لا تُلمس بعد الزرع الأول؟ ━━━

هذه ليست تفصيلاً شكلياً بل قرار أمني. نطاق البيانات يُزرع لتفادي «منصة
مثبَّتة لا تعرض شيئاً لأحد»، لأن قاعدة الفشل المُغلق في `identity.py` تعني
أن دوراً بلا صفوف نطاق **لا يرى شيئاً**. لكن لو كان البذر يُعيد كتابة
النطاق في كل إقلاع، لكان ضيّقَ مسؤولُ الأمن رؤيةَ `SOC_Analyst_L1` إلى
«خوادم الفرع» ثم **أعاد إقلاع المنصة فأعاد البذر منحه المخزون كله** —
تصعيد صلاحية صامت لا يُسجَّل ولا يظهر في أي تقرير.

فالقاعدة: **يُزرع النطاق فقط حيث لا يوجد أي صف.** أول صف يكتبه إنسان
يُغلق الباب نهائياً. وهذا يجعل عملية «توسيع الرؤية» قراراً يُسجَّل في
`audit_log`، لا أثراً جانبياً لإعادة تشغيل.

"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from dataclasses import dataclass

from sqlalchemy import delete, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.constants import (
    DependencyStatus,
    HandoffChannel,
    HandoffFormat,
    HandoffResource,
    IntegrationKind,
    Permission,
    SettingValueType,
    SystemRole,
)
from app.core.logging import get_logger
from app.db.models import (
    AssetGroup,
    HandoffSubscription,
    Integration,
    Role,
    RoleDataScope,
    RolePermission,
    SystemSetting,
)
from app.db.models import Permission as PermissionRow

logger = get_logger(__name__)

# ─── المجموعة النظامية التي تمثّل المخزون كله ───────────────────────
# مُعرّفها **ثابت ومعلوم** لا مُولَّد: الكود والاختبارات والتوثيق يشيرون
# إليه بالاسم، ولأنه يمثّل «كل الأصول» فهو نفس المجموعة على كل تثبيت —
# فمُعرّف مشترك أصدق من مُعرّف يُولَّد فيُضطر كل قارئ إلى استعلام ليعرفه.
# (ترتيبه الزمني في UUIDv7 صحيح شكلاً، فلا يخرق نمط الجدول.)
SYSTEM_GROUP_ALL_ID = uuid.UUID("01900000-0000-7000-8000-000000000001")
SYSTEM_GROUP_ALL_NAME = "grp-all"
SYSTEM_GROUP_ALL_DESCRIPTION = (
    "المجموعة النظامية التي تمثّل المخزون كله — تُمنح للأدوار غير المقيَّدة"
)


# ═══════════════════════════════════════════════════════════════════
# مصفوفة الصلاحيات — ترجمة جدول §10 من وثيقة المعمارية
# ═══════════════════════════════════════════════════════════════════
# الوثيقة تكتب المصفوفة بصيغة مختصرة: `*`، و`events:*`، و`*:read`. والصيغة
# المختصرة تُقرأ بالعين ولا تُنفَّذ بحاسوب؛ فتُترجَم هنا إلى قوائم صريحة.
# والفائدة ليست التنفيذ فقط: `*:read` **لا تكشف** أن `audit:read` مثلاً
# مشمول أو لا — والقائمة الصريحة تُجيب قبل أن يُسأل السؤال.
#
# ⚠️ `login_audit:read` في جدول §10 لا وجود له في `constants.Permission`:
# سجل الدخول يُقرأ بصلاحية `audit:read` نفسها. اخترنا عدم إنشاء صلاحية
# ثانية لجدولين يُقرآن في الشاشة ذاتها معاً — والصلاحية الزائدة تُمنح
# سهواً ولا تُسحب أبداً.
#
# ⚠️ الاسم **عامّ بلا شرطة سفلية** رغم أنه تفصيل تنفيذي: المصفوفة صارت
# يقرأها ثلاثة مواضع (هذا الملف، ومولّد ملفات السياسة في `policy_export.py`،
# واختبارا العقد والمطابقة). واسم يُستورَد من ثلاثة مواضع بشرطة سفلية كذبة
# صغيرة تُعلن «خاصّ» عمّا ليس خاصاً — والاسم هنا هو ما يجعل «مصدر الحقيقة
# واحد» قابلاً للتحقّق بالعين.
ROLE_PERMISSION_MATRIX: dict[SystemRole, tuple[Permission, ...]] = {
    # كل شيء + إدارة النظام
    SystemRole.SUPER_ADMIN: tuple(Permission),
    # كل ما عدا `system:admin` — إدارة بلا سلطة على إعدادات المنصة العميقة
    SystemRole.SOC_ADMIN: tuple(p for p in Permission if p is not Permission.SYSTEM_ADMIN),
    # تحليل، إغلاق، تعديل أصول
    SystemRole.ANALYST_L2: (
        Permission.DASHBOARD_READ,
        Permission.EVENTS_READ,
        Permission.EVENTS_EXPORT,
        Permission.ALERTS_READ,
        Permission.ALERTS_WRITE,
        Permission.ASSETS_READ,
        Permission.ASSETS_WRITE,
        Permission.RULES_READ,
        Permission.QUALITY_READ,
        Permission.HEALTH_READ,
    ),
    # Triage فقط
    SystemRole.ANALYST_L1: (
        Permission.DASHBOARD_READ,
        Permission.EVENTS_READ,
        Permission.ALERTS_READ,
        Permission.ALERTS_WRITE,
        Permission.ASSETS_READ,
        # ⚠️ زيادة على نصّ §10: `rules:read` ليست في سطر L1. أُضيفت لأن
        # التنبيه يحمل `rule_id` فقط، وبلا هذه الصلاحية يرى المحلل مُعرّف
        # القاعدة ولا يستطيع فتحها — أي يرى «قاعدة 5710 أطلقت تنبيهاً»
        # بلا أن يعرف ما تقول. وهذا يُعطّل التصنيف لا يُقيّده.
        Permission.RULES_READ,
    ),
    # قراءة سجلات التدقيق فقط
    SystemRole.AUDITOR: (
        Permission.DASHBOARD_READ,
        Permission.AUDIT_READ,
    ),
    # مشاهدة فقط — كل ما ينتهي بـ `:read`، مشتقّاً من الكتالوج لا مكتوباً
    SystemRole.READ_ONLY: tuple(p for p in Permission if p.value.endswith(":read")),
    # حساب آلي للتسليم — بلا `dashboard:read` عن قصد (راجع الشرح أسفل)
    SystemRole.INTEGRATOR: (
        Permission.EVENTS_READ,
        Permission.HANDOFF_READ,
        Permission.HANDOFF_ACK,
    ),
}


def _assert_no_privilege_escalation() -> None:
    """يفرض قاعدة §10: «لا يوجد مسار لتصعيد الصلاحية».

    النصّ الحرفي للقاعدة: لا يُمنح دورٌ صلاحيةً ليست في `SuperAdmin`.
    وبتعريف `SuperAdmin` هنا (كل الكتالوج) تبدو القاعدة صحيحة بالبناء —
    وهذا بالضبط سبب كتابتها كفحص لا كتعليق: لو ضُيّق `SuperAdmin` مستقبلاً
    إلى قائمة صريحة، لبقي الدور الواسع يمنح ما لا يملكه، ولا شيء يكشفه
    إلا هذه الدالة.

    تُنادى في وقت البذر لا في وقت الاستيراد: خطأ في الإعداد يجب أن يُسقِط
    عملية الزرع بصوت عالٍ، لا أن يمنع استيراد الوحدة فيسقط كل شيء آخر معه.
    """
    super_admin = set(ROLE_PERMISSION_MATRIX[SystemRole.SUPER_ADMIN])
    for role, granted in ROLE_PERMISSION_MATRIX.items():
        excess = set(granted) - super_admin
        if excess:
            raise RuntimeError(
                f"تصعيد صلاحية في المصفوفة: الدور {role.value} يمنح "
                f"{sorted(p.value for p in excess)} وهي غير موجودة في "
                f"{SystemRole.SUPER_ADMIN.value}"
            )


# ═══════════════════════════════════════════════════════════════════
# التقرير
# ═══════════════════════════════════════════════════════════════════
@dataclass
class SeedReport:
    """ما فعله البذر فعلاً — يُسجَّل في السجلات ويُعاد من الاختبار.

    الأعداد مُفرَّقة لا مجموع واحد، لأن «٠ عمليات إنشاء» في الإقلاع الثاني
    هي **الدليل على أن البذر آمن التكرار**. تقرير يقول «١٢٥ صفاً» بلا تفصيل
    يجعل هذا الدليل غير مقروء، فيمرّ بذر غير آمن التكرار بلا أن يلاحظه أحد.
    """

    permissions_created: int = 0
    roles_created: int = 0
    roles_flagged_system: int = 0
    role_permissions_created: int = 0
    role_permissions_removed: int = 0
    data_scopes_created: int = 0
    system_group_created: bool = False

    @property
    def total_writes(self) -> int:
        return (
            self.permissions_created
            + self.roles_created
            + self.roles_flagged_system
            + self.role_permissions_created
            + self.role_permissions_removed
            + self.data_scopes_created
        )

    @property
    def is_noop(self) -> bool:
        """صحيح إن لم يكتب البذر شيئاً — الحالة المتوقَّعة في كل إقلاع بعد الأول."""
        return self.total_writes == 0 and not self.system_group_created


# ═══════════════════════════════════════════════════════════════════
# الخطوات
# ═══════════════════════════════════════════════════════════════════
async def _read_permission_ids(session: AsyncSession) -> dict[str, uuid.UUID]:
    """خريطة `code → id` للكتالوج كما هو في قاعدة البيانات."""
    rows = (await session.execute(select(PermissionRow.id, PermissionRow.code))).all()
    return {code: pid for pid, code in rows}


async def _seed_permissions(session: AsyncSession, report: SeedReport) -> dict[str, uuid.UUID]:
    """يزرع كتالوج الصلاحيات ويعيد خريطة `code → id`.

    **إدراج فقط، بلا تحديث.** وهذا مقصود: `resource` و`action` مُشتقّان من
    `code` بحكم القيد `code = resource || ':' || action`، فلا يوجد شيء
    يمكن أن يتباعد بينهما ويحتاج مزامنة. و`description` فارغ في الكتالوج
    كلّه — يُقرأ من `constants.py` عند الحاجة إلى العرض.

    ⚠️ **وحذف صلاحية من الكتالوج لا يُؤتمت هنا.** إزالة قيمة من
    `constants.Permission` ستترك صفّها في قاعدة البيانات، وهذا مقصود: حذف
    صلاحية يسحب وصولاً من أدوار قائمة، وهو تغيير أمني يستحق تهجيراً مكتوباً
    يُراجَع، لا أثراً جانبياً لإقلاع خدمة.
    """
    existing = await _read_permission_ids(session)
    missing = [p for p in Permission if p.value not in existing]

    if missing:
        await session.execute(
            insert(PermissionRow).values(
                [
                    {
                        "code": perm.value,
                        "resource": perm.value.partition(":")[0],
                        "action": perm.value.partition(":")[2],
                    }
                    for perm in missing
                ]
            )
        )
        report.permissions_created = len(missing)
        existing = await _read_permission_ids(session)

    return existing


async def _seed_roles(
    session: AsyncSession, report: SeedReport
) -> dict[SystemRole, uuid.UUID]:
    """يزرع الأدوار السبعة ويعيد خريطة `SystemRole → id`.

    الكتابة تقع في **الإدراج** و**العلم البنيوي** فقط. `description` و
    `severity_max` قرار محلل — لو كتبهما البذر في كل إقلاع، لمُحي قرار
    «سقف خطورة هذا الدور» في كل إعادة تشغيل بلا أن يظهر في أي سجل.
    """
    wanted = [role.value for role in SystemRole]
    existing = {
        name: rid
        for rid, name in (
            await session.execute(select(Role.id, Role.name).where(Role.name.in_(wanted)))
        ).all()
    }

    to_insert = [{"name": role.value, "is_system": True} for role in SystemRole
                 if role.value not in existing]
    if to_insert:
        await session.execute(
            insert(Role).values(to_insert).on_conflict_do_nothing(index_elements=["name"])
        )
        report.roles_created = len(to_insert)

    # استعادة العلم البنيوي: دور نظام أُنزل إلى دور مخصّص صار خارج سيطرة
    # البذر (لا تُطابَق صلاحياته ولا نطاقه) — وهذا تغيير في البنية لا
    # سياسة، فيُستعاد بلا مساس ببقية الحقول. والشرط `is_system = false`
    # يجعل الإقلاع العادي بلا كتابة واحدة هنا.
    if existing:
        result = await session.execute(
            update(Role)
            .where(Role.name.in_(list(existing)), Role.is_system.is_(False))
            .values(is_system=True)
            .returning(Role.id)
        )
        report.roles_flagged_system = len(result.all())

    # قراءة نهائية — تضمن أن كل دور نظام له مُعرّف قبل بناء الروابط
    rows = (
        await session.execute(select(Role.id, Role.name).where(Role.name.in_(wanted)))
    ).all()
    names = {name: rid for rid, name in rows}
    return {role: names[role.value] for role in SystemRole if role.value in names}


async def _seed_role_permissions(
    session: AsyncSession,
    report: SeedReport,
    permission_ids: dict[str, uuid.UUID],
    role_ids: dict[SystemRole, uuid.UUID],
) -> None:
    """يطابق صلاحيات أدوار النظام مع المصفوفة — إضافةً وحذفاً.

    ━━━ ولماذا الحذف؟ ━━━

    الإضافة وحدها تبدو «آمنة» لأنها لا تمحو شيئاً. وهي في الحقيقة الأخطر:
    لو حُذفت صلاحية من المصفوفة في إصدار جديد، لبقي منحها **حياً** في كل
    تثبيت قائم — صلاحية لم يعد الكود يقصد منحها، ولا موضع يظهر فيه الفرق.
    فرقٌ بين ما يقول الكود وما تقوله قاعدة البيانات، في الاتجاه الذي يمنح
    صلاحية لا يسحبها.

    ولا يُطبَّق الحذف إلا على **أدوار النظام** (`is_system`): صلاحيات
    الأدوار المخصّصة ملك من أنشأها، والبذر لا يقترب منها.
    """
    desired: dict[SystemRole, set[str]] = {
        role: {p.value for p in perms} for role, perms in ROLE_PERMISSION_MATRIX.items()
    }

    existing_rows = (
        await session.execute(select(RolePermission.role_id, RolePermission.permission_id))
    ).all()
    existing: dict[uuid.UUID, set[uuid.UUID]] = {}
    for role_id, permission_id in existing_rows:
        existing.setdefault(role_id, set()).add(permission_id)

    # مُعرّف الصلاحية ← قيمتها، لعكس الاتجاه عند المقارنة
    code_by_id = {pid: code for code, pid in permission_ids.items()}

    for role, wanted_codes in desired.items():
        role_id = role_ids.get(role)
        if role_id is None:
            continue

        # فشل صريح لا إسقاط صامت: كود صلاحية في المصفوفة بلا صفّ في الكتالوج
        # يعني أن الزرع السابق لم يكتمل. تجاوزه بصمت يمنح الدور صلاحيات
        # ناقصة **ويبدو البذر ناجحاً** — وهو أسوأ من الفشل.
        unknown = wanted_codes - set(permission_ids)
        if unknown:
            raise RuntimeError(
                f"صلاحيات غير موجودة في الكتالوج أثناء بذر {role.value}: "
                f"{sorted(unknown)} — تحقق من إدراج كتالوج الصلاحيات"
            )
        wanted_ids = {permission_ids[code] for code in wanted_codes}
        current_ids = existing.get(role_id, set())

        missing = wanted_ids - current_ids
        if missing:
            await session.execute(
                insert(RolePermission)
                .values([{"role_id": role_id, "permission_id": pid} for pid in missing])
                .on_conflict_do_nothing()
            )
            report.role_permissions_created += len(missing)

        extra = current_ids - wanted_ids
        if extra:
            await session.execute(
                delete(RolePermission).where(
                    RolePermission.role_id == role_id,
                    RolePermission.permission_id.in_(extra),
                )
            )
            report.role_permissions_removed += len(extra)
            removed = sorted(code_by_id.get(pid, str(pid)) for pid in extra)
            logger.warning(
                "seed_revoked_permissions",
                role=role.value,
                permissions=removed,
                reason="الصلاحية لم تعد في مصفوفة constants.py — سُحبت لتطابق الكود",
            )


async def _seed_system_group(session: AsyncSession, report: SeedReport) -> uuid.UUID:
    """يزرع مجموعة `grp-all` النظامية — أساس نطاق البيانات المفتوح.

    ━━━ ولماذا `where` على `DO UPDATE`؟ ━━━

    بلا هذا الشرط ينفَّذ `UPDATE` في **كل إقلاع** ولو لم يتغيّر شيء — وحقل
    `updated_at` يتغيّر معه. فيبدو في قاعدة البيانات أن مجموعة نظامية
    عُدِّلت اليوم، وهو أثر كاذب يفسد الدليل على أن البذر آمن التكرار.

    والشرط يقتصر على الحقول البنيوية: الاسم والعلم والحذف الناعم. أما
    `description` فملك المحلل، فلا يدخل الشرط ولا `set_` — وهو نفس التفريق
    بين «بنية» و«سياسة» المطبَّق في جدول `roles`.
    """
    existing_id = (
        await session.execute(select(AssetGroup.id).where(AssetGroup.id == SYSTEM_GROUP_ALL_ID))
    ).scalar_one_or_none()
    report.system_group_created = existing_id is None

    result = await session.execute(
        insert(AssetGroup)
        .values(
            id=SYSTEM_GROUP_ALL_ID,
            name=SYSTEM_GROUP_ALL_NAME,
            description=SYSTEM_GROUP_ALL_DESCRIPTION,
            is_system=True,
        )
        .on_conflict_do_update(
            index_elements=["id"],
            set_={
                "name": SYSTEM_GROUP_ALL_NAME,
                "is_system": True,
                # مجموعة نظامية حُذفت ناعماً = خطأ إعداد لا قرار: هي مرجع
                # نطاق البيانات لكل دور، وإبقاؤها محذوفة يجعل كل نطاق
                # يشير إلى مجموعة غير مرئية.
                "deleted_at": None,
            },
            where=(
                (AssetGroup.name != SYSTEM_GROUP_ALL_NAME)
                | (AssetGroup.is_system.is_(False))
                | (AssetGroup.deleted_at.is_not(None))
            ),
        )
        .returning(AssetGroup.id)
    )
    group_id = result.scalar_one_or_none()
    if group_id is not None:
        return group_id
    return (
        await session.execute(select(AssetGroup.id).where(AssetGroup.id == SYSTEM_GROUP_ALL_ID))
    ).scalar_one()


async def _seed_data_scopes(
    session: AsyncSession,
    report: SeedReport,
    role_ids: dict[SystemRole, uuid.UUID],
    system_group_id: uuid.UUID,
) -> None:
    """★ يزرع نطاق البيانات **فقط للأدوار التي لا نطاق لها إطلاقاً**.

    راجع رأس الملف: بعد أن يكتب إنسانٌ نطاقاً واحداً، لا يقترب البذر من
    ذلك الدور أبداً. والبوابة التي تُغلق هذا الباب هي تجاهل أي دور له صفّ
    نطاق واحد — بأي مجموعة، لا بـ`grp-all` وحدها. فمن ضيّق رؤية دور فبقي
    له صفّ واحد ضيّق، خرج من دائرة البذر نهائياً.

    القيمة المزروعة واحدة للجميع (`grp-all`) لأن التثبيت الجديد لا يعرف
    توزيعاً آخر — والتضييق عملية إدارية مقصودة تُسجَّل في `audit_log`.
    """
    rows_with_scope = set(
        (await session.execute(select(RoleDataScope.role_id).distinct())).scalars().all()
    )

    to_insert = [
        {"role_id": role_id, "asset_group_id": system_group_id}
        for role_id in role_ids.values()
        if role_id not in rows_with_scope
    ]
    if to_insert:
        await session.execute(insert(RoleDataScope).values(to_insert).on_conflict_do_nothing())
        report.data_scopes_created = len(to_insert)


# ═══════════════════════════════════════════════════════════════════
# نقطة الدخول
# ═══════════════════════════════════════════════════════════════════
async def _seed_runtime_settings(session: AsyncSession) -> None:
    defaults = [
        ("dashboard.refresh_interval_ms", SettingValueType.INT.value, 5000, "display", "فترة تحديث لوحة المراقبة بالمللي ثانية"),
        ("dashboard.theme", SettingValueType.STRING.value, "dark", "display", "المظهر الافتراضي للوحة"),
        ("alerts.dedup_window_sec", SettingValueType.INT.value, 3600, "alerts", "نافذة إزالة تكرار التنبيهات"),
        ("ingestion.pipeline_interval_sec", SettingValueType.INT.value, 15, "ingestion", "فترة دورة معالجة السجلات"),
        ("ingestion.bind_address", SettingValueType.STRING.value, "0.0.0.0", "ingestion", "عنوان ربط مستقبلات السجلات"),
        ("ingestion.allowed_subnets", SettingValueType.STRING.value, "192.168.200.0/23", "ingestion", "نطاق الشبكة المحلية المسموح"),
        ("ingestion.vmware_subnet", SettingValueType.STRING.value, "192.168.20.0/24", "ingestion", "نطاق شبكة الأجهزة الافتراضية"),
        ("ingestion.api_base_url", SettingValueType.STRING.value, "http://127.0.0.1:8000/api/v1", "ingestion", "عنوان API المركزي لجمع السجلات"),
        ("ingestion.udp_port", SettingValueType.INT.value, 514, "ingestion", "منفذ Syslog UDP"),
        ("ingestion.tcp_port", SettingValueType.INT.value, 601, "ingestion", "منفذ Syslog TCP"),
        ("ingestion.tls_port", SettingValueType.INT.value, 6514, "ingestion", "منفذ Syslog TLS"),
        ("ingestion.wazuh_agent_port", SettingValueType.INT.value, 1514, "ingestion", "منفذ وكيل Wazuh"),
        ("ingestion.api_port", SettingValueType.INT.value, 8000, "ingestion", "منفذ API الدفع"),
        ("handoff.batch_size", SettingValueType.INT.value, 200, "handoff", "حجم دفعة التسليم"),
        ("handoff.retry_base_sec", SettingValueType.INT.value, 1, "handoff", "مدة إعادة المحاولة الابتدائية"),
        ("handoff.target_url_project_1", SettingValueType.STRING.value, "", "handoff", "عنوان Webhook للمشروع 1"),
        ("handoff.target_url_project_2", SettingValueType.STRING.value, "", "handoff", "عنوان Webhook للمشروع 2"),
        ("handoff.target_url_project_3", SettingValueType.STRING.value, "", "handoff", "عنوان Webhook للمشروع 3"),
        ("retention.raw_days", SettingValueType.INT.value, 365, "retention", "احتفاظ السجل الخام بالأيام"),
        ("retention.events_days", SettingValueType.INT.value, 365, "retention", "احتفاظ الأحداث الموحّدة بالأيام"),
        ("auth.max_failed_attempts", SettingValueType.INT.value, 5, "security", "محاولات الدخول قبل القفل"),
        ("auth.lockout_minutes", SettingValueType.INT.value, 15, "security", "مدة قفل الحساب بالدقائق"),
        ("auth.password_min_classes", SettingValueType.INT.value, 3, "security", "عدد فئات تعقيد كلمة السر"),
    ]
    for key, value_type, value, category, description in defaults:
        exists = await session.execute(select(SystemSetting.key).where(SystemSetting.key == key))
        if exists.scalar_one_or_none() is None:
            session.add(SystemSetting(
                key=key,
                value_type=value_type,
                value=value,
                category=category,
                description=description,
                is_editable=True,
            ))

    integrations = [
        (
            "project2_webhook",
            "Project 2 Threat Intelligence",
            IntegrationKind.WEBHOOK,
            {"channel": "webhook", "target_url": None},
            "PROJECT2_WEBHOOK_SECRET",
        ),
        (
            "project3_webhook",
            "Project 3 Incident Response",
            IntegrationKind.WEBHOOK,
            {"channel": "webhook", "target_url": None},
            "PROJECT3_WEBHOOK_SECRET",
        ),
    ]
    for code, name, kind, config, secret_ref in integrations:
        exists = await session.execute(select(Integration.id).where(Integration.code == code))
        if exists.scalar_one_or_none() is None:
            session.add(Integration(
                code=code,
                name=name,
                kind=kind,
                config=config,
                secret_ref=secret_ref,
                is_enabled=False,
                status=DependencyStatus.NOT_CONFIGURED,
            ))


_HANDOFF_DEFAULTS: tuple[tuple[str, str, str, str], ...] = (
    ("project_1-events", "project_1", HandoffResource.EVENTS.value, HandoffFormat.FULL.value),
    ("project_1-alerts", "project_1", HandoffResource.ALERTS.value, HandoffFormat.FULL.value),
    ("project_2-events", "project_2", HandoffResource.EVENTS.value, HandoffFormat.P2.value),
    ("project_2-alerts", "project_2", HandoffResource.ALERTS.value, HandoffFormat.FULL.value),
    ("project_3-events", "project_3", HandoffResource.EVENTS.value, HandoffFormat.P3.value),
    ("project_3-alerts", "project_3", HandoffResource.ALERTS.value, HandoffFormat.FULL.value),
    ("project_3-raw", "project_3", HandoffResource.RAW_EVENTS.value, HandoffFormat.FULL.value),
)


async def _seed_handoff_subscriptions(session: AsyncSession) -> None:
    """Ensure the three projects have independent event/alert/raw streams.

    The subscription rows are structural (which consumer gets which dataset),
    so they are safe to seed. Cursors, delivery health, and filters are left
    to the operators and are never reset here.
    """
    existing = set(
        (
            await session.execute(select(HandoffSubscription.name))
        ).scalars().all()
    )
    created = 0
    for name, consumer, resource, format_name in _HANDOFF_DEFAULTS:
        if name in existing:
            continue
        session.add(
            HandoffSubscription(
                name=name,
                consumer=consumer,
                resource=resource,
                channel=HandoffChannel.PULL_NDJSON,
                filters={},
                format=format_name,
                secret_hash=hashlib.sha256(secrets.token_bytes(32)).hexdigest(),
                is_active=True,
            )
        )
        created += 1
    if created:
        await session.flush()
        logger.info("handoff_subscriptions_seeded", created=created)


async def seed_system_metadata(session: AsyncSession) -> SeedReport:
    """يبذر كل البيانات الوصفية النظامية في معاملة واحدة.

    معاملة واحدة لا خمس: تكرار المفاتيح المركّبة (`role_permissions`،
    `role_data_scopes`) يعني أن نصف بذر يُنتج قاعدة بيانات تبدو مكتملة
    وتُفشل الدخول. الإيداع الواحد يجعل «بذر ناجح» و«بذر لم يحدث» الحالتين
    الوحيدتين — ولا حالة ثالثة بينهما.

    دالة الاستدعاء هي المسؤولة عن `commit` — لا تُودِع هنا، حتى يستطيع
    الاختبار التراجع عنها كما يشاء.
    """
    _assert_no_privilege_escalation()

    report = SeedReport()
    permission_ids = await _seed_permissions(session, report)
    role_ids = await _seed_roles(session, report)
    await _seed_role_permissions(session, report, permission_ids, role_ids)
    system_group_id = await _seed_system_group(session, report)
    await _seed_data_scopes(session, report, role_ids, system_group_id)
    await _seed_runtime_settings(session)
    await _seed_handoff_subscriptions(session)

    logger.info(
        "system_metadata_seeded",
        permissions_created=report.permissions_created,
        roles_created=report.roles_created,
        role_permissions_created=report.role_permissions_created,
        role_permissions_removed=report.role_permissions_removed,
        data_scopes_created=report.data_scopes_created,
        is_noop=report.is_noop,
    )
    return report
