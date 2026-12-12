"""اختبارات حلّ الصلاحيات ونطاق البيانات — بلا قاعدة بيانات.

━━━ الفكرة التي يحرسها هذا الملف ━━━

`Principal` هو الكائن الذي يُترجم إليه «من أنت» في كل طلب. وكل عطل فيه **لا
يُنتج خطأً** — يُنتج صلاحية زائدة أو ناقصة:

    `frozenset()` تُقرأ كـ«بلا قيد»   ← كل محلّل يرى كل الأصول
    سقف الخطورة يُدمج بـ`min` لا `max` ← دور مقيَّد يُقيّد دوراً مفتوحاً
    الكائن قابل للتعديل               ← صلاحيات تُوسَّع في منتصف الطلب

ولا واحدة من هذه تظهر في أي تشغيل عادي: كلها تعمل بلا استثناء، ويظهر
أثرها في المناقشة أو في أول مراجعة أمنية.
"""

from __future__ import annotations

import uuid
from dataclasses import FrozenInstanceError

import pytest

from app.core.constants import ActorType, AlertSeverity, Permission
from app.core.dependencies import (
    Principal,
    _combine_severity_ceiling,
    require_permission,
)
from app.core.exceptions import PermissionDeniedError

_USER_ID = uuid.UUID("01900000-0000-7000-8000-0000000000aa")
_GROUP_ID = uuid.UUID("01900000-0000-7000-8000-0000000000bb")
_OTHER_GROUP_ID = uuid.UUID("01900000-0000-7000-8000-0000000000cc")


def _principal(
    *permissions: Permission | str,
    roles: tuple[str, ...] = ("SOC_Analyst_L1",),
    severity_max: str | None = None,
    scopes: frozenset[uuid.UUID] | None = None,
) -> Principal:
    return Principal(
        user_id=_USER_ID,
        username="ahmed",
        email="ahmed@example.test",
        full_name="أحمد",
        roles=roles,
        permissions=frozenset(str(p) for p in permissions),
        severity_max=severity_max,
        data_scope_group_ids=scopes,
    )


# ═══════════════════════════════════════════════════════════════════
# الصلاحيات
# ═══════════════════════════════════════════════════════════════════
def test_has_accepts_both_enum_members_and_raw_codes() -> None:
    """★ الصلاحية تُكتب في الكود بالقيمة والاسم معاً — والاثنان يجب أن يعملا.

    `Permission.EVENTS_READ` و`"events:read"` قيمة واحدة، لكن قبول أحدهما
    فقط يجعل موضعاً يستخدم الصيغة الخطأ يفشل **بصمت**: `has()` تُعيد `False`
    فيُرفض مستخدم يملك الصلاحية فعلاً، ويبدو السبب في الصلاحيات لا في الصيغة.
    """
    principal = _principal(Permission.EVENTS_READ)

    assert principal.has(Permission.EVENTS_READ)
    assert principal.has("events:read")
    assert not principal.has("events:export")


def test_has_all_requires_every_permission() -> None:
    principal = _principal(Permission.EVENTS_READ, Permission.EVENTS_EXPORT)

    assert principal.has_all("events:read", "events:export")
    assert not principal.has_all("events:read", "alerts:write")


def test_has_any_requires_a_single_one() -> None:
    principal = _principal(Permission.AUDIT_READ)

    assert principal.has_any("audit:read", "system:admin")
    assert not principal.has_any("users:admin", "system:admin")


def test_missing_lists_only_the_absent_permissions() -> None:
    """★ القائمة الناقصة هي ما يُسمّى في 403 — وذكر صلاحية يملكها المستخدم
    خطأ يُضلّله عن سبب الرفض الحقيقي."""
    principal = _principal(Permission.EVENTS_READ)

    assert principal.missing("events:read", "alerts:write", "users:admin") == [
        "alerts:write",
        "users:admin",
    ]


def test_a_principal_with_no_roles_can_do_nothing() -> None:
    """★ مستخدم بلا أدوار: لا صلاحيات ولا نطاق — لا «افتراض مفتوح».

    وهذا مسار حقيقي لا نظري: حساب أُنشئ ثم لم يُمنح دوراً بعد. اعتبار الغياب
    «بلا قيد» كان يمنحه رؤية كل الأصول بلا أن يظهر خطأ في أي سجل.
    """
    principal = _principal(roles=(), scopes=frozenset())

    assert principal.permissions == frozenset()
    assert not principal.has("dashboard:read")
    assert principal.data_scope_group_ids == frozenset()
    assert not principal.is_unrestricted
    assert not principal.can_see_group(_GROUP_ID)


def test_principal_is_immutable() -> None:
    """★ غير قابل للتعديل: منع توسيع الصلاحيات في منتصف الطلب.

    لو كان قابلاً للتعديل، لأمكن لوحدة أن تضيف صلاحية إلى الفاعل قبل نداء
    الخدمة — ولا يظهر ذلك في سجل التدقيق، لأن التدقيق يقرأ الحالة النهائية
    لا لحظة القرار.
    """
    principal = _principal(Permission.EVENTS_READ)

    with pytest.raises(FrozenInstanceError):
        principal.permissions = frozenset({"system:admin"})  # type: ignore[misc]


# ═══════════════════════════════════════════════════════════════════
# نطاق البيانات — قاعدة الفشل المُغلق
# ═══════════════════════════════════════════════════════════════════
def test_none_scope_means_unrestricted() -> None:
    """`None` = مفتوح صراحةً بـ`grp-all` — لا «لا يرى شيئاً»."""
    principal = _principal(scopes=None)

    assert principal.is_unrestricted
    assert principal.can_see_group(_GROUP_ID)
    assert principal.can_see_group(_OTHER_GROUP_ID)


def test_an_empty_scope_sees_nothing() -> None:
    """★★ الفرق بين `None` و`frozenset()` هو كل قاعدة الفشل المُغلق.

    عكس دلالة أحدهما يقلب النظام: `None`⇐محجوب يحجب `SuperAdmin` عن كل شيء،
    و`∅`⇐مفتوح يمنح كل محلّل رؤية كل الأصول. والعطلان صامتان تماماً — لا
    استثناء ولا سطر سجل.
    """
    restricted = _principal(scopes=frozenset())

    assert not restricted.is_unrestricted
    assert not restricted.can_see_group(_GROUP_ID)


def test_a_restricted_scope_sees_only_its_groups() -> None:
    principal = _principal(scopes=frozenset({_GROUP_ID}))

    assert principal.can_see_group(_GROUP_ID)
    assert not principal.can_see_group(_OTHER_GROUP_ID)


# ═══════════════════════════════════════════════════════════════════
# سقف الخطورة
# ═══════════════════════════════════════════════════════════════════
@pytest.mark.parametrize(
    ("ceiling", "allowed", "denied"),
    [
        ("low", AlertSeverity.INFO, AlertSeverity.MEDIUM),
        ("medium", AlertSeverity.MEDIUM, AlertSeverity.HIGH),
        ("high", AlertSeverity.HIGH, AlertSeverity.CRITICAL),
    ],
)
def test_severity_ceiling_is_inclusive(
    ceiling: str, allowed: AlertSeverity, denied: AlertSeverity
) -> None:
    """السقف **شامل**: دور سقفه `medium` يرى `medium` ويرفض `high`.

    والخطأ بإزاحة واحدة (`<` بدل `<=`) يمنع المحلّل من رؤية أعلى خطورة
    **يُسمح له بها** — فيبدو النظام «لا يُنتج تنبيهات خطيرة» وهي موجودة.
    """
    principal = _principal(severity_max=ceiling)

    assert principal.allows_severity(allowed)
    assert not principal.allows_severity(denied)


def test_no_ceiling_allows_everything() -> None:
    principal = _principal(severity_max=None)

    assert principal.allows_severity(AlertSeverity.CRITICAL)


def test_an_unknown_ceiling_value_fails_open_not_closed() -> None:
    """قيمة سقف غير معروفة تُمرَّر — قرار مقصود لا سهو.

    مصدرها الوحيد عمود `roles.severity_max` المقيَّد بـ`CHECK`، فقيمة غريبة
    تعني انحرافاً في المخطط لا مدخلاً من مستخدم. وإغلاق الباب هنا كان يحوّل
    انحرافاً في البيانات إلى «لا أحد يرى شيئاً» بلا سبب ظاهر.
    """
    assert _principal(severity_max="unknown-value").allows_severity(AlertSeverity.CRITICAL)


def test_the_widest_ceiling_wins_among_roles() -> None:
    """دور مقيَّد + دور أوسع = الأوسع. وإلا صار منح دور أوسع بلا أثر."""
    roles = [(_USER_ID, "SOC_Analyst_L1", "low"), (_USER_ID, "SOC_Analyst_L2", "high")]

    assert _combine_severity_ceiling(roles) == "high"


def test_an_uncapped_role_removes_the_ceiling_entirely() -> None:
    """★ دور واحد بلا سقف يُلغي السقف كله — لأنه مُنح صراحةً.

    البديل (إبقاء الأضيق) يجعل منح دور غير مقيَّد بلا أثر عملي: المستخدم
    يظل محجوباً عن الخطورة العالية رغم أن دوراً كاملاً مُنح له للتو.
    """
    roles = [(_USER_ID, "SOC_Analyst_L1", "low"), (_USER_ID, "SuperAdmin", None)]

    assert _combine_severity_ceiling(roles) is None


def test_no_roles_means_no_ceiling_but_no_permissions_either() -> None:
    """بلا أدوار: السقف `None` — وهذا لا يفتح شيئاً لأن الصلاحيات فارغة.

    التمييز مهم: `severity_max = None` تعني «بلا سقف» لا «بلا وصول». الحاجز
    الفعلي للمستخدم بلا أدوار هو الصلاحيات والنطاق، لا سقف الخطورة.
    """
    assert _combine_severity_ceiling([]) is None


# ═══════════════════════════════════════════════════════════════════
# حارس الصلاحية
# ═══════════════════════════════════════════════════════════════════
async def test_the_guard_passes_a_principal_that_holds_the_permission() -> None:
    guard = require_permission(Permission.ASSETS_READ)
    principal = _principal(Permission.ASSETS_READ)

    assert await guard(principal) is principal


async def test_the_guard_rejects_and_names_the_missing_permission() -> None:
    """★ رسالة 403 تسمّي الصلاحية — تحويل «مشكلة صلاحية» إلى «تذكرة دعم» عكسه."""
    guard = require_permission(Permission.USERS_ADMIN)

    with pytest.raises(PermissionDeniedError) as exc:
        await guard(_principal(Permission.EVENTS_READ))

    assert exc.value.status_code == 403
    assert "users:admin" in (exc.value.detail or "")
    assert exc.value.extra["missing_permissions"] == ["users:admin"]


async def test_the_guard_requires_all_permissions_by_default() -> None:
    guard = require_permission(Permission.EVENTS_READ, Permission.EVENTS_EXPORT)
    principal = _principal(Permission.EVENTS_READ)

    with pytest.raises(PermissionDeniedError):
        await guard(principal)


async def test_any_of_passes_when_one_permission_is_held() -> None:
    """★ «إحدى هاتين» — للحالات المزدوجة مثل «`audit:read` أو `system:admin`».

    والاختبار يثبّت الحدّين: واحدة تكفي، ولا شيء يُرفض. فلو صارت `any_of`
    تعني AND لَمُنع مشرف النظام من قراءة التدقيق وهو يملك `system:admin`.
    """
    guard = require_permission("audit:read", "system:admin", any_of=True)

    assert await guard(_principal("system:admin")) is not None
    assert await guard(_principal("audit:read")) is not None

    with pytest.raises(PermissionDeniedError):
        await guard(_principal("events:read"))


async def test_the_guard_reports_every_missing_permission_in_extra() -> None:
    """`detail` تذكر الأولى للمستخدم، و`extra` تحمل الكل للمحقق."""
    guard = require_permission("events:read", "alerts:write")

    with pytest.raises(PermissionDeniedError) as exc:
        await guard(_principal())

    assert exc.value.extra["required_permissions"] == ["events:read", "alerts:write"]
    assert exc.value.extra["missing_permissions"] == ["events:read", "alerts:write"]


def test_the_guard_carries_an_introspectable_marker() -> None:
    """★★ العَلَم الذي يقرأه اختبار مصفوفة RBAC.

    بغير هذا الوسم يستحيل على الآلة أن تعرف أي نقطة نهاية تحرس أي صلاحية،
    فيصير التأكد من تغطية كل المسارات مراجعةً بشرية. والوسم يحوّل «هل نسينا
    حارساً؟» إلى سؤال يجيبه `pytest`.
    """
    guard = require_permission(Permission.QUALITY_REPROCESS)

    assert getattr(guard, "required_permissions") == ("quality:reprocess",)
    assert getattr(guard, "any_of") is False


def test_any_of_marker_is_recorded_too() -> None:
    guard = require_permission("audit:read", "system:admin", any_of=True)

    assert getattr(guard, "any_of") is True
    assert getattr(guard, "required_permissions") == ("audit:read", "system:admin")


def test_a_principal_is_structurally_compatible_with_the_audit_protocol() -> None:
    """★ `Principal` يصلح لـ`record_audit(actor=...)` بلا استيراد متبادل.

    العلاقة بنيوية لا وراثية، والاختبار يثبّتها: لو أُعيد تسمية أحد الحقول
    الثلاثة، لانكسر التدقيق في كل نقطة نهاية **وقت التشغيل** — لا هنا.
    """
    principal = _principal()

    assert isinstance(principal.user_id, uuid.UUID)
    assert principal.api_key_id is None
    assert principal.actor_type == ActorType.USER
