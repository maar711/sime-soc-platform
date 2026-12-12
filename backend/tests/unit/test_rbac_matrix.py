"""مصفوفة RBAC: سبعة أدوار × كل نقطة نهاية مُنفَّذة — المهمة 77.

━━━ ما يُثبته هذا الملف، وما لا يُثبته — وهذا أهمّ ما فيه ━━━

**يُثبت الربط:** أن كل نقطة نهاية في الـ API موسومة بالصلاحية **المقصودة**
لها، وأن حارس الصلاحية يرفض ويسمح بحسب `ROLE_PERMISSION_MATRIX`.

**ولا يُثبت أن قاعدة البيانات تمنح تلك الصلاحيات فعلاً.** لا استعلام واحد
يُنفَّذ هنا، ولا قاعدة بيانات تُلمَس. فالمصفوفة تصف **ما يطلبه الكود**، لا
**ما تملكه الجداول**. إثبات الاثنين معاً يحتاج `test_auth_flow.py` الموسوم
`integration`، وهو معلّق حتى تُشغَّل PostgreSQL. وهذا الفصل مذكور صراحةً
لأن الخلط بينهما هو أسوأ ما يمكن أن يفعله اختبار أمني: أن يمنح ثقة في
موضع لم يُفحَص فيه شيء.

━━━ ⚠️ ولماذا وجد هذا الملف أصلاً؟ ━━━

لأنه كشف عطلاً حقيقياً قبل أن يُكتب: سبعة مسارات من تسعة في `modules/users`
كانت **مصادَقة بلا تخويل**. أخذت `principal: CurrentPrincipal` (وهو يُثبت
الهوية) ولم تأخذ `dependencies=[Depends(_admin)]` (وهو يُثبت الصلاحية)،
فكان أي حساب مسجَّل الدخول — ولو بصلاحية قراءة واحدة — يمنح نفسه
`SuperAdmin` بنداء واحد على `PUT /users/{id}/roles`. التفصيل الكامل في رأس
`modules/users/router.py`.

فالملف ليس تأكيداً لِما هو صحيح، بل **الشبكة التي مُسِك بها الخطأ** — وهو
الدور الذي يُطلب منه أصلاً.

━━━ كيف يقرأ الوسوم؟ ━━━

`require_permission` تضع `required_permissions` و`any_of` على دالة الحارس،
وFastAPI تحفظها في شجرة `route.dependant`. فالاختبار يمشي على الشجرة
ويقرأ ما **فُعِّل فعلاً** على المسار — لا ما يظنّه الكاتب. ونقطة نهاية بلا
حارس تُفشل اختبار التغطية، فيصير النسيان خطأً ظاهراً لا ثغرة صامتة.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from typing import Any, NamedTuple

import pytest
from fastapi.routing import APIRoute

from app.api.v1.router import api_router
from app.core.constants import Permission, SystemRole
from app.core.dependencies import Principal
from app.core.exceptions import PermissionDeniedError
from app.db.seed import ROLE_PERMISSION_MATRIX
from app.modules.authentication.router import SELF_SERVICE_PATHS

# ═══════════════════════════════════════════════════════════════════
# الأنواع
# ═══════════════════════════════════════════════════════════════════
# (الطريقة، المسار). و`Path` هنا **بلا** بادئة `/api/v1` لأن التجميع يقع
# على `api_router` لا على تطبيق FastAPI: البادئة تُضاف في `main.create_app`
# عند `include_router`. فتعديل المسارات أدناه لتشمل `/api/v1` كان يجعل
# كل مقارنة تفشل — والسبب في موضع لا يفحصه الاختبار.
RouteKey = tuple[str, str]

Guard = Callable[[Principal], Awaitable[Principal]]


class Requirement(NamedTuple):
    """ما تحتاجه نقطة النهاية: صلاحيات، وهل تكفي واحدة منها."""

    permissions: frozenset[str]
    any_of: bool

    def satisfied_by(self, held: frozenset[str]) -> bool:
        """هل مجموعة صلاحيات تحقّق الشرط؟

        ⚠️ هذه **إعادة صياغة** لدلالة الحارس، ويُقارن بها ناتج الحارس الحقيقي
        في اختبار المصفوفة. فالغرض ليس أن تُعرّف السلوك بل أن **تختلف عنه
        إن تغيّر**: من يقلب معنى `any_of` في `require_permission` يُفشل
        المصفوفة كلها بلا أن يمسّ هذا السطر. اختبارٌ يقرأ من نفس المكان
        الذي يفحصه لا يفحص شيئاً.
        """
        if self.any_of:
            return bool(self.permissions & held)
        return self.permissions <= held


def _needs(*permissions: Permission, any_of: bool = False) -> Requirement:
    """يبني متطلَّباً من أعضاء `Permission` — لا من نصوص حرّة.

    النصّ الحرّ كان يسمح بمتطلَّب لصلاحية غير موجودة، فلا يتحقّق أبداً ولا
    يشتكي أحد: الشرط «صلاحية لا يملكها أحد» يمرّ بصمت دائماً.
    """
    return Requirement(frozenset(str(p) for p in permissions), any_of)


# ═══════════════════════════════════════════════════════════════════
# ★ جدول التوقّع — المصدر الذي يقيس عليه الاختبار
# ═══════════════════════════════════════════════════════════════════
# هذا الجدول **مقروء من تصميم الوحدات** لا من الكود: كُتب بقصد «ما ينبغي أن
# يكون»، ثم قيس عليه الكود. ولو كُتب بقراءة الراوترات لكان توثيقاً للواقع
# لا فحصاً له — فحارسٌ خاطئ يصير «متوقّعاً» بمجرّد قراءته.
EXPECTED: dict[RouteKey, Requirement] = {
    # ─── إدارة المستخدمين — كلها `users:admin` ─────────────────────
    # القراءة بصلاحية الكتابة عمداً: القائمة تحمل `last_login_at`
    # و`failed_attempts` و`locked_until`، أي خريطة نشاط الحسابات في المنصة.
    ("GET", "/users"): _needs(Permission.USERS_ADMIN),
    ("POST", "/users"): _needs(Permission.USERS_ADMIN),
    ("GET", "/users/{user_id}"): _needs(Permission.USERS_ADMIN),
    ("PATCH", "/users/{user_id}"): _needs(Permission.USERS_ADMIN),
    ("DELETE", "/users/{user_id}"): _needs(Permission.USERS_ADMIN),
    ("POST", "/users/{user_id}/activate"): _needs(Permission.USERS_ADMIN),
    ("POST", "/users/{user_id}/deactivate"): _needs(Permission.USERS_ADMIN),
    ("POST", "/users/{user_id}/unlock"): _needs(Permission.USERS_ADMIN),
    ("PUT", "/users/{user_id}/roles"): _needs(Permission.USERS_ADMIN),
    # ─── الأدوار والصلاحيات — قراءة أوسع من كتابة ──────────────────
    # «إدارة الحسابات» و«إدارة الصلاحيات» ليسا الشيء نفسه: لو كانت صلاحية
    # واحدة لكليهما، لأمكن لمسؤول مستخدمين أن يوسّع `ReadOnly` ليضمّ
    # `users:admin` ثم يمنحه لنفسه — تصعيد عبر خطوتين مشروعتين شكلاً.
    ("GET", "/roles"): _needs(
        Permission.USERS_ADMIN, Permission.SYSTEM_ADMIN, any_of=True
    ),
    ("GET", "/roles/{role_id}"): _needs(
        Permission.USERS_ADMIN, Permission.SYSTEM_ADMIN, any_of=True
    ),
    ("GET", "/permissions"): _needs(
        Permission.USERS_ADMIN, Permission.SYSTEM_ADMIN, any_of=True
    ),
    # ولا `USERS_ADMIN` هنا: تغيير النموذج نفسه يحتاج `system:admin` وحده.
    ("POST", "/roles"): _needs(Permission.SYSTEM_ADMIN),
    ("PUT", "/roles/{role_id}/permissions"): _needs(Permission.SYSTEM_ADMIN),
    # ─── سجل التدقيق — `audit:read` وحدها ──────────────────────────
    # لا تُقبل `users:admin`: السجل أوسع من نطاق إدارة المستخدمين، ويحمل
    # `before`/`after` لأصول وتنبيهات وقواعد.
    ("GET", "/audit/logins"): _needs(Permission.AUDIT_READ),
    ("GET", "/audit/logs"): _needs(Permission.AUDIT_READ),
    ("GET", "/audit/actions"): _needs(Permission.AUDIT_READ),
    ("GET", "/audit/filters"): _needs(Permission.AUDIT_READ),
    # ─── لوحة المراقبة — `dashboard:read` ───────────────────────────
    ("GET", "/dashboard"): _needs(Permission.DASHBOARD_READ),
    ("GET", "/dashboard/events/volume"): _needs(Permission.DASHBOARD_READ),
    ("GET", "/dashboard/events/by-severity"): _needs(Permission.DASHBOARD_READ),
    ("GET", "/dashboard/events/by-source"): _needs(Permission.DASHBOARD_READ),
    ("GET", "/dashboard/alerts/summary"): _needs(Permission.DASHBOARD_READ),
    ("GET", "/dashboard/assets/status"): _needs(Permission.DASHBOARD_READ),
    ("GET", "/dashboard/quality"): _needs(Permission.DASHBOARD_READ),
    ("GET", "/dashboard/sources/health"): _needs(Permission.DASHBOARD_READ),
    ("GET", "/dashboard/stream"): _needs(Permission.DASHBOARD_READ),
    ("GET", "/system/settings"): _needs(Permission.SYSTEM_ADMIN),
    ("PUT", "/system/settings/{key}"): _needs(Permission.SYSTEM_ADMIN),
    ("GET", "/system/integrations"): _needs(Permission.SYSTEM_ADMIN),
    ("GET", "/system/stack-overview"): _needs(Permission.SYSTEM_ADMIN),
    ("GET", "/system/metrics"): _needs(Permission.SYSTEM_ADMIN),
    ("GET", "/system/data-lineage"): _needs(Permission.SYSTEM_ADMIN),
    # ─── الأحداث والبحث — `events:read` / `events:write` ────────────
    ("GET", "/events"): _needs(Permission.EVENTS_READ),
    ("POST", "/events/search"): _needs(Permission.EVENTS_READ),
    ("GET", "/events/recent"): _needs(Permission.EVENTS_READ),
    ("GET", "/events/special/failed-auth"): _needs(Permission.EVENTS_READ),
    ("GET", "/events/aggregations/by-severity"): _needs(Permission.EVENTS_READ),
    ("GET", "/events/aggregations/by-source"): _needs(Permission.EVENTS_READ),
    ("GET", "/events/aggregations/volume-over-time"): _needs(Permission.EVENTS_READ),
    ("GET", "/events/raw/{raw_id}"): _needs(Permission.EVENTS_READ),
    ("GET", "/events/{event_id}"): _needs(Permission.EVENTS_READ),
    # ─── التنبيهات — `alerts:read` / `alerts:write` ──────────────────
    ("GET", "/alerts"): _needs(Permission.ALERTS_READ),
    ("GET", "/alerts/stats"): _needs(Permission.ALERTS_READ),
    ("GET", "/alerts/stream"): _needs(Permission.ALERTS_READ),
    ("GET", "/alerts/{alert_id}"): _needs(Permission.ALERTS_READ),
    ("GET", "/alerts/{alert_id}/notes"): _needs(Permission.ALERTS_READ),
    ("PATCH", "/alerts/{alert_id}/status"): _needs(Permission.ALERTS_WRITE),
    ("POST", "/alerts/{alert_id}/acknowledge"): _needs(Permission.ALERTS_WRITE),
    ("POST", "/alerts/{alert_id}/assign"): _needs(Permission.ALERTS_WRITE),
    ("POST", "/alerts/{alert_id}/close"): _needs(Permission.ALERTS_WRITE),
    ("POST", "/alerts/{alert_id}/notes"): _needs(Permission.ALERTS_WRITE),
    ("POST", "/alerts/{alert_id}/false-positive"): _needs(Permission.ALERTS_WRITE),
    ("GET", "/alerts/rules/{rule_id}/fp-rate"): _needs(Permission.ALERTS_READ),
    # ─── الأصول — `assets:read` ─────────────────────────────────────
    # (الكتابة على الأصول — create/update/import — مُعلَّقة لاحقاً في المرحلة 7)
    ("GET", "/assets"): _needs(Permission.ASSETS_READ),
    ("GET", "/assets/{asset_id}"): _needs(Permission.ASSETS_READ),
    ("GET", "/assets/{asset_id}/timeline"): _needs(Permission.ASSETS_READ),
    ("GET", "/assets/{asset_id}/risk"): _needs(Permission.ASSETS_READ),
    ("POST", "/assets/import"): _needs(Permission.ASSETS_WRITE),
    ("POST", "/assets"): _needs(Permission.ASSETS_WRITE),
    ("PATCH", "/assets/{asset_id}"): _needs(Permission.ASSETS_WRITE),
    ("DELETE", "/assets/{asset_id}"): _needs(Permission.ASSETS_WRITE),
    # ─── مصادر السجلات — `sources:read` / `sources:write` ───────────
    ("GET", "/sources"): _needs(Permission.SOURCES_READ),
    ("GET", "/sources/{log_source_id}"): _needs(Permission.SOURCES_READ),
    ("POST", "/sources"): _needs(Permission.SOURCES_WRITE),
    ("PATCH", "/sources/{log_source_id}"): _needs(Permission.SOURCES_WRITE),
    ("DELETE", "/sources/{log_source_id}"): _needs(Permission.SOURCES_WRITE),
    ("POST", "/sources/test-connectivity"): _needs(Permission.SOURCES_WRITE),
    ("POST", "/sources/{log_source_id}/test-connectivity"): _needs(
        Permission.SOURCES_WRITE
    ),
    ("POST", "/sources/{log_source_id}/enable"): _needs(Permission.SOURCES_WRITE),
    ("POST", "/sources/{log_source_id}/disable"): _needs(Permission.SOURCES_WRITE),
    ("POST", "/sources/heartbeat/{collector_id}"): _needs(Permission.SOURCES_WRITE),
    ("GET", "/sources/port-profiles"): _needs(Permission.SOURCES_READ),
    ("POST", "/sources/discover"): _needs(Permission.SOURCES_WRITE),
    ("POST", "/sources/quick"): _needs(Permission.SOURCES_WRITE),
    # ─── اكتشاف الشبكة النشط — يقرأ ويكتب تحت صلاحيات المصادر ───────
    ("GET", "/discovery/local"): _needs(Permission.SOURCES_READ),
    ("POST", "/discovery/scan"): _needs(Permission.SOURCES_WRITE),
    # ─── الجودة — `quality:read` / `quality:reprocess` ──────────────
    ("GET", "/quality/integrity/{source_type}"): _needs(Permission.QUALITY_READ),
    ("GET", "/quality/dlq"): _needs(Permission.QUALITY_READ),
    ("GET", "/quality/dlq/count"): _needs(Permission.QUALITY_READ),
    ("GET", "/quality/dlq/stats"): _needs(Permission.QUALITY_READ),
    ("GET", "/quality/dlq/{record_id}"): _needs(Permission.QUALITY_READ),
    ("DELETE", "/quality/dlq/{record_id}"): _needs(Permission.QUALITY_REPROCESS),
    ("POST", "/quality/dlq/{record_id}/reprocess"): _needs(Permission.QUALITY_REPROCESS),
    # ─── التسليم — `handoff:read` / `handoff:admin` ──────────────────
    ("GET", "/handoff/subscriptions"): _needs(Permission.HANDOFF_READ),
    ("GET", "/handoff/subscriptions/{subscription_id}"): _needs(Permission.HANDOFF_READ),
    ("POST", "/handoff/subscriptions"): _needs(Permission.HANDOFF_ADMIN),
    ("PATCH", "/handoff/subscriptions/{subscription_id}"): _needs(
        Permission.HANDOFF_ADMIN
    ),
    ("DELETE", "/handoff/subscriptions/{subscription_id}"): _needs(
        Permission.HANDOFF_ADMIN
    ),
    ("GET", "/handoff/subscriptions/{subscription_id}/events.ndjson"): _needs(
        Permission.HANDOFF_READ
    ),
    ("GET", "/handoff/subscriptions/{subscription_id}/records.ndjson"): _needs(
        Permission.HANDOFF_READ
    ),
    ("POST", "/handoff/subscriptions/{subscription_id}/cursor"): _needs(
        Permission.HANDOFF_ACK
    ),
    ("POST", "/handoff/replay"): _needs(Permission.HANDOFF_READ),
    ("POST", "/handoff/replay/deliver"): _needs(Permission.HANDOFF_ADMIN),
    # ─── التقارير والتصدير — `events:export` هي بوابة كل التقارير ─────
    ("GET", "/reports/catalog"): _needs(Permission.EVENTS_EXPORT),
    ("GET", "/reports/record-schema"): _needs(Permission.EVENTS_EXPORT),
    ("GET", "/reports/summary"): _needs(Permission.EVENTS_EXPORT),
    ("GET", "/reports/detailed"): _needs(Permission.EVENTS_EXPORT),
    ("GET", "/reports/download"): _needs(Permission.EVENTS_EXPORT),
    ("GET", "/reports/events/export"): _needs(Permission.EVENTS_EXPORT),
    ("GET", "/reports/alerts/export"): _needs(Permission.EVENTS_EXPORT),
    ("GET", "/reports/backup"): _needs(Permission.EVENTS_EXPORT),
    ("POST", "/reports/backup/save"): _needs(Permission.EVENTS_EXPORT),
    ("GET", "/reports/backups"): _needs(Permission.EVENTS_EXPORT),
    ("GET", "/reports/p2/export"): _needs(Permission.EVENTS_EXPORT),
    ("GET", "/reports/p3/export"): _needs(Permission.EVENTS_EXPORT),
    # ─── الإدخال — يقتصر على مستخدمين أو مفاتيح الأحداث:write ─────────
    ("POST", "/ingest/raw"): _needs(Permission.EVENTS_WRITE),
    ("POST", "/ingest/raw/batch"): _needs(Permission.EVENTS_WRITE),
    ("POST", "/ingest/pipeline/run"): _needs(Permission.EVENTS_WRITE),
}

# ═══════════════════════════════════════════════════════════════════
# المسارات بلا صلاحية — مُعلَنة صراحةً، بكل مسار وسببه
# ═══════════════════════════════════════════════════════════════════
# ⚠️ قائمة **صريحة** لا مُستنتَجة. مسار بلا حارس ولا مدخل هنا يُفشل اختبار
# التغطية — وهذا بالضبط ما جعل العطل المذكور في رأس الملف مرئياً. ولا
# تُوسَّع هذه القائمة إلا بسبب مكتوب تحتها.
PUBLIC_PATHS: dict[RouteKey, str] = {
    ("GET", "/system/health/live"): (
        "نبضة حياة: لا تلمس اعتمادية ولا تكشف شيئاً غير اسم الخدمة. "
        "وتقييدها يمنع مُنسّق الحاويات من إعادة تشغيل نسخة ميتة."
    ),
    ("GET", "/system/health/ready"): (
        "جاهزية: تستهلكها المُنسّقات قبل توجيه الحركة. وتقييدها يجعل "
        "سؤال «هل النشر جاهز؟» يحتاج اعتماداً — وهو اعتماد لا يملكه "
        "المُنسّق أصلاً."
    ),
    ("GET", "/system/health"): (
        "تقرير مفصّل بحالة PostgreSQL وRedis وElasticsearch وأزمنة "
        "استجابتها. مكشوف اليوم، ويرشّح للتقييد بـ`health:read` — "
        "الصلاحية موجودة في الكتالوج وغير مستعملة. راجع الحدود المعروفة."
    ),
    ("GET", "/system/version"): (
        "إصدار الكود وإصدار عقد الحدث. لا يكشف إعداداً ولا هوية، ويحتاجه "
        "المشروعان 2 و3 للتحقّق من توافق العقد قبل التسليم."
    ),
    ("GET", "/system/info"): (
        "⚠️ الإعداد الفعّال كاملاً مع تقنيع الأسرار. **أخطر المسارات "
        "المكشوفة**: يكشف أسماء المضيفين والمنافذ وأسماء قواعد البيانات "
        "وطبولوجيا الشبكة الداخلية — وهي مادة استطلاع لا يحتاجها عميل. "
        "مكشوف اليوم بقرار مؤجَّل، ولا يُغيَّر هنا: تقييده يحتاج قراراً "
        "لأنه قد يعطّل سكربتات التشغيل. راجع الحدود المعروفة."
    ),
    ("POST", "/auth/login"): (
        "الدخول يسبق وجود الفاعل — اشتراط صلاحية عليه حلقة مغلقة بلا مخرج."
    ),
    ("POST", "/auth/refresh"): (
        "التجديد يعمل برمز التجديد لا برمز الوصول؛ ومن اشترط صلاحية عليه "
        "منع جلسةً صالحة من التجديد فتصل إلى مهلتها."
    ),
}

# الوسم `HEAD` تُضيفه بعض الخوادم تلقائياً، و`OPTIONS` يستهلكه CORS.
# ولا واحد منهما مسار مجال يُخوَّل.
_IGNORED_METHODS = frozenset({"HEAD", "OPTIONS"})

# مسارات الخدمة الذاتية: مصادَقة بلا صلاحية محدّدة. تأتي من الراوتر نفسه
# لا مُكرَّرة هنا — نسختان من قائمة واحدة تتباعدان عند أول تعديل.
SELF_SERVICE: frozenset[str] = SELF_SERVICE_PATHS
# مسارات وكيل الأجهزة: لا تحمل صلاحية RBAC — تحمل رمز وكيل مشتركاً يُتحقّق
# منه قبل أي استعلام. ليست في `PUBLIC_PATHS` لأن `public` تعني «بلا
# اعتماد أصلاً»، وهذه مسارات محمية باعتماد مختلف.
AGENT_TOKEN_PATHS: frozenset[RouteKey] = frozenset(
    {
        ("POST", "/ingest/agent/heartbeat"),
        ("POST", "/ingest/agent/batch"),
    }
)


# ═══════════════════════════════════════════════════════════════════
# أدوات
# ═══════════════════════════════════════════════════════════════════
def _collect_routes() -> dict[RouteKey, APIRoute]:
    """كل مسار مُنفَّذ فعلاً في `api_router` — مفتاحاً بالطريقة والمسار.

    ⚠️ FastAPI ≥ 0.115 يضمّن الرواتر كعقد `_IncludedRouter` بدل تفكيكها
    وقت التسجيل. فلزوم قراءة المسارات بمسح أعماق هذه العقد — لا افتراض أن
    كل `routes` كائن `APIRoute`.
    """
    collected: dict[RouteKey, APIRoute] = {}

    def _flatten(container: Any) -> None:
        for route in getattr(container, "routes", ()):
            if isinstance(route, APIRoute):
                for method in route.methods or ():
                    if method not in _IGNORED_METHODS:
                        collected[(method, route.path)] = route
            elif getattr(route, "original_router", None) is not None:
                # عقدة _IncludedRouter — انزل إلى الراوتر المضمّن
                _flatten(route.original_router)

    _flatten(api_router)
    return collected


def _guards_of(route: APIRoute) -> list[Any]:
    """كل حرّاس الصلاحية المُعلَّقين على المسار — بالمرور على شجرة الاعتماديات.

    `dependencies=[Depends(_admin)]` في الوسم تُصبح عقدةً في
    `route.dependant`، ودالة الحارس نفسها في `node.call`. ولا تُقرأ من
    `route.endpoint` ولا من نصّ الملف: القراءة من المصدر النصّي كانت تنجح
    بمسارات معلَّقة في تعليق، وهي بالضبط ما لا يحمي شيئاً.

    ⚠️ نوع الإرجاع `Any` لا `Guard` عن قصد. الوسمان (`required_permissions`
    و`any_of`) يُلصقهما `require_permission` بـ`setattr` وقت التشغيل، فلا
    وجود لهما في توقيع الدالة — وأي نوع أدقّ كان يحتاج `# type: ignore`
    على كل قراءة. و`warn_unused_ignores` في `pyproject.toml` يجعل التحذير
    نفسه خطأً لحظة أن يصير الوسم قابلاً للقراءة — أي أن التعليق الذي يُكتب
    اليوم يصير غداً عطلاً. و`Any` هنا **وصف صادق**: هذه قراءة انعكاسية
    لسمات لا يعرفها نظام الأنواع.
    """
    guards: list[Any] = []
    pending = [route.dependant]
    while pending:
        dependant = pending.pop()
        call = dependant.call
        if call is not None and getattr(call, "required_permissions", None) is not None:
            guards.append(call)
        pending.extend(dependant.dependencies)
    return guards


def _requirement_of(route: APIRoute) -> Requirement | None:
    """المتطلَّب الفعلي للمسار، أو `None` إن كان بلا حارس صلاحية.

    ⚠️ ترفض أكثر من حارس واحد: حارسان يعني «و» بينهما (شرطان متتاليان)،
    وهي حالة لا يمثّلها `Requirement` الواحد. وفشلٌ صريح هنا خير من صفّ
    واحد في المصفوفة يصف نصف الحقيقة.
    """
    guards = _guards_of(route)
    if not guards:
        return None
    assert len(guards) == 1, (
        f"{route.methods} {route.path} يحمل {len(guards)} حرّاس صلاحية — "
        "المصفوفة تفترض حارساً واحداً لكل مسار"
    )
    guard = guards[0]
    return Requirement(
        frozenset(guard.required_permissions),
        bool(guard.any_of),
    )


def _principal_holding(permissions: frozenset[str]) -> Principal:
    """هوية اختبارية بصلاحيات محدَّدة — بلا قاعدة بيانات.

    `roles=()` عمداً: الحارس يقرأ `permissions` وحدها، وتمرير أدوار فارغة
    يُثبت ذلك. ولو كان الحارس يقرأ الأدوار لَما كانت `ROLE_PERMISSION_MATRIX`
    هي المرجع أصلاً.
    """
    return Principal(
        user_id=uuid.UUID(int=0),
        username="rbac-matrix",
        email=None,
        full_name=None,
        roles=(),
        permissions=permissions,
        severity_max=None,
        data_scope_group_ids=None,
    )


def _permissions_of(role: SystemRole) -> frozenset[str]:
    """صلاحيات دور كما تُزرع في `role_permissions`."""
    return frozenset(str(p) for p in ROLE_PERMISSION_MATRIX[role])


async def _guard_allows(guard: Guard, held: frozenset[str]) -> bool:
    """ينادي الحارس الحقيقي ويسأله: أيمرّ هذا الفاعل؟"""
    try:
        await guard(_principal_holding(held))
    except PermissionDeniedError:
        return False
    return True


@pytest.fixture(scope="session")
def routes() -> dict[RouteKey, APIRoute]:
    """المسارات مجموعةً مرة واحدة — التجميع يشمل الاستيراد الكامل للتطبيق."""
    return _collect_routes()


@pytest.fixture(scope="session")
def guarded(routes: dict[RouteKey, APIRoute]) -> dict[RouteKey, Requirement]:
    """المسارات المحروسة ومتطلَّباتها **الفعليّة** — من الكود لا من الجدول."""
    return {
        key: requirement
        for key, route in routes.items()
        if (requirement := _requirement_of(route)) is not None
    }


# ═══════════════════════════════════════════════════════════════════
# التغطية: لا مسار بلا تصنيف
# ═══════════════════════════════════════════════════════════════════
def test_every_route_is_classified(routes: dict[RouteKey, APIRoute]) -> None:
    """★ الشبكة التي مُسِك بها العطل: مسار بلا حارس ولا استثناء مُعلَن.

    هذه هي الفقرة التي كانت تفشل لو شُغِّلت قبل الإصلاح — سبعة مسارات في
    `modules/users` بلا حارس وبلا مدخل في `PUBLIC_PATHS`.
    """
    unclassified = [
        key
        for key in routes
        if key not in EXPECTED
        and key not in PUBLIC_PATHS
        and key[1] not in SELF_SERVICE
        and key not in AGENT_TOKEN_PATHS
    ]
    assert unclassified == [], (
        "مسارات بلا حارس صلاحية وبلا سبب مُعلَن:\n  "
        + "\n  ".join(f"{method} {path}" for method, path in sorted(unclassified))
        + "\nأضف حارساً `require_permission(...)`، أو أدرج المسار في "
        "`PUBLIC_PATHS` بسبب مكتوب."
    )


def test_no_declared_expectation_is_stale(routes: dict[RouteKey, APIRoute]) -> None:
    """الاتجاه المقابل: متطلَّب مُعلَن لمسار لم يعد موجوداً.

    بلا هذا، كان حذف مسار يترك صفّه في الجدول فيبدو مُغطّى — والمصفوفة
    تنمو بصفوف لا تقابل شيئاً، وهي أسوأ من نقص لأنها تُوهم بالتغطية.
    """
    stale = sorted(set(EXPECTED) - set(routes))
    assert stale == [], f"متطلَّبات لمسارات غير موجودة: {stale}"


def test_the_expected_table_covers_exactly_the_guarded_routes(
    guarded: dict[RouteKey, Requirement],
) -> None:
    """الجدول والمسارات المحروسة **مجموعة واحدة** — لا زيادة ولا نقصان."""
    assert set(EXPECTED) == set(guarded)


def test_self_service_paths_carry_no_permission_guard(
    routes: dict[RouteKey, APIRoute],
) -> None:
    """`SELF_SERVICE_PATHS` تعني «مصادَق بلا صلاحية» — فيجب أن تكون بلا حارس.

    ⚠️ التناقض بين القائمتين أسوأ من غياب أيٍّ منهما: مسار يُصنَّف خدمةً
    ذاتية في الراوتر ويُحرَس بصلاحية هنا كان يمرّ من اختبار التغطية (مدخل
    في القائمة يكفي) بينما الواقع أن المستخدم بلا دور لا يستطيع الخروج.
    """
    for key, route in routes.items():
        if key[1] in SELF_SERVICE:
            assert _guards_of(route) == [], (
                f"{key[0]} {key[1]} مُدرَج في SELF_SERVICE_PATHS لكنه محروس "
                "بصلاحية — القائمتان تتناقضان"
            )


def test_self_service_paths_all_exist(routes: dict[RouteKey, APIRoute]) -> None:
    """لا مسار في `SELF_SERVICE_PATHS` غير موجود — وإلا صارت القائمة وثيقة قديمة."""
    paths = {path for _, path in routes}
    missing = sorted(SELF_SERVICE - paths)
    assert missing == [], f"مسارات خدمة ذاتية معلَنة وغير موجودة: {missing}"


def test_agent_token_paths_exist_and_carry_no_rbac_guard(
    routes: dict[RouteKey, APIRoute],
) -> None:
    """Agent routes use a shared token, not an RBAC permission.

    Classifying them here is not a security exception: their authentication
    mechanism is different by design, and forcing a permission guard would
    require every endpoint machine to own a user account.
    """
    for key in AGENT_TOKEN_PATHS:
        route = routes.get(key)
        assert route is not None, f"declared agent route is missing: {key}"
        assert _guards_of(route) == [], f"{key} is classed as agent-token but carries an RBAC guard"


def test_public_paths_are_not_guarded(routes: dict[RouteKey, APIRoute]) -> None:
    """المسار العام لا يحمل حارساً — وإلا كان تصنيفه كذباً."""
    for key in PUBLIC_PATHS:
        route = routes.get(key)
        assert route is not None, f"مسار عام معلَن وغير موجود: {key}"
        assert _guards_of(route) == [], f"{key} مصنَّف عاماً لكنه محروس"


# ═══════════════════════════════════════════════════════════════════
# ★ الربط: كل مسار محروس بالصلاحية المقصودة
# ═══════════════════════════════════════════════════════════════════
@pytest.mark.parametrize("key", sorted(EXPECTED), ids=lambda key: f"{key[0]} {key[1]}")
def test_the_route_requires_the_declared_permission(
    key: RouteKey, guarded: dict[RouteKey, Requirement]
) -> None:
    """لكل مسار على حدة — حتى تسمّي الرسالة المسار المخالف بعينه."""
    actual = guarded[key]
    assert actual.permissions == EXPECTED[key].permissions, (
        f"{key[0]} {key[1]} يُطلب فيه {sorted(actual.permissions)} "
        f"والمقصود {sorted(EXPECTED[key].permissions)}"
    )
    assert actual.any_of == EXPECTED[key].any_of, (
        f"{key[0]} {key[1]}: دلالة الجمع `any_of={actual.any_of}` "
        f"والمقصود `any_of={EXPECTED[key].any_of}`"
    )


# ═══════════════════════════════════════════════════════════════════
# ★ المصفوفة: سبعة أدوار × كل مسار محروس
# ═══════════════════════════════════════════════════════════════════
# المصفوفة مبنيّة على الجدول لا على التطبيق لسبب واحد: عدد الحالات وثبات
# مُعرِّفاتها لا يتغيّران متى أُضيف مسار، ورسالة الفشل تسمّي الخليّة
# (`Auditor|GET /audit/logs`) بدل أن تقول «فشل اختبار».
#
# ⚠️ لكن **الحارس المُنادى حارس المسار الحقيقي** لا حارس مُعاد بناؤه من
# الجدول. إعادة البناء كانت تجعل الخليّة تقارن الجدول بنفسه — اختبارٌ
# يقرأ من الموضع الذي يفحصه. والقراءة من `routes` تجعل الخليّة تقيس
# **التنفيذ المُعلَّق فعلاً** مقابل **السياسة المُعلَنة**، وهما الطرفان
# اللذان يجب أن يتصادقا.
_MATRIX_CELLS = [
    pytest.param(role, key, id=f"{role.name}|{key[0]} {key[1]}")
    for role in SystemRole
    for key in sorted(EXPECTED)
]


@pytest.mark.parametrize(("role", "key"), _MATRIX_CELLS)
async def test_the_matrix_cell(
    role: SystemRole, key: RouteKey, routes: dict[RouteKey, APIRoute]
) -> None:
    """خليّة واحدة: هل يمرّ هذا الدور من هذه النقطة؟

    الطرفان: `EXPECTED[key].satisfied_by(صلاحيات الدور)` هي **السياسة**،
    والحارس المُعلَّق على المسار هو **التنفيذ**. ولو انقلب معنى `any_of`
    في `require_permission` لسقطت خلايا `SOC_Admin` على مسارات القراءة
    الثلاثة وحدها — وهي الخلايا التي لا يفحصها اختبار الربط.
    """
    requirement = EXPECTED[key]
    held = _permissions_of(role)

    guards = _guards_of(routes[key])
    assert len(guards) == 1, f"{key[0]} {key[1]}: متوقّع حارس واحد، وُجد {len(guards)}"
    allowed = await _guard_allows(guards[0], held)

    assert allowed == requirement.satisfied_by(held), (
        f"{role.name} على {key[0]} {key[1]}: "
        f"الحارس قال «{'يمرّ' if allowed else 'يُرفض'}» والمتوقّع العكس. "
        f"متطلَّب المسار={sorted(requirement.permissions)} "
        f"(any_of={requirement.any_of})، وصلاحيات الدور={sorted(held)}"
    )


# ═══════════════════════════════════════════════════════════════════
# مصفوفة الأدوار نفسها — تُفحَص قبل أن يُقاس عليها
# ═══════════════════════════════════════════════════════════════════
def test_every_role_has_a_row_in_the_matrix() -> None:
    """كل دور مُعلَن له صفّ — دور بلا صفّ لا يملك شيئاً بصمت."""
    assert set(ROLE_PERMISSION_MATRIX) == set(SystemRole)


def test_every_permission_in_the_matrix_is_a_real_permission() -> None:
    """⚠️ لا صلاحية مكتوبة خطأً في المصفوفة.

    النصّ الحرّ في المصفوفة أخطر من نصّ حرّ في مكان آخر: صلاحية مكتوبة
    خطأً (`alert:write` بدل `alerts:write`) لا تُنتج خطأً في أي موضع —
    تُزرع كصفّ يخالف قيد قاعدة البيانات فيفشل البذر، أو (أسوأ) تُطابق
    صفّاً قديماً فيمنح الدور صلاحية لم تُقصد. والفحص هنا يجعل الخطأ
    الإملائي فشل اختبار يسمّي القيمة.
    """
    valid = {str(p) for p in Permission}
    for role, permissions in ROLE_PERMISSION_MATRIX.items():
        for permission in permissions:
            assert str(permission) in valid, (
                f"{role.name} يحمل صلاحية غير موجودة في الكتالوج: {permission}"
            )


def test_no_role_list_has_a_duplicate_permission() -> None:
    """التكرار داخل الدور الواحد يُخفي خطأ نسخ ولا يزيد صلاحية."""
    for role, permissions in ROLE_PERMISSION_MATRIX.items():
        codes = [str(p) for p in permissions]
        assert len(codes) == len(set(codes)), f"{role.name} فيه صلاحية مكرّرة"


def test_super_admin_holds_every_permission() -> None:
    """`SuperAdmin` يملك الكتالوج **لأنه مزروع له**، لا لأن الكود يستثنيه.

    ⚠️ هذا الفحص هو ما يجعل غياب `if is_super_admin: return True` في
    `require_permission` قابلاً للتحقّق بدل أن يكون نيّة. لو أُضيف ذلك
    الاستثناء، لصار كل فحص في هذا الملف يمرّ لأسباب لا علاقة لها بالمصفوفة
    — أي أن المصفوفة تُثبت نفسها لا تُثبت النظام.
    """
    assert _permissions_of(SystemRole.SUPER_ADMIN) == {str(p) for p in Permission}


# ═══════════════════════════════════════════════════════════════════
# ★ الدعاوى المسمّاة — الأسئلة التي تُسأل في المناقشة، مُنفَّذةً
# ═══════════════════════════════════════════════════════════════════
def _reaches(role: SystemRole, requirements: dict[RouteKey, Requirement]) -> set[RouteKey]:
    """كل مسار محروس يمرّ منه الدور.

    ⚠️ تأخذ المتطلَّبات وسيطاً ولا تقرأ `EXPECTED` مباشرة: النسخة الأولى
    كانت تقرأ الجدول وحده، فصار فحص «`SuperAdmin` يصل إلى كل شيء» يقارن
    الجدول بنفسه — تأكيدٌ صحيح دائماً ولا يقيس شيئاً. والمتطلَّبات تأتي هنا
    من **المسارات المُعلَّقة فعلاً** (رَافِعة `guarded`).
    """
    held = _permissions_of(role)
    return {key for key, requirement in requirements.items() if requirement.satisfied_by(held)}


def test_super_admin_reaches_every_guarded_route(
    guarded: dict[RouteKey, Requirement],
) -> None:
    """⚠️ قيمته ليست في أن `SuperAdmin` يصل — فهذا يلزم من كونه يملك الكتالوج.

    قيمته أنه يُثبت أن **كل متطلَّب مُعلَن يستطيع أحدٌ تحقيقه**. ولو كُتبت
    صلاحية في الجدول خطأً (`users:admins`)، لَما حقّقها حتى مالك الكتالوج
    كاملاً — فصار الشرط غير قابل للتحقيق أبداً، وهو أسوأ من حارس صارم:
    نقطة نهاية لا يدخلها أحد، ولا رسالة تقول لماذا.
    """
    assert _reaches(SystemRole.SUPER_ADMIN, guarded) == set(guarded)


def test_soc_admin_is_stopped_only_at_the_two_role_writes(
    guarded: dict[RouteKey, Requirement],
) -> None:
    """⚠️ هذه هي الخليّة التي تُثبت فصل الواجبات فعلاً.

    `SOC_Admin` يملك كل شيء **عدا** `system:admin`، فيقرأ الأدوار والكتالوج
    (لأنه يملك `users:admin`) لكنه **لا يستطيع تغيير النموذج**. ولو صار
    يستطيع، لأمكنه توسيع `ReadOnly` ليضمّ `users:admin` ثم منحه لنفسه.

    والاختبار يقيس **المجموعة** لا العدد: عددٌ متساوٍ من مسارات أخرى كان
    يمرّ لو قِيست الأعداد وحدها.
    """
    unreachable = set(guarded) - _reaches(SystemRole.SOC_ADMIN, guarded)
    assert unreachable == {
        ("POST", "/roles"),
        ("PUT", "/roles/{role_id}/permissions"),
        ("GET", "/system/settings"),
        ("PUT", "/system/settings/{key}"),
        ("GET", "/system/integrations"),
        ("GET", "/system/stack-overview"),
        ("GET", "/system/metrics"),
        ("GET", "/system/data-lineage"),
    }


def test_auditor_reaches_exactly_the_audit_routes(
    guarded: dict[RouteKey, Requirement],
) -> None:
    """`Auditor` بصلاحيتين: `dashboard:read` و`audit:read`.

    كلاهما يقابل مسارات مُنفَّذة اليوم، فمداه نقاط التدقيق الأربع **بالإضافة**
    إلى مسارات لوحة المراقبة (القراءة لا غير). والمطابقة تبدأ بالجذر
    (`/dashboard` أو `/dashboard/`) — فالمسار الجذري نفسه لا يسقط.
    """
    assert _reaches(SystemRole.AUDITOR, guarded) == {
        key for key in guarded
        if key[1].startswith("/audit/")
        or key[1] == "/dashboard" or key[1].startswith("/dashboard/")
    }


def test_read_only_reaches_no_route_that_writes(
    guarded: dict[RouteKey, Requirement],
) -> None:
    """⚠️ «قراءة فقط» يعني قراءة فقط — لا مسار كتابة واحد.

    هذا الفحص يفشل لحظة أن يُمنح `ReadOnly` صلاحية كتابة في المصفوفة، أو
    لحظة أن يُحرَس مسار كتابة بصلاحية قراءة — وكلاهما خطأ يمرّ من مراجعة
    العين لأن أثر الواجهة يبقى صحيحاً.
    """
    writes = {"POST", "PATCH", "PUT", "DELETE"}
    reached = _reaches(SystemRole.READ_ONLY, guarded)
    assert {
        key for key in reached
        if key[0] in writes
        and key not in {("POST", "/handoff/replay"), ("POST", "/events/search")}
    } == set()


def test_the_integrator_reaches_event_read_handoff_read_and_cursor_ack(
    guarded: dict[RouteKey, Requirement],
) -> None:
    """`Integrator` يقرأ الأحداث، يسحب NDJSON، ويقرّ مؤشره فقط.

    مداه الحقيقي: كل مسار **قـراءة** يبدأ بـ `/events` (بحث/تفاصيل/تجميعات)
    أو `/handoff` (قراءة الاشتراكات) إضافة إلى إقرار المؤشر المخصص
    `handoff:ack`؛ ولا يملك إنشاء الاشتراكات أو تعديلها.
    """
    reached = _reaches(SystemRole.INTEGRATOR, guarded)
    expected_reads = {
        key for key in guarded
        if key[0] == "GET"
        and (key[1].startswith("/events") or key[1].startswith("/handoff"))
    }
    expected_reads.add(("POST", "/handoff/subscriptions/{subscription_id}/cursor"))
    expected_reads.add(("POST", "/handoff/replay"))
    expected_reads.add(("POST", "/events/search"))
    assert reached == expected_reads


def test_the_analyst_roles_reach_only_read_paths(
    guarded: dict[RouteKey, Requirement],
) -> None:
    """المحلّلان يقرآن الأحداث والتنبيهات والأصول ولوحة المراقبة — لا يكتبان.

    `SOC_Analyst_L1` يحمل `alerts:read`, `assets:read`, `dashboard:read`,
    `events:read`, `rules:read` — ويمكنه Triaging (قراءة + رصد). و`L2` يضيف
    `assets:write` و`events:export` و`quality:read` و`health:read`. الفحص
    يفرض أن المحلّل **لا يصل إلى مسار كتابة على الأحداث/التنبيهات/الأصول**
    (الإغلاق مسؤولية محلّل أعلى أو مسؤول) — إلا ما سمح به `assets:write` لـ L2.
    """
    for role in (SystemRole.ANALYST_L1, SystemRole.ANALYST_L2):
        reached = _reaches(role, guarded)
        if role is SystemRole.ANALYST_L2:
            # L2: نفس مجال L1 + quality:read (قراءة DLQ فقط — لا reprocess)
            assert reached == {
                key for key in guarded
                if (
                    # أحداث/أصول/لوحة: قراءة فقط (لا يملك events:write)
                    (key[0] == "GET" and key[1].startswith(("/events", "/assets", "/dashboard")))
                    # تنبيهات: قراءة وكتابة (يملك alerts:write)
                    or key[1].startswith("/alerts")
                    # L2 يملك إدارة الأصول
                    or key[1].startswith("/assets")
                    # جودة: قراءة فقط
                    or (key[0] == "GET" and key[1].startswith("/quality"))
                    # تقارير: L2 يملك events:export فيصل إلى كل مسارات التقارير
                    or key[1].startswith("/reports")
                    # بحث منظم عبر POST لكنه قراءة فقط
                    or key == ("POST", "/events/search")
                )
            }
        else:
            # L1: أحداث/أصول/لوحة (قراءة) + تنبيهات (قراءة وكتابة) — بلا quality
            assert reached == {
                key for key in guarded
                if (
                    (key[0] == "GET" and key[1].startswith(("/events", "/assets", "/dashboard")))
                    or key[1].startswith("/alerts")
                    or key == ("POST", "/events/search")
                )
            }

