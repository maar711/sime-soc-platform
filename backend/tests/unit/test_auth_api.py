"""عقد المصادقة والتخويل على مستوى HTTP — بلا قاعدة بيانات ولا خدمات.

━━━ ⚠️ ما يفحصه هذا الملف، وما لا يفحصه ━━━

يفحص **طبقة HTTP**: أي رمز حالة، وأي `error_slug`، وأي ترويسة، وأي شكل جسم
يخرج للعميل عند كل محاولة مصادقة أو تخويل. وهذه هي الطبقة التي يقرأها
المشروعان 2 و3 والواجهة، والتي لا تكفي فيها «الدالة تُعيد استثناءً صحيحاً».

**ولا ينفّذ استعلاماً واحداً.** الخدمات تُستبدَل بدوالّ تُعيد النتيجة
المطلوبة أو ترفع الاستثناء المطلوب، والجلسة بديلٌ **يرفض أي استخدام له**
(راجع `_UnusedSession`). فالملف يقيس كيف تُترجَم قرارات المصادقة إلى HTTP،
لا كيف تُتَّخذ — وتلك تُختبَر في `test_permissions.py` و`test_security.py`،
وتدفّقها الكامل على قاعدة بيانات حقيقية في `test_auth_flow.py` الموسوم
`integration`.

بهذا التقسيم لا يوجد اختبار يمنح ثقة في موضع لم يفحصه.

━━━ ★ واختبار واحد هنا يساوي الملف كله ━━━

`test_a_read_only_user_cannot_grant_themselves_super_admin` — لولاه لما
كشف شيء عطلاً كان قائماً فعلاً: سبعة مسارات من تسعة في `modules/users` كانت
أخذت `principal: CurrentPrincipal` (يُثبت الهوية) وأسقطت
`dependencies=[Depends(_admin)]` (يُثبت الصلاحية)، فصار كل حساب مسجَّل الدخول
قادراً على منح نفسه `SuperAdmin`. التفصيل في رأس `modules/users/router.py`.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from typing import Any

import jwt
import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from app.api.v1.router import api_router
from app.core.constants import SystemRole
from app.core.dependencies import Principal, get_current_principal
from app.core.exceptions import (
    AccountDisabledError,
    AccountLockedError,
    AuthenticationError,
    NotFoundError,
    PasswordPolicyError,
    TokenExpiredError,
    TokenInvalidError,
    register_exception_handlers,
)
from app.core.middleware import RequestContextMiddleware
from app.db.seed import ROLE_PERMISSION_MATRIX
from app.db.session import get_db_session
from app.modules.authentication import service
from app.modules.authentication.service import IssuedAuth

_API = "/api/v1"

# الصلاحية الناقصة عن كل دور تقريباً. وهي `users:admin` لأن عطل هذا الملف
# الأصلي كان في مسارات إدارة المستخدمين، فبقيت الشاهد في فحوص الرفض.
_ADMIN_PERMISSION = "users:admin"

_REFRESH_TOKEN = "R" * 43


# ═══════════════════════════════════════════════════════════════════
# البِدَل
# ═══════════════════════════════════════════════════════════════════
class _UnusedSession:
    """بديل جلسة **يفشل عند أول لمسة** — ولا ينجح بصمت.

    ⚠️ هذا هو الفرق بين اختبار وحدة واختبار يتّصل بقاعدة البيانات على جهاز
    أحدهم. البديل الصامت (`object()`) كان يجعل واجهةً تصل إلى الاستعلام
    تُنتج `AttributeError` غامضة عن نوع لا علاقة له بالسبب. والرسالة هنا
    تقول السبب: هذا الاختبار لا يملك قاعدة بيانات، فواجهةٌ تصل إليها هي
    واجهة تُختبر في الموضع الخطأ.

    وهو **حارس على الحارس**: لو أُسقط `require_permission` عن مسار، لمرّ
    الطلب ووصل إلى هنا وانفجر الاختبار برسالة تسمّي الحقل المطلوب — بدل
    أن يمرّ الطلب إلى قاعدة بيانات وهمية تُعيد شيئاً فيبدو كل شيء سليماً.
    """

    _MESSAGE = (
        "هذا الاختبار لا يملك قاعدة بيانات، لكن الواجهة وصلت إلى الجلسة. "
        "إمّا أن حارس الصلاحية لم يُعلَّق على المسار، أو أن المنطق يجب أن "
        "يُختبر في test_auth_flow.py (integration) لا هنا."
    )

    def __getattr__(self, name: str) -> Any:
        raise AssertionError(f"{self._MESSAGE} (الحقل المطلوب: {name})")


@dataclass
class Harness:
    """أداة النداء: عميل HTTP + الفاعل الذي سيُعاد من `get_current_principal`."""

    http: AsyncClient
    api: FastAPI

    def act_as(self, principal: Principal) -> None:
        """يُثبّت فاعلاً **مُصادَقاً** بصلاحيات محدَّدة — بلا قاعدة بيانات.

        ⚠️ الاستبدال يقع على `get_current_principal` وحدها، والحارس الحقيقي
        (`require_permission`) يبقى هو المُنفَّذ. ولو استُبدل الحارس أيضاً
        لصار اختبار التخويل يقيس ما كتبناه في الاختبار لا ما يعمل في الإنتاج.
        """
        api = self.api

        async def _principal() -> Principal:
            return principal

        api.dependency_overrides[get_current_principal] = _principal

    def act_as_role(self, role: SystemRole) -> None:
        """فاعل يحمل صلاحيات دور نظامي **كما تُزرع فعلاً**."""
        self.act_as(_principal_for(role))

    def anonymous(self) -> None:
        """يُلغي الاستبدال — فيعمل مسار المصادقة الحقيقي.

        ⚠️ هذا هو الفرق الذي كان مفقوداً لو استُبدل الفاعل في كل اختبار:
        مسارات 401 كلها تحتاج أن يرفض غياب التوكن **فعلاً**، لا أن تُخبَر
        بأنه مرفوض. وبلا هذه الحالة لا يُفحَص أي رفض مصادقة إطلاقاً.
        """
        self.api.dependency_overrides.pop(get_current_principal, None)

    # ─── نداءات مختصرة — تُغلّف البادئة في موضع واحد ─────────────
    async def get(self, path: str, **kwargs: Any) -> Any:
        return await self.http.get(f"{_API}{path}", **kwargs)

    async def post(self, path: str, **kwargs: Any) -> Any:
        return await self.http.post(f"{_API}{path}", **kwargs)

    async def put(self, path: str, **kwargs: Any) -> Any:
        return await self.http.put(f"{_API}{path}", **kwargs)

    async def delete(self, path: str, **kwargs: Any) -> Any:
        return await self.http.delete(f"{_API}{path}", **kwargs)


# ═══════════════════════════════════════════════════════════════════
# بناء الفاعلين وأدوات الاستبدال
# ═══════════════════════════════════════════════════════════════════
def _principal_for(
    role: SystemRole | None = None,
    *,
    permissions: frozenset[str] | None = None,
    user_id: uuid.UUID | None = None,
    scope: frozenset[uuid.UUID] | None = None,
) -> Principal:
    """يبني `Principal` لاختبار — من المصفوفة المزروعة لا من قائمة مكتوبة.

    ⚠️ الصلاحيات تأتي من `ROLE_PERMISSION_MATRIX`، وهي **نفس** المرجع الذي
    يزرعه البذر. قائمة مكتوبة هنا كانت تعطي اختباراً يمرّ بينما المنصة
    الحقيقية تمنح شيئاً آخر — وهو أسوأ خطأ ممكن في اختبار صلاحيات: اختبار
    يمنح شهادة سلامة على نظام آخر.

    ⚠️ و`scope` هي المصدر الوحيد لـ`is_unrestricted` بدل وسيط منطقي منفصل:
    وسيطان لمعنى واحد يسمحان بحالة `is_unrestricted=True` مع مجموعات محدَّدة،
    وهي حالة لا وجود لها في النظام ولا يصحّ أن يصفها اختبار.
    """
    if permissions is None:
        assert role is not None, "حدّد دوراً أو صلاحيات صريحة"
        permissions = frozenset(str(p) for p in ROLE_PERMISSION_MATRIX[role])
    return Principal(
        user_id=user_id or uuid.uuid4(),
        username="tester",
        email="tester@example.org",
        full_name="مستخدم اختبار",
        roles=() if role is None else (role.value,),
        permissions=permissions,
        severity_max=None,
        data_scope_group_ids=scope,
    )


def _issued(principal: Principal) -> IssuedAuth:
    return IssuedAuth(
        principal=principal,
        access_token="header.payload.signature",
        refresh_token=_REFRESH_TOKEN,
        expires_in=900,
    )


def _raising(error: Exception) -> Callable[..., Awaitable[Any]]:
    """خدمة بديلة ترفع الخطأ المطلوب — لتوليد أي رفض بلا قاعدة بيانات."""

    async def _stub(*args: Any, **kwargs: Any) -> Any:
        raise error

    return _stub


def _returning(value: Any) -> Callable[..., Awaitable[Any]]:
    """خدمة بديلة تُعيد قيمة جاهزة — فالفحص يقيس ترجمة HTTP لا الحساب."""

    async def _stub(*args: Any, **kwargs: Any) -> Any:
        return value

    return _stub


def _forged_token() -> str:
    """JWT موقّع بمفتاح عشوائي.

    ⚠️ لا يُبنى بـ`create_access_token` — تلك توقّع بمفتاحنا، فيصير الرمز
    مقبولاً ويختبر العكس. والغرض هنا إثبات أن التوقيع يُفحَص **قبل** أي
    استعلام.
    """
    return jwt.encode(
        {"sub": str(uuid.uuid4()), "jti": str(uuid.uuid4()), "typ": "access"},
        "not-our-signing-key",
        algorithm="HS256",
    )


# ═══════════════════════════════════════════════════════════════════
# التجهيزات
# ═══════════════════════════════════════════════════════════════════
@pytest.fixture
def api() -> FastAPI:
    """تطبيق اختبار بأصغر تكوين: المسارات والمعالجات والوسيط — وبلا `lifespan`.

    ⚠️ لا `create_app()` هنا عن قصد: دورة حياته تُهيّئ Redis وElasticsearch
    **وتبذر قاعدة البيانات**، فتصير اختبارات الوحدة مشروطة بخدمات تعمل —
    وهو نقيض معنى الوسم `unit`. والمعالجات والوسيط يُضافان صراحةً لأن عقد
    الخطأ (RFC 9457 و`trace_id`) هو أحد ما يُفحَص، فتركهما خارج التطبيق كان
    يجعل الفحص يقيس تخطيطاً لا وجود له في الإنتاج.
    """
    application = FastAPI()
    application.add_middleware(RequestContextMiddleware)
    register_exception_handlers(application)
    application.include_router(api_router, prefix=_API)

    async def _session() -> AsyncIterator[_UnusedSession]:
        yield _UnusedSession()

    application.dependency_overrides[get_db_session] = _session
    # `get_current_principal` **يُترك حقيقيّاً** حتى يطلبه اختبار.
    return application


@pytest.fixture
async def harness(api: FastAPI) -> AsyncIterator[Harness]:
    transport = ASGITransport(app=api)
    async with AsyncClient(transport=transport, base_url="http://testserver") as http:
        yield Harness(http=http, api=api)
    api.dependency_overrides.pop(get_current_principal, None)


# ═══════════════════════════════════════════════════════════════════
# ★★ العطل الذي وُجد فعلاً — أعلى الملف لأنه أهمّ ما فيه
# ═══════════════════════════════════════════════════════════════════
async def test_a_read_only_user_cannot_grant_themselves_super_admin(
    harness: Harness,
) -> None:
    """★★ الاختبار الذي كان يفشل قبل الإصلاح، ويساوي الملف كله.

    `ReadOnly` يملك صلاحيات القراءة وحدها، و`PUT /users/{id}/roles` يطلب
    `users:admin`. فالمتوقّع 403 — ولو أُسقط الحارس لمرّ الطلب ووصل إلى
    الخدمة، فيصير **منح صلاحيات كاملة بنداء واحد** من أرخص حساب في المنصة.
    وهذا تصعيد كامل: لا يحتاج ثغرة تنفيذ، بل صلاحية تُمنح لمن لا يستحقّها.

    ⚠️ ولا يُفحَص رمز الحالة وحده: يُفحَص أن الصلاحية الناقصة **مسمّاة**، لأن
    رسالة 403 بلا اسم الصلاحية تحوّل مشكلة أمنية إلى تذكرة دعم، وهي أيضاً
    ما يجعل رسالة الاستجابة قابلة للتحقق في المناقشة.
    """
    harness.act_as_role(SystemRole.READ_ONLY)

    response = await harness.put(
        f"/users/{uuid.uuid4()}/roles", json={"roles": ["SuperAdmin"]}
    )

    assert response.status_code == 403
    body = response.json()
    assert body["type"].endswith("/forbidden")
    assert _ADMIN_PERMISSION in body["detail"]


async def test_every_user_management_write_is_refused_to_a_reader(
    harness: Harness,
) -> None:
    """تعميم الفحص على **كل** مسارات إدارة المستخدمين لا على واحد.

    ⚠️ سبب وجود هذا الاختبار بجانب سابقه: العطل الأصلي كان **سبعة مسارات من
    تسعة**، لا مساراً واحداً. فاختبار يغطّي مساراً واحداً كان يمرّ بعد إصلاح
    نصفها — أي يمنح شهادة سلامة على ملف نصفه مكشوف. والقائمة مكتوبة صراحةً
    لتشمل كل ما يكتب، فيفشل الاختبار إن أُضيف مسار كتابة جديد ونُسي حارسه —
    وهو النمط الذي وقع مرّة، ويمكن أن يقع ثانية.

    ⚠️ والجسم المُرسَل لا يهمّ: اعتماديات المسار تُحلّ **قبل** التحقّق من
    الجسم (تُدرَج في مقدّمة شجرة الاعتماديات)، فيرفض الحارس الطلب قبل أن
    يُقرأ أي حقل. ولو تأخّر الحارس بعد التحقّق لكان كل طلب ناقص يعطي 422
    بدل 403 — أي أن وجود الحارس يُصبح غير قابل للقياس من الخارج.
    """
    harness.act_as_role(SystemRole.READ_ONLY)
    target = uuid.uuid4()

    calls: list[tuple[str, str]] = [
        ("POST", "/users"),
        ("PATCH", f"/users/{target}"),
        ("DELETE", f"/users/{target}"),
        ("POST", f"/users/{target}/activate"),
        ("POST", f"/users/{target}/deactivate"),
        ("POST", f"/users/{target}/unlock"),
        ("PUT", f"/users/{target}/roles"),
    ]

    for method, path in calls:
        response = await harness.http.request(
            method, f"{_API}{path}", json={"roles": [], "email": "x@example.org"}
        )
        assert response.status_code == 403, (
            f"{method} {path} لم يُرفض لدور ReadOnly (الرمز {response.status_code})"
        )


async def test_reading_the_user_list_is_refused_to_a_reader(harness: Harness) -> None:
    """القراءة أيضاً مرفوضة — وهي **قرار** لا سهو.

    قائمة المستخدمين تحمل `last_login_at` و`failed_attempts` و`locked_until`،
    أي خريطة نشاط الحسابات في المنصة: من يراها يعرف أي حساب نشط وأي حساب
    تحت تخمين. فهي بيانات هجومية لا مرجعية، ولذلك تُطلب بصلاحية الكتابة.
    """
    harness.act_as_role(SystemRole.READ_ONLY)

    response = await harness.get("/users")

    assert response.status_code == 403


async def test_soc_admin_cannot_change_the_role_model(harness: Harness) -> None:
    """⚠️ فصل الواجبات: `users:admin` تُدير الحسابات ولا تُعدّل الأدوار.

    `SOC_Admin` يملك كل شيء **عدا** `system:admin`. ولو استطاع تعديل
    صلاحيات دور، لأمكنه توسيع `ReadOnly` ليشمل `users:admin` ثم منحه لنفسه:
    تصعيد كامل عبر خطوتين كلٌّ منهما مشروعة شكلاً. والفصل يقطع السلسلة عند
    خطوتها الأولى.

    ⚠️ ويُفحَص مسارا الكتابة فقط. أما أن `SOC_Admin` **يقرأ** الكتالوج فهو
    فحص تخويل لا فحص HTTP، وموضعه `test_rbac_matrix.py` — فإعادته هنا كانت
    تتطلّب وصولاً إلى الخدمة، والجلسة بديل يرفض أي لمسة (راجع `_UnusedSession`).
    الرفض بـ403 يقع قبل ذلك، فالفحص هنا نظيف.
    """
    harness.act_as_role(SystemRole.SOC_ADMIN)

    create_role = await harness.post("/roles", json={"name": "custom", "permissions": []})
    edit_role = await harness.put(
        f"/roles/{uuid.uuid4()}/permissions", json={"permissions": ["users:admin"]}
    )

    assert create_role.status_code == 403
    assert edit_role.status_code == 403


# ═══════════════════════════════════════════════════════════════════
# المصادقة: 401 وترويسة التحدّي
# ═══════════════════════════════════════════════════════════════════
async def test_a_request_without_a_token_is_refused_with_a_challenge(
    harness: Harness,
) -> None:
    """الطلب بلا ترويسة `Authorization` → 401 + `WWW-Authenticate`.

    ⚠️ الترويسة ليست تكميلاً: بلا `error="invalid_token"` لا يستطيع العميل
    التمييز بين «انتهت صلاحية توكني فليجدّد» و«توكني غير صالح فليُخرج
    المستخدم» — فيختار أحدهما تعسّفاً، وإما يُخرج المستخدم كل 15 دقيقة أو
    يُبقيه في حلقة تجديد بلا نهاية. راجع `_auth_challenge`.
    """
    harness.anonymous()

    response = await harness.get("/auth/me")

    assert response.status_code == 401
    assert response.headers.get("WWW-Authenticate", "").startswith("Bearer")


@pytest.mark.parametrize(
    "header",
    [
        pytest.param("Token abc", id="scheme-غير-bearer"),
        pytest.param("Bearer", id="بلا-اعتماد"),
        pytest.param("Basic dXNlcjpwYXNz", id="scheme-أساسي"),
    ],
)
async def test_a_malformed_authorization_header_is_refused(
    harness: Harness, header: str
) -> None:
    """⚠️ الصيغة الخاطئة **ليست** توكن غير صالح — والمصدر مختلف.

    غياب الاعتماد أو سوء صيغته خطأ عميل يُرمى قبل أي فكّ ترميز، و
    `token-invalid` تعني «توكن قُدِّم ورُفض». والفصل يظهر في التحقيق: طلب
    بصيغة خاطئة يعني عميلاً مُهيّأً خطأً، وطلب بتوكن مرفوض يعني محاولة.

    ⚠️ ولا رموز هنا تُبنى بيد: كلها صيغ ترويسة، والمُختبَر هو المُحلّل لا
    المُوقّع. وحالة `Bearer` المجرّدة تُمرَّر كما تصل بعد تقليم القيم.
    """
    harness.anonymous()

    response = await harness.get("/auth/me", headers={"Authorization": header})

    assert response.status_code == 401
    assert response.json()["type"].endswith("/unauthorized")


async def test_a_token_that_is_not_ours_is_refused_before_any_lookup(
    harness: Harness,
) -> None:
    """توكن موقّع بمفتاح آخر → `token-invalid`، و**بلا** لمس قاعدة البيانات.

    وهذا هو الفرق العملي: التوقيع يُفحَص قبل أي استعلام، فلا يستطيع طلب
    بتوكن مزوّر أن يُنتج حملَ استعلامات على قاعدة البيانات — وهو حرمان من
    الخدمة بثمن زهيد. والدليل هنا بنيوي: لو جرى الاستعلام قبل التحقّق
    لانفجر الاختبار برسالة `_UnusedSession` بدل أن يُعيد 401.
    """
    harness.anonymous()

    response = await harness.get(
        "/auth/me", headers={"Authorization": f"Bearer {_forged_token()}"}
    )

    assert response.status_code == 401
    assert response.json()["type"].endswith("/token-invalid")


# ═══════════════════════════════════════════════════════════════════
# شكل الخطأ: RFC 9457
# ═══════════════════════════════════════════════════════════════════
async def test_an_error_body_carries_every_problem_detail_field(
    harness: Harness,
) -> None:
    """الحقول الستة وشكل الوسائط — القالب الذي يقرأه أي عميل.

    ⚠️ `trace_id` يُفحَص لأن غيابه لا يُلاحَظ إلا وقت التحقيق: هو المفتاح
    الذي يربط استجابةً فاشلة بسطورها في السجلات، وبلا وسيط السياق يبقى
    `None` بلا أن يفشل أي شيء في التطبيق. فوجود هذا الاختبار هو ما يجعل
    ربط الوسيط في `api` شرطاً لا صدفة.
    """
    harness.anonymous()

    response = await harness.get("/auth/me", headers={"X-Request-ID": "req-abc"})

    assert response.status_code == 401
    assert response.headers["content-type"].startswith("application/problem+json")
    body = response.json()
    for key in ("type", "title", "status", "detail", "instance", "trace_id"):
        assert key in body, f"حقل {key} مفقود من جسم الخطأ"
    assert body["status"] == 401
    assert body["instance"] == "/api/v1/auth/me"
    assert body["trace_id"] == "req-abc"


async def test_a_forbidden_response_carries_no_authentication_challenge(
    harness: Harness,
) -> None:
    """⚠️ `WWW-Authenticate` على 401 وحدها — لا على 403 ولا 423.

    الترويسة دعوة لتقديم اعتماد، ومن قدّم اعتماداً صالحاً ونُقصت صلاحيته لا
    شيء لديه يقدّمه. وبعثها على 403 يجعل عميلاً يستجيب للتحدّي بدورة دخول
    لا تنتهي ويعيد المحاولة إلى ما لا نهاية — وهو عطل يظهر كسلوك «الواجهة
    تُخرجني من كل صفحة»، ولا شيء يربطه بالترويسة.
    """
    harness.act_as_role(SystemRole.READ_ONLY)

    response = await harness.get("/users")

    assert response.status_code == 403
    assert "WWW-Authenticate" not in response.headers


# ═══════════════════════════════════════════════════════════════════
# الدخول: ترجمة قرارات الخدمة إلى HTTP
# ═══════════════════════════════════════════════════════════════════
async def test_a_successful_login_returns_the_tokens_and_the_identity(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """⚠️ الهوية تُعاد **مع** الرموز في نداء واحد لا في نداء ثانٍ.

    ولو احتاجت الواجهة `/auth/me` بعد الدخول، لظهرت شاشة بلا صلاحيات حتى
    وصول النداء الثاني — فتختفي الأزرار لحظةً ثم تظهر، أو لا تظهر أصلاً
    إن تأخّر النداء أو أُعيد تحميل الصفحة قبله.
    """
    monkeypatch.setattr(service, "login", _returning(_issued(_principal_for(SystemRole.SUPER_ADMIN))))

    response = await harness.post(
        "/auth/login", json={"username": "tester", "password": "whatever"}
    )

    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["access_token"] and body["refresh_token"]
    assert body["expires_in"] == 900
    assert body["user"]["username"] == "tester"
    assert _ADMIN_PERMISSION in body["user"]["permissions"]


async def test_login_never_echoes_the_password_back(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """⚠️ فحص سلبي على **النصّ الخام** للاستجابة لا على النموذج.

    فحص النموذج كان يقيس ما كتبناه ونحن نعرف أنه لا يعرض كلمة السر. وهنا
    يُقرأ الجسم كما يصل على السلك، فيُلتقط أي تسريب من موضع لم يخطر لنا —
    رسالة خطأ تحمل المدخل، أو حقل تشخيص يُضاف لاحقاً بلا مراجعة أمنية.
    """
    secret = "Str0ng-Passphrase-42"
    monkeypatch.setattr(
        service, "login", _returning(_issued(_principal_for(SystemRole.READ_ONLY)))
    )

    response = await harness.post(
        "/auth/login", json={"username": "tester", "password": secret}
    )

    assert secret not in response.text


@pytest.mark.parametrize(
    ("error", "expected_status", "expected_slug"),
    [
        pytest.param(
            AccountLockedError("الحساب مقفل بعد محاولات فاشلة"),
            423,
            "account-locked",
            id="مقفل-مؤقتاً",
        ),
        pytest.param(
            AccountDisabledError("هذا الحساب معطَّل"),
            403,
            "account-disabled",
            id="معطَّل-إدارياً",
        ),
    ],
)
async def test_login_maps_each_service_refusal_to_its_own_status(
    harness: Harness,
    monkeypatch: pytest.MonkeyPatch,
    error: Exception,
    expected_status: int,
    expected_slug: str,
) -> None:
    """★ تمييز «مقفل» (423) عن «معطَّل» (403) — والفرق ليس تفصيلاً.

    الدمج كان يجعل الاثنين 401، فيعيد العميل المحاولة بلا توقّف: على حساب
    مقفل يُطيل القفل ويملأ سجل الدخول بمحاولات لا معنى لها، وعلى حساب معطَّل
    يدور بلا نهاية على اعتماد لن يعمل أصلاً. ومع 423 يقول العميل للمستخدم
    «انتظر 15 دقيقة» بدل «كلمة السر خطأ» — وهو فرق يمنع المستخدم من تكرار
    المحاولة حتى يدخل هو أيضاً في القفل.

    ⚠️ ولا ترويسة تحدٍّ على أيٍّ منهما: كلتاهما ليست 401، والاعتماد المُقدَّم
    ليس موضع الشك. راجع `test_a_forbidden_response_carries_no_authentication_challenge`.
    """
    monkeypatch.setattr(service, "login", _raising(error))

    response = await harness.post(
        "/auth/login", json={"username": "tester", "password": "whatever"}
    )

    assert response.status_code == expected_status
    assert response.json()["type"].endswith(f"/{expected_slug}")
    assert "WWW-Authenticate" not in response.headers


async def test_a_wrong_password_is_a_plain_401_that_reveals_nothing(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """⚠️ الردّ واحد لاسم غير موجود وكلمة سر خاطئة — فلا قناة تعداد حسابات.

    الرسالة المطابقة **مقصودة**: أي فارق في النصّ أو في رمز الحالة يجعل
    الـ API أداةً لمعرفة أي أسماء المستخدمين موجودة، وهي أول خطوة في أي
    هجوم تخمين. وتسوية الزمن (راجع القرار ٣ في `service.py`) تسدّ القناة
    نفسها من جهة القياس، فلا يبقى فرق يُقاس.
    """
    monkeypatch.setattr(
        service,
        "login",
        _raising(AuthenticationError("اسم المستخدم أو كلمة السر غير صحيحة")),
    )

    response = await harness.post(
        "/auth/login", json={"username": "no-such-user", "password": "whatever"}
    )

    assert response.status_code == 401
    assert response.json()["type"].endswith("/unauthorized")
    assert "no-such-user" not in response.text


async def test_login_accepts_a_password_below_the_current_policy(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """★ سياسة التعقيد **لا** تُفرض على الدخول — والفحص هنا يمنع «إصلاحاً» خاطئاً.

    السبب: السياسة تتغيّر. وكلمة سر قديمة سليمة صارت أقصر من الحدّ الجديد
    يجب أن تظلّ تُصادَق — وإلا صار رفع الحدّ الأدنى **قفلاً جماعياً** على كل
    حساب قديم، بلا مسار استرجاع: المسؤول نفسه يحتاج دخولاً ليغيّر كلمات
    السر، فإن كان حدّه القديم أقصر فقد أُغلق خارج المنصة هو أيضاً.

    ⚠️ ووجود الدالة البديلة هو ما يجعل هذا فحصاً لا استنتاجاً: لو فرضت أي
    طبقة السياسة قبل الخدمة، لرجع 422 ولم يُنادَ البديل.
    """
    monkeypatch.setattr(
        service, "login", _returning(_issued(_principal_for(SystemRole.READ_ONLY)))
    )

    response = await harness.post(
        "/auth/login", json={"username": "tester", "password": "old-short-pw"}
    )

    assert response.status_code == 200


async def test_an_empty_password_is_rejected_before_the_service(
    harness: Harness,
) -> None:
    """الحدّ الوحيد المفروض على الدخول: ألّا تكون فارغة.

    و`min_length=1` لا 3: محاولة باسم من حرفين يجب أن **تُسجَّل** كمحاولة
    فاشلة لا أن تُرفض بـ422 قبل التدقيق — وإلا صار المهاجم يختبر أسماءً
    بلا أن يترك أثراً واحداً في `login_audit`، وهو نفس ما تمنعه تسوية الزمن.
    """
    response = await harness.post("/auth/login", json={"username": "tester", "password": ""})

    assert response.status_code == 422
    assert response.json()["type"].endswith("/validation-failed")


# ═══════════════════════════════════════════════════════════════════
# التجديد: التدوير وكشف إعادة الاستخدام
# ═══════════════════════════════════════════════════════════════════
async def test_a_revoked_refresh_token_reports_invalid_token(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """★ تقديم رمز مُدوَّر ⇒ 401 بـ`token-invalid` — والرسالة تقول ما جرى.

    وهي أهمّ من رسالة 401 عادية: تقديم رمز مُبطَل إشارة **سرقة** لا خطأ
    مستخدم، وقد أُبطلت كل جلسات الحساب فعلاً عن قصد. ولو خرج الردّ عاماً
    لما عرف المستخدم أنه خرج من كل أجهزته، ولظنّ أن جلسات سليمة انقطعت
    بلا سبب — ثم أعاد الدخول في كل جهاز بلا أن يُخبر أحداً.

    و`error="invalid_token"` تقول للعميل أن **لا يحاول التجديد**، بخلاف
    `token-expired` التي تعني «جدّد عادي».
    """
    monkeypatch.setattr(
        service,
        "refresh",
        _raising(TokenInvalidError("رمز التجديد مُبطَل — أُبطلت كل جلسات هذا الحساب")),
    )

    response = await harness.post("/auth/refresh", json={"refresh_token": _REFRESH_TOKEN})

    assert response.status_code == 401
    assert response.json()["type"].endswith("/token-invalid")
    assert 'error="invalid_token"' in response.headers["WWW-Authenticate"]


async def test_an_expired_refresh_token_is_distinguishable_from_a_revoked_one(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """⚠️ انتهاء الصلاحية **حالة عادية**، وإعادة الاستخدام إنذار — والفرق مرئي.

    الأول يمرّ به كل مستخدم كل 8 ساعات ولم تُبطل إلا جلسته، والثاني أُبطلت
    له كل الجلسات. ودمجهما في استجابة واحدة كان يجعل العميل يعامل الحدث
    العادي كإنذار أمني، أو — وهو الأسوأ — يعامل الإنذار كحدث عادي فيُعيد
    الدخول بصمت والمهاجم ما زال داخل الجلسة.

    وعلّة `error_description` هنا تختلف أيضاً: العميل يعرف من الترويسة وحدها
    ما يفعل بلا قراءة الجسم.
    """
    monkeypatch.setattr(
        service, "refresh", _raising(TokenExpiredError("انتهت صلاحية رمز التجديد"))
    )

    response = await harness.post("/auth/refresh", json={"refresh_token": _REFRESH_TOKEN})

    assert response.status_code == 401
    assert response.json()["type"].endswith("/token-expired")
    assert response.headers["WWW-Authenticate"].endswith('"access token expired"')


async def test_rotation_returns_a_pair_whose_refresh_token_is_the_new_one(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """التدوير يُعيد زوجاً جديداً — والرمز المُعاد هو **الجديد** لا القديم.

    ⚠️ الفحص هنا يحتاج مقارنةً لا وجوداً: لو أعاد الراوتر الرمز المُرسَل
    كما هو (`payload.refresh_token`) بدل ناتج الخدمة، لبدا الردّ سليماً
    تماماً — رمز تجديد صالح الشكل — بينما التدوير لم يحدث، والرمز المُبطَل
    يبقى في يد العميل فتقع عنده «إعادة الاستخدام» في التجديد التالي وتُبطل
    كل جلساته بلا سبب. عطل يظهر بعد خطوة، في موضع لا يشير إليه.
    """
    rotated = IssuedAuth(
        principal=_principal_for(SystemRole.READ_ONLY),
        access_token="new.access.token",
        refresh_token="N" * 43,
        expires_in=900,
    )
    monkeypatch.setattr(service, "refresh", _returning(rotated))

    response = await harness.post("/auth/refresh", json={"refresh_token": _REFRESH_TOKEN})

    assert response.status_code == 200
    assert response.json()["refresh_token"] == "N" * 43
    assert response.json()["refresh_token"] != _REFRESH_TOKEN


# ═══════════════════════════════════════════════════════════════════
# الهوية والجلسات
# ═══════════════════════════════════════════════════════════════════
async def test_me_reports_the_permissions_of_the_acting_principal(
    harness: Harness,
) -> None:
    """⚠️ الصلاحيات تُقرأ في **كل** نداء لا من التوكن.

    الفرق عملي: لو كانت مضمَّنة في التوكن لبقي حقل `permissions` يعرض
    صلاحيات مسحوبة حتى انتهاء الرمز — أي 15 دقيقة تعرض فيها الواجهة أزراراً
    لا تعمل، وترفضها الـ API بـ403. وإخفاء الأزرار خير من إظهارها معطّلة،
    لأن الثاني يجعل المستخدم يظنّ أن المنصة معطوبة.
    """
    principal = _principal_for(SystemRole.AUDITOR)
    harness.act_as(principal)

    response = await harness.get("/auth/me")

    assert response.status_code == 200
    body = response.json()
    assert body["id"] == str(principal.user_id)
    assert body["roles"] == ["Auditor"]
    assert sorted(body["permissions"]) == sorted(principal.permissions)
    assert body["is_unrestricted"] is True
    assert body["data_scope_group_ids"] is None


async def test_a_restricted_principal_round_trips_its_actual_scope(
    harness: Harness,
) -> None:
    """⚠️ `is_unrestricted` و`data_scope_group_ids` يجب أن **يتصادقا**.

    `null` تعني «بلا قيد» و`[]` تعني «لا يرى شيئاً»، وهما نقيضان. فلو أعادت
    الاستجابة `data_scope_group_ids: null` عن دور مقيَّد، لَعرضت الواجهة له
    كل الأصول — لأن الحجب الفعلي يجري في الاستعلام (الفشل المُغلق)، لكن
    الواجهة تبني قائمتها من الإشارة، فتلك الإشارة هي كل ما يمنع العرض.

    ⚠️ ويُفحَص **التطابق التام** مع المجموعة، لا مجرّد `is not None`:
    الفحص الضعيف كان يمرّ على قائمة مجموعات مُشوَّهة أو ناقصة، وهي بالضبط
    الحالة التي تحجب عن الدور أصولاً يملكها.
    """
    group = uuid.uuid4()
    harness.act_as(_principal_for(SystemRole.READ_ONLY, scope=frozenset({group})))

    response = await harness.get("/auth/me")

    assert response.status_code == 200
    body = response.json()
    assert body["is_unrestricted"] is False
    assert body["data_scope_group_ids"] == [str(group)]


async def test_sessions_are_scoped_to_the_caller_and_take_no_user_id(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """★ IDOR في قراءة الجلسات — ممتنع **بحكم البناء** لا بحكم الفحص.

    أوّل ما يجرّبه مراجع أمني: هل أستطيع تمرير مُعرّف مستخدم آخر؟ والجواب
    أن المسار **لا يقبل** مُعرّفاً أصلاً؛ المصدر الوحيد هو `principal`،
    فمُعرّف المستخدم لا يمرّ في أي وسيط.

    ⚠️ ويُمرَّر `?user_id=` في الطلب عمداً: لو أُضيف الوسيط يوماً ليُقرأ منه،
    لسقط هذا الاختبار هنا بدل أن يُكتشف في مراجعة. والفحص على ما **وصل إلى
    الخدمة** لا على الاستجابة وحدها، لأن استجابةً فارغة لا تُثبت أي مُعرّف
    استُعمل.
    """
    principal = _principal_for(SystemRole.READ_ONLY)
    harness.act_as(principal)
    others = uuid.uuid4()
    seen: list[uuid.UUID] = []

    async def _list_sessions(session: Any, *, principal: Principal) -> list[Any]:
        seen.append(principal.user_id)
        return []

    monkeypatch.setattr(service, "list_sessions", _list_sessions)

    response = await harness.get("/auth/sessions", params={"user_id": str(others)})

    assert response.status_code == 200
    assert response.json() == {"items": [], "total": 0}
    assert seen == [principal.user_id]
    assert others not in seen


async def test_revoking_another_users_session_is_a_404_not_a_403(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """⚠️ 404 لا 403 — لأن 403 **تُثبت وجود** جلسة لا يملكها الطالب.

    من يجرّب مُعرّفات عشوائية يتعلّم من 403 أيّها موجود، ومع 404 لا يتعلّم
    شيئاً. وهذا منطق `revoke_session` نفسه، والفحص هنا للتأكد من أن الراوتر
    **لا يُترجمها إلى شيء آخر** — وهو ما يقع فعلاً لو مُرّرت الاستجابة كما
    هي: مسار يردّ 404 ثم يُعيد `LogoutResponse(revoked=1)`، فيرى العميل
    «نجح» بينما لم يُبطَل شيء.
    """
    harness.act_as_role(SystemRole.READ_ONLY)
    monkeypatch.setattr(
        service, "revoke_session", _raising(NotFoundError("الجلسة غير موجودة"))
    )

    response = await harness.delete(f"/auth/sessions/{uuid.uuid4()}")

    assert response.status_code == 404
    assert response.json()["type"].endswith("/not-found")


# ═══════════════════════════════════════════════════════════════════
# الخروج وتغيير كلمة السر
# ═══════════════════════════════════════════════════════════════════
async def test_logout_returns_how_many_sessions_were_revoked(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """العدد يُعاد لأن `all_sessions` قد يُبطل أكثر من واحدة، والمستخدم يحتاج
    أن يعرف أن «الخروج من كل الأجهزة» نفّذ ما طلبه فعلاً — وهو إجراء يتّخذه
    عند الشك في تسرّب رمز، فإجابته بلا عدد تُبقيه شاكّاً."""

    async def _logout(session: Any, **kwargs: Any) -> int:
        return 3

    harness.act_as_role(SystemRole.READ_ONLY)
    monkeypatch.setattr(service, "logout", _logout)

    response = await harness.post(
        "/auth/logout", json={"refresh_token": _REFRESH_TOKEN, "all_sessions": True}
    )

    assert response.status_code == 200
    assert response.json() == {"revoked": 3}


async def test_logout_without_an_access_token_is_refused(harness: Harness) -> None:
    """⚠️ الخروج يلزمه رمز وصول صالح — وإن كان رمز التجديد مجهولاً لا يُرفض.

    الحدّان مختلفان عن قصد: رمز تجديد مجهول يعني «الجلسة انتهت أصلاً»، ورفضه
    يُبقي مسار «انسَ الخروج» عالقاً فيبقى المستخدم في جلسة لا يملك إبطالها.
    أما غياب رمز الوصول فطلب بلا هوية، ولا شيء يُبطَل لأجله.
    """
    harness.anonymous()

    response = await harness.post("/auth/logout", json={"refresh_token": _REFRESH_TOKEN})

    assert response.status_code == 401


async def test_a_weak_new_password_returns_every_reason_in_errors(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """★ قائمة الأسباب تصل العميل حقلاً بحقل — لا رسالة واحدة مجمّعة.

    ⚠️ هذا اختيار قابلية استخدام له أثر أمني: رفض يقول «كلمة السر ضعيفة»
    يترك المستخدم يخمّن أي شرط أخفق، فيكرّر المحاولة نفسها مرات — وكل تكرار
    فرصة إضافية لاختيار كلمة سر تُكتب على ورقة أو تُلصق في ملف. والقائمة
    تُغلق الحلقة في محاولة واحدة، وهي أيضاً ما يجعل الواجهة تعرض الشرط
    الناقص بجانب حقله.

    ⚠️ ويفشل هذا الاختبار لو نُقلت الأسباب من `extra["errors"]` إلى `detail`
    نصاً: المعالج يقرأ `extra["errors"]`، وهي القناة التي تجعل القائمة
    **تُبنى وتُهمَل** لو نُسي ذلك السطر في `exceptions.py`.
    """
    harness.act_as_role(SystemRole.READ_ONLY)
    monkeypatch.setattr(
        service,
        "change_password",
        _raising(
            PasswordPolicyError(
                ["الطول أقل من 12 حرفاً", "لا تحوي إلا صنفاً واحداً من الأحرف"]
            )
        ),
    )

    response = await harness.post(
        "/auth/change-password",
        json={"current_password": "old-pw", "new_password": "short"},
    )

    assert response.status_code == 422
    body = response.json()
    assert body["type"].endswith("/password-policy")
    messages = [item["message"] for item in body["errors"]]
    assert len(messages) == 2
    assert all(item["field"] == "password" for item in body["errors"])
    # ولا الجديدة ولا الحالية تظهر في الردّ. وهما هنا نصّان عاديّان تماماً
    # فيُفحَصان كما هما — بلا حيلة `replace` تُزيل ما تبحث عنه ثم تؤكّد غيابه.
    assert "short" not in response.text
    assert "old-pw" not in response.text


async def test_a_wrong_current_password_returns_401_not_a_lockout(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """⚠️ الرفض 401 لا 423، والمهمّ أن **عدّاد القفل لا يُغذّى**.

    الفاعل مُصادَق بالفعل (يملك رمز وصول صالحاً)، فالمشكلة في الطلب لا في
    الهوية. والأهمّ: تغذية العدّاد هنا كانت تمنح حاملَ **رمز مسروق** قدرةً
    على قفل صاحب الحساب بـ5 طلبات إلى هذه النقطة — أي تحويل مسار تغيير كلمة
    السر، وهو الإجراء المتّخذ عند الشك في تسرّب الرمز، إلى أداة حرمان من
    الخدمة ضد صاحب الحساب نفسه. راجع `_record_password_failure`.
    """
    harness.act_as_role(SystemRole.READ_ONLY)
    monkeypatch.setattr(
        service,
        "change_password",
        _raising(AuthenticationError("كلمة السر الحالية غير صحيحة")),
    )

    response = await harness.post(
        "/auth/change-password",
        json={"current_password": "wrong", "new_password": "Str0ng-Passphrase-42"},
    )

    assert response.status_code == 401


async def test_change_password_requires_the_current_password_field(
    harness: Harness,
) -> None:
    """⚠️ غياب الحقل يجب أن يكون 422 — لا مروراً بقيمة `None` ولا 500.

    وهذا الفحص يحرس **بنية الطلب** لا سلوكه: لو صار `current_password`
    اختيارياً بقيمة افتراضية، لصار رمزٌ مسروق وحده كافياً لتغيير كلمة السر
    وقفل صاحب الحساب خارجاً إلى الأبد — أغلى عطل مقابل أرخص دفاع ممكن
    (مقارنة هاش واحدة على مسار نادر).
    """
    harness.act_as_role(SystemRole.READ_ONLY)

    response = await harness.post(
        "/auth/change-password", json={"new_password": "Str0ng-Passphrase-42"}
    )

    assert response.status_code == 422
    fields = [item["field"] for item in response.json()["errors"]]
    assert any("current_password" in field for field in fields)
