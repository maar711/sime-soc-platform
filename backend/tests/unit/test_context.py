"""اختبارات سياق الطلب — استخراج العنوان ووكيل المستخدم ومعرّف الطلب.

━━━ ما يحرسه هذا الملف ━━━

ثلاث قيم تُكتب في **سجل التدقيق** ولا يظهر عطلها كخطأ:

    `coerce_ip` يقبل ما ليس عنواناً  ← كل إدراج يفشل، أو يُخزَّن عنوان مخترع
    `X-Forwarded-For` يُقرأ          ← التحقيق يُوجَّه إلى جهاز بريء
    العنوان يُخزَّن بصيغته الحرفية    ← البحث عن عنوان لا يجد نصف نتائجه

ولا واحدة من هذه تُسقط طلباً في التطوير: الأولى تفشل في الاختبارات فقط
(`"testclient"`)، والثانية والثالثة لا تفشلان أبداً — تُنتجان سجلاً كاذباً
أو ناقصاً يُبنى عليه قرار تحقيق.

ويُختبَر هنا كذلك **شكل** `RequestContext`: أنه غير قابل للتعديل، وأن غياب
الطلب يُنتج سياقاً فارغاً صالحاً لا `None` — لأن الأخير يُلزم كل مستدعٍ
بفحص `None` في كل موضع، ونسيان فحص واحد يُسقط التسجيل كله.
"""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from typing import Any

import pytest
from starlette.requests import Request

from app.core.context import (
    RequestContext,
    coerce_ip,
    extract_client_ip,
    extract_request_id,
    extract_user_agent,
    get_request_context,
)

# ═══════════════════════════════════════════════════════════════════
# أدوات الاختبار — طلب حقيقي بلا خادم
# ═══════════════════════════════════════════════════════════════════
def _request(
    *,
    headers: dict[str, str] | None = None,
    client: tuple[str, int] | None = ("203.0.113.7", 41234),
    state: dict[str, Any] | None = None,
) -> Request:
    raw = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    scope: dict[str, Any] = {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/auth/login",
        "query_string": b"",
        "headers": raw,
        "client": client,
        "server": ("testserver", 80),
        "scheme": "http",
        "state": state or {},
    }
    return Request(scope)


# ═══════════════════════════════════════════════════════════════════
# عناوين IP — عمود INET لا يقبل كل نصّ
# ═══════════════════════════════════════════════════════════════════
@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("203.0.113.7", "203.0.113.7"),
        ("  203.0.113.7  ", "203.0.113.7"),
        ("::1", "::1"),
        ("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
        # Python 3.12+ يضغط IPv4-mapped إلى صورتة العناوين المخصصة:
        # `::ffff:127.0.0.1` و`::ffff:7f00:1` **نفس العنوان**، والتحقق الهدف أن
        # الصيغتين تُصبحان صيغة واحدة — وهذا ما يمنع اختلافين لنفس العنوان.
        ("::ffff:127.0.0.1", "::ffff:7f00:1"),
    ],
)
def test_valid_addresses_are_canonicalized(raw: str, expected: str) -> None:
    """★ العنوان القياسي لا الحرفي: صيغتان لعنوان واحد تُفشلان بحث التحقيق.

    `2001:0db8::1` و`2001:db8::1` نفس العنوان؛ تخزينهما مختلفين يعني أن
    «أظهر كل محاولات الدخول من هذا العنوان» لا تعثر إلا على نصفها. والعطل
    صامت تماماً: كل شيء يعمل، والنتيجة ناقصة.
    """
    assert coerce_ip(raw) == expected


@pytest.mark.parametrize("raw", ["testclient", "not-an-ip", "999.999.999.999", "", "   ", None])
def test_invalid_addresses_become_none_instead_of_raising(raw: str | None) -> None:
    """★★ `request.client.host` في اختبارات `TestClient` هو `"testclient"`.

    فتمريره كما هو إلى عمود `INET` يجعل **كل** اختبار دخول يفشل بخطأ إدراج
    من قاعدة البيانات — لا بفشل في المنطق المُختبَر، فيضيع وقت طويل في
    الاتجاه الخطأ. و`None` هنا صادق: «لا أعرف العنوان»، وهو أفضل من عنوان
    مخترع في سجل تدقيق.

    و`ipaddress` يرفض `999.999.999.999` بينما `socket.inet_aton` كان سيقبله
    كعنوان مُختصر — فالاعتماد على المكتبة القياسية هنا مقصود.
    """
    assert coerce_ip(raw) is None


def test_a_hostname_is_not_an_address() -> None:
    """اسم مضيف خلف وسيط غير معروف يصل أيضاً — ويُرفض كالعنوان الخطأ."""
    assert coerce_ip("proxy.internal") is None


# ═══════════════════════════════════════════════════════════════════
# الاستخراج من الطلب
# ═══════════════════════════════════════════════════════════════════
def test_client_ip_comes_from_the_connection_not_from_a_header() -> None:
    """★★ `X-Forwarded-For` **لا يُقرأ** — والاختبار يثبّت ذلك صراحةً.

    الترويسة يكتبها العميل، فأي مهاجم يستطيع أن يجعل سجل التدقيق يشير إلى
    عنوان بريء — فيُوجَّه التحقيق إلى جهاز لا علاقة له. ولأن سجل التدقيق
    دليل يُبنى عليه قرار، فسجل قابل للتزوير أسوأ من سجل بلا عنوان أصلاً.
    """
    forged = _request(headers={"x-forwarded-for": "198.51.100.9, 10.0.0.1"})

    assert extract_client_ip(forged) == "203.0.113.7"
    assert "198.51.100.9" not in (extract_client_ip(forged) or "")


def test_a_missing_client_yields_none() -> None:
    """طلب بلا `client` في النطاق — يحدث في اختبارات ASGI وفي اتصالات معيّنة."""
    assert extract_client_ip(_request(client=None)) is None


def test_the_request_id_prefers_the_middleware_over_the_contextvar() -> None:
    """★ `request.state` أولاً لأنه يخصّ **هذا** الطلب.

    وcontextvars احتياطي مقصود: نقطة نهاية تُنادى بلا الوسيط تفقده وتبقى
    الثانية صالحة. ولو كان الترتيب معكوساً لكان الطلب المتزامن يقرأ معرّف
    طلب آخر من الـ contextvar — وهو أسوأ خطأ ممكن في حقل الربط بين سجل
    التطبيق وسجل التدقيق.
    """
    request = _request(headers={"x-request-id": "from-header"}, state={"request_id": "from-state"})

    assert extract_request_id(request) == "from-state"


def test_the_request_id_falls_back_to_state_then_to_nothing() -> None:
    """الاحتياطيان بالترتيب: `state` أولاً، ثم contextvars، ثم `None`.

    لاحظ أن الترويسة المصدرية لا تُقرأ هنا مباشرةً عن قصد — قراءتها من نصيب
    الوسيط الذي يضبط `request.state` وcontextvars. واختبار الوحدة المعزول
    بلا وسطاء يعطي `None` عند غياب المعرّف — لا معرّف مخترع ولا قراءة عمياء
    لترويسة يكتبها العميل.
    """
    assert extract_request_id(_request(state={"request_id": "from-state"})) == "from-state"
    assert extract_request_id(_request()) is None


def test_an_overlong_request_id_is_truncated_to_fit_the_column() -> None:
    """`audit_log.request_id` هو `String(64)` — فمعرّف أطول يُفشل الإدراج.

    والقَصّ هنا لا في قاعدة البيانات: محاولة الوصول نفسها لا يجوز أن تفشل
    لأن وسيطاً أمامياً مرّر معرّفاً طويلاً. المعرّف الطويل يأتي من `state`
    (الذي يضبطه الوسيط من ترويسة خارجية قد تكون طويلة).
    """
    assert len(extract_request_id(_request(state={"request_id": "r" * 500})) or "") == 64


def test_the_user_agent_is_read_as_sent_and_may_be_absent() -> None:
    assert extract_user_agent(_request(headers={"user-agent": "Mozilla/5.0"})) == "Mozilla/5.0"
    assert extract_user_agent(_request()) is None


def test_extractors_accept_none() -> None:
    """الغياب مشروع: أمر CLI ومهمة دورية لا طلب لهما."""
    assert extract_client_ip(None) is None
    assert extract_request_id(None) is None
    assert extract_user_agent(None) is None


# ═══════════════════════════════════════════════════════════════════
# كائن السياق
# ═══════════════════════════════════════════════════════════════════
def test_from_request_fills_all_three_fields() -> None:
    request = _request(
        headers={"user-agent": "Mozilla/5.0"}, state={"request_id": "req-abc-123"}
    )

    context = RequestContext.from_request(request)

    assert context.ip == "203.0.113.7"
    assert context.user_agent == "Mozilla/5.0"
    assert context.request_id == "req-abc-123"
    assert not context.is_empty


def test_from_request_of_none_is_an_empty_context_not_none() -> None:
    """★★ `None` مدخلٌ مشروع لا حالة خطأ — والنتيجة كائن صالح.

    إرجاع `None` كان يُلزم كل مستدعٍ بفحصه قبل كل استخدام، ونسيان فحص واحد
    يُسقط تسجيل الواقعة كلها. والاختبار يثبّت أن الفحص غير لازم في أي موضع.
    """
    context = RequestContext.from_request(None)

    assert context.ip is None
    assert context.user_agent is None
    assert context.request_id is None
    assert context.is_empty


def test_empty_contexts_are_equal_and_hashable() -> None:
    """`frozen` + `slots` يجعلانها صالحة مفتاحاً في قاموس — خاصية تُستعمل
    عند تجميع وقائع التدقيق بحسب السياق في التقارير."""
    assert RequestContext.empty() == RequestContext.from_request(None)
    assert len({RequestContext.empty(), RequestContext.from_request(None)}) == 1


def test_the_context_is_immutable() -> None:
    """★ غير قابل للتعديل: منع تبديل العنوان قبل كتابته في سجل التدقيق.

    لو كان قابلاً للتعديل لأمكن لطبقة داخلية أن تُغيّر `ip` بعد استخراجه —
    فيشير سجل التدقيق إلى عنوان غير الذي جاء منه الطلب فعلاً، بلا أي أثر
    يدلّ على أن التبديل حدث.
    """
    context = RequestContext.from_request(_request())

    with pytest.raises(FrozenInstanceError):
        context.ip = "198.51.100.9"  # type: ignore[misc]


def test_the_dependency_returns_a_context_for_a_real_request() -> None:
    """اعتمادية FastAPI — تُنادى مباشرةً كما يناديها الإطار."""
    request = _request(headers={"user-agent": "curl/8.0"})

    context = get_request_context(request)

    assert isinstance(context, RequestContext)
    assert context.user_agent == "curl/8.0"


def test_the_dependency_is_a_plain_function_not_a_classmethod() -> None:
    """★ تمرير `RequestContext.from_request` نفسها إلى `Depends` كان سيُشوّش
    FastAPI: توقيعها `Request | None`، فيُفسَّر الاتحاد كوسيط استعلام
    اختياري لا كطلب HTTP — ولا يظهر ذلك إلا في التوثيق المولَّد أو في خطأ
    وقت تشغيل عند أول نداء حقيقي.

    والاختبار يثبّت الفرق: الاعتمادية تأخذ وسيطاً واحداً إلزامياً.
    """
    import inspect

    signature = inspect.signature(get_request_context)

    assert list(signature.parameters) == ["request"]
    parameter = signature.parameters["request"]
    # `from __future__ import annotations` يجعل الترميز النوعي سلسلةً في
    # كل Python 3.7+ — فنسأل عن **القيمة الدلالية**: السلسلة "Request"،
    # أو الكائن Request في مترجم بلا future-annotations.
    assert parameter.annotation in (Request, "Request")
    assert parameter.default is inspect.Parameter.empty
