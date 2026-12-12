"""سياق الطلب: عنوان العميل ومعرّف الطلب ووكيل المستخدم.

━━━ لماذا ملف مستقلّ؟ ━━━

لأن هذه القيم يحتاجها موضعان لا يعرف أحدهما الآخر:

    core/audit.py          يكتبها في `login_audit` و`audit_log`
    core/dependencies.py   يبنيها من `Request` ليُمرّرها إلى الخدمات

ولو وُضعت في أحدهما لاستورد الآخر منه — وكانت دورة استيراد حقيقية لا
نظرية، لأن `audit` يحتاج `dependencies` أيضاً. الملف المستقلّ يقطع الدورة
بلا حيلة تأجيل استيراد.

━━━ ⚠️ والقيمة العملية الأكبر: الخدمات لا ترى `Request` ━━━

توقيع خدمة كـ`login(session, username, password, context: RequestContext)`
قابل للاختبار ببناء كائن من ثلاثة حقول. ولو كان التوقيع `request: Request`
لاحتاج كل اختبار وحدة بناء نطاق ASGI كامل — أو تمرير `None` وفقدان تغطية
مسار استخراج العنوان أصلاً.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Annotated

import structlog
from fastapi import Depends, Request

# أطوال الأعمدة — حدود قصّ لا تعريف. `audit_log.request_id` هو `String(64)`،
# فمعرّف أطول يُفشل الإدراج بـ`StringDataRightTruncation` — أي أن الطلب نفسه
# يفشل لأن مُعرّفه طويل. القصّ هنا يجعل الطلب ينجو.
_REQUEST_ID_MAX = 64


def coerce_ip(value: str | None) -> str | None:
    """يُعيد IP بشكل صالح لعمود `INET`، أو `None`.

    ━━━ لماذا التحقّق قبل الإدراج؟ ━━━

    لأن `INET` يرفض ما ليس عنواناً، و`request.client.host` ليس عنواناً دائماً:
    في الاختبارات يكون `"testclient"`، وخلف وسيط غير معروف قد يكون اسم مضيف.
    وتمريره كما هو يُحوّل تسجيل الدخول — في كل بيئة اختبار — إلى خطأ إدراج
    من قاعدة البيانات. أما `None` فيعني «لا أعرف العنوان»، وهو صادق.

    والقيمة تُعاد **مُقنَّنة** (`.compressed`) لا كما جاءت: `2001:0db8::1` و
    `2001:db8::1` عنوان واحد، وتخزينهما مختلفين يجعل بحث التحقيق يفشل في
    العثور على أحدهما.

    ⚠️ **`X-Forwarded-For` لا يُقرأ عن قصد.** الترويسة يكتبها العميل، فأي
    مهاجم يستطيع أن يجعل سجل التدقيق يشير إلى عنوان بريء. وسجل دخول قابل
    للتزوير أسوأ من سجل بلا عنوان — لأن الأول يُبنى عليه قرار. والتفعيل
    الصحيح مستقبلاً يحتاج قائمة وكلاء موثوقين معلَنة في الإعداد، لا قراءة
    الترويسة لمجرّد وجودها.
    """
    if not value:
        return None
    try:
        return ipaddress.ip_address(value.strip()).compressed
    except ValueError:
        return None


def extract_client_ip(request: Request | None) -> str | None:
    """عنوان الاتصال — لا ترويسة. راجع `coerce_ip` للسبب."""
    if request is None or request.client is None:
        return None
    return coerce_ip(request.client.host)


def extract_request_id(request: Request | None) -> str | None:
    """`X-Request-ID` — مفتاح الربط بين صفّ التدقيق وسجلات التطبيق.

    المصدران بالترتيب: `request.state` الذي يضبطه الوسيط، ثم contextvars.
    والثاني احتياطي مقصود: نقطة نهاية تُنادى بلا الوسيط (اختبار مباشر) تفقد
    الأول وتبقى الثانية صالحة — فلا يصير الربط مشروطاً بمسار التنفيذ.
    """
    if request is None:
        return None

    from_state = getattr(request.state, "request_id", None)
    if from_state:
        return str(from_state)[:_REQUEST_ID_MAX]

    from_context = structlog.contextvars.get_contextvars().get("request_id")
    return str(from_context)[:_REQUEST_ID_MAX] if from_context else None


def extract_user_agent(request: Request | None) -> str | None:
    if request is None:
        return None
    return request.headers.get("user-agent")


@dataclass(frozen=True, slots=True)
class RequestContext:
    """البيانات الثلاثة التي تُنسب إليها الواقعة: من أي عنوان، ومن أي عميل،
    وفي أي طلب.

    كائن **غير قابل للتعديل**: يُبنى مرة عند حدود الطلب ويُمرَّر للأسفل، ولو
    كان قابلاً للتعديل لأمكن لطبقة داخلية أن تغيّر عنوان العميل قبل أن يُكتب
    في سجل التدقيق — وهو العطل الوحيد الذي يجعل السجل يشير إلى المهاجم خطأً.
    """

    ip: str | None = None
    user_agent: str | None = None
    request_id: str | None = None

    @classmethod
    def from_request(cls, request: Request | None) -> RequestContext:
        """يبني السياق من طلب — أو سياقاً فارغاً إن غاب الطلب.

        `None` مدخلٌ مشروع لا حالة خطأ: أمر CLI ومهمة دورية يكتبان في سجل
        التدقيق بلا طلب HTTP. إرجاع `RequestContext()` فارغ بدل `None` يُعفي
        كل مستدعٍ من فحص `None` قبل كل استخدام.
        """
        if request is None:
            return cls()
        return cls(
            ip=extract_client_ip(request),
            user_agent=extract_user_agent(request),
            request_id=extract_request_id(request),
        )

    @classmethod
    def empty(cls) -> RequestContext:
        """للفعل غير المرتبط بطلب: مهمة دورية، أمر CLI، تسليم آلي."""
        return cls()

    @property
    def is_empty(self) -> bool:
        return self.ip is None and self.user_agent is None and self.request_id is None


def get_request_context(request: Request) -> RequestContext:
    """اعتمادية FastAPI — دالة عادية لا `classmethod`.

    ⚠️ تمرير `RequestContext.from_request` نفسها إلى `Depends` كان سيُشوّش
    FastAPI: توقيعها `Request | None`، فيُفسَّر الاتحاد كوسيط استعلام اختياري
    لا كطلب HTTP. الدالة هنا تأخذ `Request` وحدها، فيُحقَن بلا التباس.
    """
    return RequestContext.from_request(request)


RequestContextDep = Annotated[RequestContext, Depends(get_request_context)]
"""سياق الطلب كاعتمادية — للحالات التي تحتاج عنوان العميل ومعرّف الطلب."""
