"""اختبارات توليد UUIDv7 — تُنفَّذ بلا قاعدة بيانات ولا خدمات.

هذه الاختبارات لا تتحقّق من «أن الدالة تُرجع مُعرّفاً» — ذلك يُرى بنداء
واحد. تتحقّق من **الخصائص التي بُني عليها قرار المفتاح الأساسي**، وكل خاصية
منها لو سقطت لسقط معها سبب اختيار UUIDv7:

    بتات الإصدار والنوع  ← المُعرّف مُطابق لـ RFC 9562 لا مجرّد رقم عشوائي
    الترتيب المعجمي      ← عليه يقوم الترقيم بالمؤشر (Cursor Pagination)
    عدم التكرار          ← عليه يقوم الإدراج بلا تصادم
    العدّاد عند التصادم  ← عليه يقوم الترتيب **الكامل** داخل المللي ثانية
"""

from __future__ import annotations

import re
import time
import uuid

import pytest

from app.db import ids

_UUID7_PATTERN = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)


# ═══════════════════════════════════════════════════════════════════
# مطابقة RFC 9562
# ═══════════════════════════════════════════════════════════════════
def test_version_and_variant_bits() -> None:
    """نصف البتات (7) والنوع (RFC 4122) — وهما ما يجعلانه UUIDv7 فعلاً."""
    for _ in range(50):
        value = ids.uuid7()
        assert value.version == 7
        assert value.variant == uuid.RFC_4122


def test_string_shape_is_uuid7() -> None:
    """الشكل النصّي نفسه: النصف السابع `7` والنوع في `[89ab]`.

    ⚠️ فحص نصّي لا فحص بتّي، وهو **مقصود لا تكرار**: قاعدة البيانات تُخزّن
    القيمة، والواجهة تُظهر النص. مُعرّف صحيح البتات ونصّه مشوّه (بترميز
    مختلف مثلاً) كان يمرّ من الفحص البتّي ويفشل عند أول طلب في المسار.
    """
    for _ in range(20):
        assert _UUID7_PATTERN.match(ids.uuid7_str()), ids.uuid7_str()


def test_is_uuid7_rejects_other_versions() -> None:
    """الفحص يميّز الإصدارات — وإلا صار فحصاً بلا معنى."""
    assert ids.is_uuid7(ids.uuid7())
    assert not ids.is_uuid7(uuid.uuid4())
    assert not ids.is_uuid7(uuid.uuid1())


def test_timestamp_round_trips_to_now() -> None:
    """أول 48 بتاً هي زمن الإنشاء فعلاً — لا بتات مركونة.

    لو نُسيت إزاحة البتات (`<< 80`) لبقيت المُعرّفات «صحيحة» في كل فحص
    آخر، وفقدنا محلّية الفهرس (Index Locality) التي هي سبب وجود UUIDv7
    من أصله. فحص الزمن هو ما يكشف خطأً لا يكشفه فحص البتات.
    """
    before_ms = time.time_ns() // 1_000_000
    value = ids.uuid7()
    after_ms = time.time_ns() // 1_000_000

    embedded_ms = value.int >> 80
    assert before_ms <= embedded_ms <= after_ms


# ═══════════════════════════════════════════════════════════════════
# ★ الترتيب — الخاصية التي يقوم عليها الترقيم بالمؤشر
# ═══════════════════════════════════════════════════════════════════
def test_lexicographic_order_equals_creation_order() -> None:
    """★ الترتيب المعجمي للنص = الترتيب الزمني للإنشاء، **دائماً**.

    هذا هو الاختبار الذي يحمي `/events` و`/audit/logins` من ضياع صف بين
    صفحتين أو تكرار صف. وهو لا يُختبر بعدّاد مشترك: التوليد هنا يجري في
    نفس المللي ثانية عادةً، فيقع العبء كله على العدّاد — فإن سقط ترتيبه
    سقط الاختبار.
    """
    generated = [ids.uuid7_str() for _ in range(2000)]

    assert generated == sorted(generated), (
        "الترتيب المعجمي خالف ترتيب الإنشاء — الترقيم بالمؤشر سيُسقط صفوفاً أو يكرّرها"
    )


def test_ids_are_unique_under_burst() -> None:
    """٢٠ ألف مُعرّف بلا تكرار — يختبر العدّاد داخل المللي ثانية الواحدة."""
    generated = {ids.uuid7() for _ in range(20_000)}
    assert len(generated) == 20_000


def test_counter_overflow_borrows_next_millisecond(monkeypatch: pytest.MonkeyPatch) -> None:
    """★ فرع الفائض: نادر في التشغيل العادي، ولهذا يُختبَر صناعياً.

    العدّاد 12 بتاً (4096 قيمة). إن استُنفد داخل المللي ثانية نفسها،
    يستعير المُعرّف المللي ثانية التالية **بدل** إعادة تدوير العدّاد —
    وإلا تكرّر مُعرّف وتصادم الإدراج. الفرع لا يُنفَّذ عملياً إلا تحت حمل
    4000 مُعرّف/مللي ثانية، فتركه بلا اختبار يعني تركه بلا تحقّق أبداً.
    """
    frozen_ms = 1_700_000_000_000
    monkeypatch.setattr(ids, "_COUNTER_MAX", 2)
    monkeypatch.setattr(ids.time, "time_ns", lambda: frozen_ms * 1_000_000)

    generated = [ids.uuid7_str() for _ in range(10)]

    assert generated == sorted(generated), "الفائض كسر الترتيب"
    assert len(set(generated)) == 10, "الفائض أعاد تدوير العدّاد فتكرّر مُعرّف"


def test_order_survives_backward_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """ساعة النظام تراجعت (مزامنة NTP) — الترتيب لا يتراجع معها.

    بلا هذا الضمان، يعود مُعرّف أحدث أصغرَ من مُعرّف أقدم، فيظهر الحدث
    الجديد في صفحة سابقة من `/events`. وهو عطل يُبحث عنه في الاستعلامات
    بينما سببه في توليد المُعرّف.
    """
    monkeypatch.setattr(ids.time, "time_ns", lambda: 1_700_000_000_000 * 1_000_000)
    first = ids.uuid7()

    # الساعة تراجعت ثانية كاملة
    monkeypatch.setattr(ids.time, "time_ns", lambda: 1_699_999_999_000 * 1_000_000)
    second = ids.uuid7()

    assert second.int > first.int, "تراجع الساعة كسر ترتيب المُعرّفات"
