"""مطابقة ملفات السياسة الملتزَمة لما ينتجه الكود.

━━━ ما يحرسه هذا الملف ━━━

`authentication/policies/*.yml` و`config/token.yml` **ليست** مصدر السياسة،
بل مشتقّة منه: `constants.py` و`ROLE_PERMISSION_MATRIX`. وهي موجودة لتُراجَع
بالعين — وهذا بالضبط سبب الحاجة إلى حارس: ملف يقرؤه إنسان ولا يتحقّق منه
حاسوب يصير وثيقة قديمة تُقرأ كأنها صحيحة.

فالاختبار هنا يقارن الملفات الملتزَمة بما ينتجه المولّد **الآن**. وأي فرق
يعني أحد أمرين، وكلاهما يجب أن يُوقف العمل:

  (١) عُدِّل الكود ولم يُعَد التوليد — فالملف يصف سياسة لم تعد قائمة
  (٢) عُدِّل الملف باليد — والتعديل يُمحى عند أول توليد، فلا أثر له أصلاً

━━━ ⚠️ ولماذا المقارنة على **المُفكَّك** لا على النصّ؟ ━━━

لأن المقارنة النصّية تربط الاختبار بتنسيق مُصدِّر YAML: ترقية المكتبة
تُغيّر الإزاحة أو موضع الاقتباس، فيفشل الاختبار بلا أن يتغيّر **معنى** حرف
واحد — ويصير «أصلح الاختبار» هو الردّ المعتاد، وهو أول خطوة نحو تعطيله.
أما مقارنة البنية بعد فكّها فتقيس ما يهمّ: هل تقول الملفات الشيء نفسه؟
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
import yaml

from app.core.config import JwtSettings, get_settings
from app.db.policy_export import (
    POLICY_PATHS,
    differing_paths,
    render_policy_documents,
    render_policy_files,
)
from app.db.seed import SYSTEM_GROUP_ALL_ID

# ⚠️ المحسوب من موقع هذا الملف لا من `get_settings()` على مستوى الوحدة:
# بناء الإعدادات يمرّ على حارسَي الإنتاج، فملف `.env` مضبوط على
# `SOC_ENV=production` بمفتاح افتراضي كان يُسقِط **استيراد** وحدة الاختبار —
# أي لا اختبار يفشل بل لا اختبار يُجمَع، وهي رسالة لا تدلّ على سببها.
# والاتفاق مع `get_settings()` مفحوص في اختبار مستقلّ أدناه.
_REPO_ROOT = Path(__file__).resolve().parents[3]
_AUTH_DIR = _REPO_ROOT / "authentication"

# أسماء حقول سرّية في مجموعات الإعداد. القائمة **بالاسم** لا باحتواء النصّ
# على كلمة: `password_min_length` سياسة تعقيد لا سرّ، وفحص `"password" in
# name` كان يرفضها ويجعل إصلاح الاختبار بتضييق الفحص — أي أن الفحص الخاطئ
# يُنتج إصلاحاً خاطئاً.
_SECRET_FIELD_NAMES = frozenset(
    {"secret_key", "api_password", "password_hash", "mfa_secret", "private_key"}
)

# نصّ فريد في `roles.yml` — `system:admin` لا تُمنح إلا لـ`SuperAdmin`.
_UNIQUE_MARKER = "  - system:admin\n"


# ═══════════════════════════════════════════════════════════════════
# ★ الرقابة المركزية
# ═══════════════════════════════════════════════════════════════════
@pytest.mark.parametrize("relative_path", POLICY_PATHS)
def test_the_committed_file_matches_what_the_code_generates(relative_path: str) -> None:
    """لكل ملف على حدة لا دفعةً واحدة — حتى تسمّي الرسالة الملف المخالف."""
    target = _AUTH_DIR / relative_path
    assert target.is_file(), (
        f"ملف السياسة {relative_path} مفقود من {_AUTH_DIR}.\n"
        "أعد التوليد: python -m app.cli export-policies"
    )

    committed = yaml.safe_load(target.read_text(encoding="utf-8"))
    assert committed == render_policy_documents()[relative_path], (
        f"{relative_path} لا يطابق ما ينتجه الكود من constants.py.\n"
        "أعد التوليد: python -m app.cli export-policies"
    )


def test_the_bundle_and_the_paths_agree() -> None:
    """⚠️ الشبكة أسفل الشبكة.

    لو أُضيف مستند خامس إلى المولّد بلا إضافته إلى `POLICY_PATHS`، لَما
    قرأه أي اختبار ولا كتبه الأمر — أي أن ملفاً يُنتجه الكود ولا يراه أحد.
    والمقارنة أعلاه تمرّ لأنها تعبر على المسارات المُعلَنة وحدها.

    ونداء `render_policy_files()` مقصود لا زائد: هو الموضع الوحيد الذي
    يستعمل `_FILE_NOTES`، فمستند بلا ملاحظة مُعرَّفة كان يُسقِط التوليد
    بـ`KeyError` في وجه من يشغّل الأمر — والفحص هنا يحوّله إلى فشل اختبار
    يسمّي الملف.
    """
    assert set(POLICY_PATHS) == set(render_policy_documents())
    assert set(render_policy_files()) == set(POLICY_PATHS)


def test_the_generated_directory_is_the_one_the_application_uses() -> None:
    """يربط حسابَ هذا الملف بـ`settings.authentication_dir` الذي يستعمله CLI.

    بلا هذا، كان يمكن أن يتطابق الاختبار مع ملفات في مسار، ويكتب الأمر في
    مسار آخر — فيمرّ الفحص أخضر والملفات المُنتَجة لا يراها أحد.
    """
    assert _AUTH_DIR == get_settings().authentication_dir


def test_all_policy_files_live_under_the_authenticated_directory() -> None:
    """كل مسار نسبي وآمن — لا `..` ولا مسار مطلق.

    `write_policy_files` تُنشئ المجلدات وتكتب؛ ومسار فيه `..` كان يجعل
    كتابة ملفات السياسة قادرة على الكتابة **خارج** مجلدها. وهو خطر نظري
    اليوم (المسارات ثوابت في الكود) لكنه يصير حقيقياً لحظة أن تُقرأ من
    إعداد أو وسيط.
    """
    for relative_path in POLICY_PATHS:
        path = Path(relative_path)
        assert not path.is_absolute(), f"مسار مطلق: {relative_path}"
        assert ".." not in path.parts, f"مسار يصعد للأعلى: {relative_path}"


# ═══════════════════════════════════════════════════════════════════
# الأسرار — القائمة المسموح تحمي، وهذه تحرسها
# ═══════════════════════════════════════════════════════════════════
def test_the_token_policy_publishes_no_secret_field() -> None:
    """⚠️ حارس على تصميم «القائمة المسموح» لا على محتوى اليوم.

    لو أُضيف `secret_key` يدوياً إلى `_TOKEN_FIELDS`، لَما اعترض اختبار
    التطابق أعلاه: الملف المُولَّد سيطابق الكود تماماً — لأن الكود نفسه
    صار ينشر السرّ. فالفحص هنا مستقلّ عن اتجاه التوليد، وهو الموضع الذي
    يلتقط ما لا يلتقطه غيره.
    """
    # التحقّق أولاً من أن الفحص غير فارغ: لو تغيّر اسم الحقل في الإعداد لصار
    # الفحص أدناه يمرّ على مجموعة لا وجود لها — نجاح زائف.
    assert "secret_key" in JwtSettings.model_fields, (
        "تغيّر اسم حقل المفتاح في JwtSettings — حدّث _SECRET_FIELD_NAMES"
    )

    document = render_policy_documents()["config/token.yml"]
    published = set(document["token"]) | set(document["authentication_policy"])
    assert published & _SECRET_FIELD_NAMES == set()


def test_the_token_policy_ignores_environment_overrides(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """⚠️ القيم **المُعلَنة في الكود** لا القيم النافذة وقت التشغيل.

    الاختبار يُمرّر متغيّر بيئة حقيقياً ثم يؤكّد أنه **لم يُقرأ**. وهذا
    وحده ما يجعله فحصاً لا تكراراً للمولّد: لولا `monkeypatch` لَكان
    الاختبار يعيد تنفيذ ما تفعله `_declared_defaults` ويقارنه بنفسه.

    وسبب إفراغ ذاكرة `get_settings` أن المولّد لو تحوّل يوماً إلى
    `get_settings()`، لأعاد الكائن المخزَّن مؤقتاً القيمة القديمة فمرّ
    الاختبار كاذباً. فالإفراغ هو ما يجعل التسريب — لو حدث — مرئياً.
    """
    monkeypatch.setenv("JWT_ACCESS_TTL_MINUTES", "999")
    get_settings.cache_clear()
    try:
        token = render_policy_documents()["config/token.yml"]["token"]
    finally:
        # إعادة الإفراغ بعد الاختبار: الكائن المخزَّن الآن بُني بمتغيّر
        # الاختبار، وتركُه كان يُسرّب قيمته إلى كل اختبار لاحق.
        get_settings.cache_clear()

    assert token["access_ttl_minutes"] == JwtSettings.model_fields["access_ttl_minutes"].default
    assert token["access_ttl_minutes"] != 999


# ═══════════════════════════════════════════════════════════════════
# فروق التمثيل التي يخفيها YAML
# ═══════════════════════════════════════════════════════════════════
def test_the_asset_group_identifier_survives_the_yaml_round_trip() -> None:
    """⚠️ YAML يخمّن النوع: نصّ يشبه تاريخاً أو عدداً يُقرأ بغير نوعه.

    `01900000-0000-7000-8000-000000000001` قريب شكلاً من صيغ التاريخ والعدد
    المركّب في YAML، ولو حُدِّد نوعه خطأً لانتقل الخطأ إلى نطاق البيانات
    بلا رسالة: مُعرّف لا يطابق أي مجموعة، ودور يرى **لا شيء** بحكم الفشل
    المُغلق. ولهذا يُفحص النوع لا القيمة وحدها.
    """
    committed = yaml.safe_load(
        (_AUTH_DIR / "policies/data_scopes.yml").read_text(encoding="utf-8")
    )
    value = committed["default_scope"]["asset_group_id"]
    assert isinstance(value, str), (
        f"قارئ YAML أعاد مُعرّف المجموعة بنوع {type(value).__name__} لا نصّاً — "
        "الصيغة تحتاج تصريحاً بعلامات اقتباس"
    )
    assert value == str(SYSTEM_GROUP_ALL_ID)


# ═══════════════════════════════════════════════════════════════════
# ★ اختبار يفحص الفحص
# ═══════════════════════════════════════════════════════════════════
def _stage_policy_tree(destination: Path) -> None:
    """ينسخ الملفات المُلتزَمة إلى مجلد مؤقت — لتعديلها بلا لمس الأصل."""
    for relative_path in POLICY_PATHS:
        target = destination / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(_AUTH_DIR / relative_path, target)


def test_the_check_reports_no_difference_for_the_committed_files() -> None:
    """`differing_paths` هي ما يستدعيه `export-policies --check`.

    فحص مستقلّ عن اختبار التطابق: لو أُفسد منطق `differing_paths` (شرط
    `is_file` مثلاً) لَما لاحظه اختبار التطابق أعلاه — فهو لا يمرّ عليها.
    """
    assert differing_paths(_AUTH_DIR) == []


def test_the_check_detects_a_hand_edit(tmp_path: Path) -> None:
    """★ أداة لا تكشف شيئاً أسوأ من غيابها: تعطي ثقة بلا فحص.

    بلا هذا الاختبار، `return []` في `differing_paths` يجعل كل ما سبق يمرّ
    و«التحقّق» يصير زينة.
    """
    _stage_policy_tree(tmp_path)
    assert differing_paths(tmp_path) == []

    edited = tmp_path / "policies/roles.yml"
    text = edited.read_text(encoding="utf-8")
    assert _UNIQUE_MARKER in text, "تغيّر شكل roles.yml — لا يمكن إحداث تعديل للاختبار"
    edited.write_text(text.replace(_UNIQUE_MARKER, "", 1), encoding="utf-8")

    assert differing_paths(tmp_path) == ["policies/roles.yml"]


def test_the_check_treats_a_missing_file_as_difference(tmp_path: Path) -> None:
    """⚠️ الملف الغائب «مختلف» لا «غير موجود في القائمة».

    إسقاطه كان يجعل حذف ملف سياسة يمرّ بلا اعتراض — ومجموعة ناقصة تُقرأ
    كأنها مطابقة.
    """
    assert set(differing_paths(tmp_path)) == set(POLICY_PATHS)
