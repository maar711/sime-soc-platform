"""توليد ملفات السياسة في `authentication/` من الكود.

━━━ اتجاه التوليد: من الكود إلى الملف، لا العكس ━━━

كان التصميم الأصلي أن تكون ملفات `authentication/policies/*.yml` هي
**مصدر** السياسة، يقرؤها الكود عند الإقلاع. وانعكس الاتجاه، والسبب عملي
لا ذوقي:

`permissions.code` مُقيَّد في قاعدة البيانات بصيغة `resource:action`، و
`ck_audit_log_action` يقصر الأفعال على قائمة قيم. أي أن **السياسة تسكن
داخل المخطط**. ولو كانت ملفات YAML هي المصدر، لصار تعديل صلاحية في ملف
تغييراً في عقد قاعدة البيانات لا يمرّ عبر تهجير — فيُقبل الملف وترفضه
قاعدة البيانات، أو يُقبل فيهما ويتباعدان بلا أثر.

وفي الاتجاه الحالي: مصدر واحد (`constants.py` + المصفوفة)، والملفات
**مُشتقّة تُراجَع ولا تُحرَّر**. والمراجعة البشرية تبقى ممكنة — وهذا ما
تُوجد الملفات من أجله — لكنها مراجعة **مُدقَّقة**: إن خالفت الملفات الكود،
فشل `test_policy_artifacts.py` قبل أن يصل الفرق إلى مراجعة أحد.

━━━ ولماذا هذا الملف في `db/` لا في `core/`؟ ━━━

لأنه شقيق `seed.py` بالضبط: كلاهما يُترجم **نفسَ** المصدر. `seed.py` يُترجمه
إلى **صفوف في قاعدة البيانات** وقت التشغيل، وهذا الملف يُترجمه إلى **ملفات**
وقت البناء. ووضعهما متجاورين يجعل ادّعاء «مصدر واحد» مرئياً في شجرة
المجلدات لا في التعليقات وحدها.

أما `core/` فمستبعَد لسببين: رأس `core/__init__.py` ينصّ على أن `core` لا
يستورد من `db` (وإن خالفه `core/health.py` فعلاً — تناقض موثَّق في المرحلة
9)، والملف يحتاج المصفوفة من `seed.py`، فأي موضع آخر يفتح استيراداً غير
مسموح أو يكرّر المصفوفة.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from app.core.config import AuthSettings, JwtSettings
from app.core.constants import Permission, SystemRole
from app.db.seed import (
    ROLE_PERMISSION_MATRIX,
    SYSTEM_GROUP_ALL_DESCRIPTION,
    SYSTEM_GROUP_ALL_ID,
    SYSTEM_GROUP_ALL_NAME,
)

# ═══════════════════════════════════════════════════════════════════
# المسارات — نسبية إلى مجلد `authentication/` في جذر المستودع
# ═══════════════════════════════════════════════════════════════════
# مُعلنة كقائمة ثابتة لا مُشتقّة من `render_policy_documents()`: القراءة
# والمقارنة تحتاج أن تعرف **أي ملفات تتوقّع** بلا أن تُنتجها أولاً. ولولا
# ذلك، لحذف ملفٍّ من القرص صار يُنتج «تطابقاً تاماً» لأن التوليد أنتج
# المجموعة الصحيحة والقراءة قرأت ما وجدت — أي أن الاختبار يمرّ والملف غائب.
POLICY_PATHS: tuple[str, ...] = (
    "policies/roles.yml",
    "policies/permissions.yml",
    "policies/data_scopes.yml",
    "config/token.yml",
)

_GENERATED_BANNER = """\
# ═══════════════════════════════════════════════════════════════════
# ⚠️ ملف مُولَّد آلياً — لا تُحرّره باليد
#
# التوليد: python -m app.cli export-policies
# التحقّق: pytest -m unit -k policy_artifacts
#
# المصدر الوحيد للسياسة هو الكود: constants.py + مصفوفة الأدوار في
# db/seed.py. ما هنا مُشتقّ منه، فالتعديل اليدوي يُمحى عند أول توليد
# ويُفشل اختبار التحقّق قبل أن يصل الفرق إلى مراجعة أحد.
# ═══════════════════════════════════════════════════════════════════"""

# ملاحظة خاصة بكل ملف — تُشرح هنا لا في رأس الملف المُولَّد، لأن الرأس
# المُولَّد يأتي من دالة واحدة مشتركة، ولأن الشرح «لماذا هذا الملف موجود»
# شأن المولّد لا شأن الناتج.
_FILE_NOTES: dict[str, str] = {
    "policies/roles.yml": """\
# الأدوار وصلاحياتها كما تُزرع في `role_permissions` — القائمة **صريحة**
# لا مختصرة (`events:*`). الصيغة المختصرة تُقرأ بالعين ولا تُنفَّذ، ولا
# تكشف أن `audit:read` مثلاً مشمول — والقائمة الصريحة تُجيب قبل السؤال.""",
    "policies/permissions.yml": """\
# كتالوج الصلاحيات، ومن يملك كلَّ واحدة. عرضان لسياسة واحدة: بالمورد هنا،
# وبالدور في `roles.yml`. تطابقهما ليس مصادفة — كلاهما من المصفوفة نفسها.""",
    "policies/data_scopes.yml": """\
# ⚠️ هذا الملف **وصف** لا **حكم**. المصدر المُنفَّذ لنطاق البيانات هو جدول
# `role_data_scopes`، والبذر يزرع افتراضياً مرة واحدة فقط ولا يُعيد
# تطبيقه أبداً. فما هنا يصف الحالة الابتدائية لتثبيت جديد، ولا يصف نطاق
# أي دور بعد أن يضيّقه مسؤول.""",
    "config/token.yml": """\
# ⚠️ قيم الكود المُعلَنة، لا قيم التشغيل. هذه هي الافتراضيات المكتوبة في
# `core/config.py`؛ وما يعمل فعلاً قد يخالفها من متغيّرات البيئة أو `.env`.
# ولا سرّ في هذا الملف: `secret_key` مُستبعَد بالبناء لا بالنسيان — القائمة
# أدناه **قائمة مسموح** (allowlist)، فحقل سرّي جديد لا يظهر هنا إلا إن
# أُضيف بيد إلى القائمة. القائمة الممنوعة كانت ستُسرّب أول حقل يُنسى.""",
}

# ─── حقول الإعداد المسموح بنشرها ──────────────────────────────────
# ⚠️ قائمة مسموح لا قائمة ممنوع. راجع ملاحظة `config/token.yml` أعلاه.
_TOKEN_FIELDS: tuple[str, ...] = (
    "algorithm",
    "access_ttl_minutes",
    "refresh_ttl_hours",
    "issuer",
    "audience",
)
_POLICY_FIELDS: tuple[str, ...] = (
    "max_failed_attempts",
    "lockout_minutes",
    "password_min_length",
    "password_min_classes",
)


# ═══════════════════════════════════════════════════════════════════
# استخراج الافتراضيات من الكود
# ═══════════════════════════════════════════════════════════════════
def _declared_defaults(model: type[Any], fields: tuple[str, ...]) -> dict[str, Any]:
    """يقرأ القيم **المكتوبة في الكود** لا القيم النافذة وقت التشغيل.

    ⚠️ لا `get_settings()` هنا، ولا `Model(...)` بلا وسائط: كلاهما يقرأ
    `.env` ومتغيّرات البيئة. ولو قرأناهما لَما كان الملف المُولَّد على جهاز
    المطوّر مطابقاً للمُولَّد على الخادم — ولا كان الاختبار صالحاً لكليهما.
    وأسوأ من ذلك: ملف سياسة ملتزَم في المستودع يحمل قيم بيئة محلّية، فيبدو
    للقارئ أنه يصف المنصة وهو يصف جهازاً.

    ويرفع استثناءً على حقل بلا افتراضي مُعلَن بدل إسقاطه: الإسقاط الصامت
    يُنتج ملفاً يبدو كاملاً وناقصاً حقلاً، والقارئ لا يجد أثراً لما ضاع.

    ⚠️ الفحص بـ`is_required()` لا بمقارنة القيمة بـ`PydanticUndefined`:
    الأولى تعبير عن المقصود («لا افتراضي مُعلَن») وتستعمل واجهة pydantic
    العامة؛ والثانية تقارن كائناً داخلياً يُستورَد من `pydantic_core` —
    وهي حزمة **غير مُعلَنة** في `pyproject.toml` (تأتي تبعاً لـ`pydantic`
    لا اعتماداً صريحاً). والاعتماد على حزمة غير مُعلَنة يعمل على جهاز
    كاتبه ويفشل عند غيره — وهو نفس ما مُنع في `email-validator`.
    """
    resolved: dict[str, Any] = {}
    for name in fields:
        field = model.model_fields[name]
        if field.is_required():
            raise RuntimeError(
                f"الحقل {model.__name__}.{name} بلا قيمة افتراضية مُعلَنة في الكود — "
                "لا يمكن توليد ملف السياسة منه"
            )
        resolved[name] = field.default
    return resolved


# ═══════════════════════════════════════════════════════════════════
# المستندات
# ═══════════════════════════════════════════════════════════════════
def render_policy_documents() -> dict[str, dict[str, Any]]:
    """يبني مستندات السياسة الأربعة — بنية بايثون خالصة بلا أي كتابة.

    منفصلة عن `render_policy_files` لأن الاختبار يقارن **المُفكَّك**: بنية
    مقابل بنية. مقارنة النصّ الخام كانت ستربط الاختبار بتنسيق مُصدِّر
    YAML، فيفشل عند ترقية المكتبة بلا أن يتغيّر **معنى** حرف واحد.
    """
    return {
        "policies/roles.yml": _roles_document(),
        "policies/permissions.yml": _permissions_document(),
        "policies/data_scopes.yml": _data_scopes_document(),
        "config/token.yml": _token_document(),
    }


def _roles_document() -> dict[str, Any]:
    """الأدوار السبعة وصلاحياتها — بترتيب إعلان `SystemRole`.

    الترتيب ثابت ومقصود: `SuperAdmin` أولاً لأنه المرجع الذي تُقاس عليه
    قاعدة «لا تصعيد صلاحية» في `seed._assert_no_privilege_escalation`.
    """
    return {
        "source": "constants.SystemRole + db.seed.ROLE_PERMISSION_MATRIX",
        "role_count": len(SystemRole),
        "roles": [
            {
                "name": role.value,
                "is_system": True,
                "permission_count": len(permissions),
                "permissions": [p.value for p in permissions],
            }
            for role, permissions in ROLE_PERMISSION_MATRIX.items()
        ],
    }


def _permissions_document() -> dict[str, Any]:
    """كتالوج الصلاحيات، ولكل صلاحية الأدوار التي تملكها.

    `resource` و`action` مُشتقّان بتقسيم `code` على `:` — بنفس الطريقة
    التي يشتقّهما بها `seed._seed_permissions`. اشتقاقان لنفس الصيغة قد
    يتباعدان، ولذلك لا يفترقان هنا: كلاهما يعتمد على أن `code` بصيغة
    `resource:action`، وهي صيغة يفرضها قيد قاعدة البيانات نفسه.
    """
    return {
        "source": "constants.Permission + db.seed.ROLE_PERMISSION_MATRIX",
        "permission_count": len(Permission),
        "permissions": [
            {
                "code": permission.value,
                "resource": permission.value.partition(":")[0],
                "action": permission.value.partition(":")[2],
                "granted_to": [
                    role.value
                    for role, permissions in ROLE_PERMISSION_MATRIX.items()
                    if permission in permissions
                ],
            }
            for permission in Permission
        ],
    }


def _data_scopes_document() -> dict[str, Any]:
    """النطاق الافتراضي الذي يزرعه البذر مرة واحدة — وصفاً لا حكماً.

    ⚠️ لا يُولَّد هنا «نطاق كل دور» لأن النظام **لا يملك** هذه المعلومة:
    النطاق صفوف في `role_data_scopes` تُضيَّق إدارياً بعد التثبيت، وقراءتها
    تحتاج قاعدة بيانات. وملف يقول «نطاق المحلل الأول هو المخزون كله» بعد
    أن ضيّقه مسؤول كان ملفاً يكذب بثقة.

    الخيار المرفوض: قراءة الجدول وتوليد الملف منه. ذاك يجعل الملف صورة
    لحظية لبيانات تشغيل، فيتغيّر عند كل توليد بلا أن يتغيّر قرار — وهو
    عكس الغرض من ملف يُراجَع في فرق (diff).
    """
    return {
        "source": "db/seed.py — النطاق الافتراضي عند أول بذر",
        "authority": "role_data_scopes في قاعدة البيانات — لا هذا الملف",
        "default_scope": {
            "asset_group_id": str(SYSTEM_GROUP_ALL_ID),
            "asset_group_name": SYSTEM_GROUP_ALL_NAME,
            "description": SYSTEM_GROUP_ALL_DESCRIPTION,
        },
        "seeding_rule": "يُزرع مرة واحدة فقط، ولا يُعاد تطبيقه على دور ضُيّق نطاقه.",
        "roles_receiving_default_at_first_seed": [role.value for role in SystemRole],
    }


def _token_document() -> dict[str, Any]:
    """مدد الرموز وسياسة المصادقة — الافتراضيات المُعلَنة في الكود."""
    return {
        "source": "core/config.py — القيم الافتراضية المُعلَنة، لا قيم .env",
        "token": _declared_defaults(JwtSettings, _TOKEN_FIELDS),
        "authentication_policy": _declared_defaults(AuthSettings, _POLICY_FIELDS),
    }


# ═══════════════════════════════════════════════════════════════════
# النصّ
# ═══════════════════════════════════════════════════════════════════
class _IndentedDumper(yaml.SafeDumper):
    """مُصدِّر يُزيح القوائم بمستويين تحت مفاتيحها.

    الافتراضي في PyYAML يكتب عنصر القائمة على **مستوى المفتاح نفسه**:

        roles:
        - name: SuperAdmin

    وهي صيغة صالحة، لكنها غير المألوفة في ملفات السياسة المراجَعة بشرياً،
    وتجعل التسلسل الهرمي غير مرئي في العمود. والإزاحة تجعل التوليد يُنتج
    الشكل الذي كان سيُكتب باليد — فلا يظهر فرق (diff) شكلي كامل عند كل
    إعادة توليد يُخفي الفرق الحقيقي داخله.
    """

    def increase_indent(self, flow: bool = False, indentless: bool = False) -> None:
        # `indentless=False` مفروضة عمداً: تمرير الوسيط كما وصل هو ما يُنتج
        # السلوك الافتراضي غير المُزاح — أي أن تجاهله هو كل الفائدة.
        super().increase_indent(flow, False)


def _compose(relative_path: str, document: dict[str, Any]) -> str:
    """يبني نصّ الملف: لافتة التوليد، ثم ملاحظة الملف، ثم الجسم.

    `sort_keys=False` ضروري لا تفصيلي: الترتيب في المستندات أعلاه دلالي
    (`SuperAdmin` أولاً، والصلاحيات بترتيب إعلانها). والترتيب الأبجدي كان
    سيُقدّم `Auditor` على `SuperAdmin` فيقرأ المراجع مصفوفةً مقلوبةً بلا أن
    يلاحظ أن الترتيب تغيّر.
    """
    body = yaml.dump(
        document,
        Dumper=_IndentedDumper,
        allow_unicode=True,
        sort_keys=False,
        default_flow_style=False,
        width=100,
    )
    return f"{_GENERATED_BANNER}\n\n{_FILE_NOTES[relative_path]}\n\n{body}"


def render_policy_files() -> dict[str, str]:
    """كل ملف: مساره النسبي ← نصّه الكامل كما سيُكتب على القرص."""
    return {
        path: _compose(path, document)
        for path, document in render_policy_documents().items()
    }


# ═══════════════════════════════════════════════════════════════════
# القرص
# ═══════════════════════════════════════════════════════════════════
def write_policy_files(base_dir: Path) -> list[Path]:
    """يكتب الملفات الأربعة ويعيد مساراتها المُطلَقة.

    `newline="\\n"` صريح لأن الافتراضي في `write_text` هو ترجمة الأسطر
    بحسب المنصة — على Windows يصير `\\r\\n`. والملفات مُلتزَمة في git، فسطر
    يتبدّل بحسب نظام من ولّدها يُنتج فرقاً كاملاً في كل ملف بلا تغيّر
    حقيقي، ويُخفي الفرق الحقيقي داخله.
    """
    written: list[Path] = []
    for relative_path, text in render_policy_files().items():
        target = base_dir / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")
        written.append(target)
    return written


def differing_paths(base_dir: Path) -> list[str]:
    """الملفات التي خالف مُحتواها المُولَّد — قائمة فارغة تعني تطابقاً.

    الملف الغائب يُحتسب **مخالفاً** لا مُسقَطاً: مجموعة ملفات ناقصة ليست
    مجموعة مطابقة، وإسقاطه كان يجعل حذف ملف يمرّ بلا اعتراض.

    ⚠️ ولا فحص لـ«هل المفكوك قاموس؟»: المقارنة نفسها تكشفه. وفرعٌ يعالج
    حالة لا تصل إلى نتيجة مختلفة فرعٌ يُختبَر ولا يفعل شيئاً — وقراءته
    تُضيّع وقت من يبحث عن معالجة خطأ لا وجود لها.

    وهي أيضاً **الدالة التي يستدعيها `export-policies --check`**، ولذلك
    يقيس عليها اختبار الوحدة: أداةُ فحصٍ لا تكشف شيئاً أسوأ من غياب الفحص،
    لأنها تمنح ثقة بلا مقابل.
    """
    differing: list[str] = []
    for path, document in render_policy_documents().items():
        target = base_dir / path
        if not target.is_file():
            differing.append(path)
            continue
        if yaml.safe_load(target.read_text(encoding="utf-8")) != document:
            differing.append(path)
    return differing
