"""★ اختبار العقد — يقارن ما يقوله الكود بما تقوله قاعدة البيانات فعلاً.

━━━ المشكلة التي يحلّها هذا الملف ━━━

قِيَم المخطط (`AssetType`، `AlertStatus`، صلاحيات الأدوار …) مكتوبة في
موضعين لا موضع واحد:

    `app/core/constants.py`   المصدر الحيّ الذي يقرأه الكود
    قيود `CHECK` في التهجيرات  نسخة **مُجمَّدة** بتاريخ التهجير

والتجميد ضروري (التهجير وثيقة تاريخية لا تُعدَّل — راجع رأس التهجير الثاني)،
لكنه يُنتج خطراً حقيقياً: **يُضاف نوع مصدر جديد إلى `constants.py` بلا
تهجير، فيبقى الكود يعرفه وقاعدة البيانات ترفضه.** والحالة لا تظهر في
التطوير — تظهر عند أول حدث حقيقي من ذلك النوع، أي في وقت التشغيل.

فدور هذا الملف أن يجعل ذلك التباعد **فشلاً ظاهراً في الاختبارات** لا خطأً
صامتاً في الإنتاج. وهو لا يقارن نصّاً بنصّ مكتوب يدوياً — بل يعيد اشتقاق
المجموعة المتوقَّعة من `constants.py` نفسها ويقارنها بما خزّنته PostgreSQL.
فتعديل قيمة واحدة هناك يُسقط هذا الاختبار حتى يُكتب تهجير يستبدل القيد.

━━━ ولذلك هذا الملف في `integration/` لا `unit/` ━━━

لأنه بلا قاعدة بيانات لا يفحص شيئاً. ولو أُسقط في `unit/` لأعطى أخضرَ كاذباً
على جهاز لا قاعدة بيانات فيه — وهو بالضبط ما تمنعه قاعدة «لا تدّعِ ما لم
تُنفّذه» في `conftest.py`.
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.constants import (
    ActorType,
    AlertSeverity,
    AlertStatus,
    AssetCriticality,
    AssetIdentifierType,
    AssetStatus,
    AssetType,
    AuditAction,
    ClosureReason,
    CollectorHealth,
    CollectorType,
    Confidence,
    DependencyStatus,
    DiscoverySource,
    Environment,
    Exposure,
    FpLabel,
    HandoffChannel,
    HandoffConsumer,
    HandoffDeliveryStatus,
    HandoffFormat,
    IntegrationKind,
    LoginResult,
    OriginalFormat,
    RuleSource,
    SettingValueType,
    SourceType,
    SystemRole,
    ValidationStatus,
)
from app.core.constants import Permission as PermissionEnum
from app.db import models  # noqa: F401 — يُسجّل الجداول في Base.metadata
from app.db.base import Base
from app.db.ids import uuid7
from app.db.models import AlertNote, AlertState, ApiKey, Asset, Permission, Role, User
from app.db.seed import ROLE_PERMISSION_MATRIX, SYSTEM_GROUP_ALL_ID, seed_system_metadata

# لا `pytestmark` هنا: الوسم يأتي من `tests/conftest.py` بحسب مجلد الملف.
# وتركُ سطر هنا كان يجعل القارئ يظنّ أن الوسم قرار لكل ملف — فيضيف ملفاً
# بلا وسم واختباره يبقى أخضر وحده ويختفي من `-m integration`.
#
# المسار يُحسب من موقع هذا الملف لا من مجلد التشغيل — فيعمل الأمر نفسه
# من `backend/` ومن أي مكان آخر.
_ALEMBIC_INI = Path(__file__).resolve().parents[3] / "backend" / "alembic.ini"

_LITERAL = re.compile(r"'([^']*)'")
_INTEGER = re.compile(r"\b\d+\b")

# الحالات التي تعني «التنبيه ما زال مفتوحاً» / «أُغلق» — مشتقّة من التعداد
_OPEN_STATUSES = {
    AlertStatus.NEW.value,
    AlertStatus.ACKNOWLEDGED.value,
    AlertStatus.IN_PROGRESS.value,
}
_CLOSED_STATUSES = {AlertStatus.CLOSED.value, AlertStatus.FALSE_POSITIVE.value}


def _enum_values(enum_cls: type) -> set[str]:
    """قيم تعداد كنصوص — من `constants.py` لا من نصّ مكتوب هنا."""
    return {str(member.value) for member in enum_cls}


# ═══════════════════════════════════════════════════════════════════
# ★ جدول الانحراف: كل قيد قيمي وقيمته المتوقَّعة
# ═══════════════════════════════════════════════════════════════════
# المفتاح = اسم القيد في قاعدة البيانات، والقيمة = التعداد الذي يجب أن
# يطابقه القيد **مجموعةً**.
_ENUM_CONSTRAINTS: dict[str, type] = {
    # ─── الهوية والصلاحيات ──────────────────────────────────────────
    "ck_roles_system_role_name": SystemRole,
    "ck_roles_severity_max": AlertSeverity,
    "ck_permissions_code": PermissionEnum,
    "ck_api_keys_scopes": PermissionEnum,
    "ck_login_audit_result": LoginResult,
    "ck_audit_log_action": AuditAction,
    "ck_audit_log_actor_type": ActorType,
    "ck_system_settings_value_type": SettingValueType,
    "ck_integrations_kind": IntegrationKind,
    "ck_integrations_status": DependencyStatus,
    # ─── الأصول ─────────────────────────────────────────────────────
    "ck_assets_asset_type": AssetType,
    "ck_assets_status": AssetStatus,
    "ck_assets_discovery_source": DiscoverySource,
    "ck_assets_environment": Environment,
    "ck_assets_exposure": Exposure,
    "ck_asset_identifiers_identifier_type": AssetIdentifierType,
    # ─── المصادر والمُجمِّعات ────────────────────────────────────────
    "ck_collectors_type": CollectorType,
    "ck_collectors_status": CollectorHealth,
    "ck_log_sources_source_type": SourceType,
    "ck_log_sources_original_format": OriginalFormat,
    "ck_log_sources_environment": Environment,
    # ─── القواعد ────────────────────────────────────────────────────
    "ck_rules_source": RuleSource,
    "ck_rules_severity_override": AlertSeverity,
    # ─── التنبيهات ──────────────────────────────────────────────────
    "ck_alerts_state_severity": AlertSeverity,
    "ck_alerts_state_status": AlertStatus,
    "ck_alerts_state_close_reason": ClosureReason,
    "ck_fp_feedback_label": FpLabel,
    "ck_fp_feedback_confidence": Confidence,
    # ─── الجودة ─────────────────────────────────────────────────────
    "ck_dlq_records_validation_status": ValidationStatus,
    "ck_dlq_records_source_type": SourceType,
    # ─── التسليم ────────────────────────────────────────────────────
    "ck_handoff_subscriptions_consumer": HandoffConsumer,
    "ck_handoff_subscriptions_channel": HandoffChannel,
    "ck_handoff_subscriptions_format": HandoffFormat,
    "ck_handoff_subscriptions_last_status": HandoffDeliveryStatus,
}

# قيود تحمل **جزءاً** من تعداد لا كله — والجزء مُعلَن صراحةً حتى لا يمرّ
# تقليصُه أو توسيعُه بلا ملاحظة.
_SUBSET_CONSTRAINTS: dict[str, set[str]] = {
    "ck_alerts_state_closed_requires_details": _CLOSED_STATUSES,
    "ck_alerts_state_close_details_only_when_closed": _CLOSED_STATUSES,
}

# قيود المدى الرقمي — لا تعداد لها، فتُقارن الأعداد المستخرجة من نصّ القيد.
# حدود `criticality` من `constants.AssetCriticality`؛ وما عداها مُعرَّف في
# النموذج مباشرةً ولا ثابت له هناك.
_NUMERIC_CONSTRAINTS: dict[str, set[int]] = {
    "ck_assets_criticality": {AssetCriticality.MIN, AssetCriticality.MAX},
    "ck_assets_expected_eps": {0},
    "ck_assets_silence_threshold_min": {0},
    "ck_collectors_expected_interval_sec": {0},
    "ck_log_sources_expected_interval_sec": {0},
    "ck_users_failed_attempts": {0},
    "ck_api_keys_usage_count": {0},
    "ck_dlq_records_retry_count": {0},
    "ck_handoff_subscriptions_failures": {0},
    "ck_handoff_subscriptions_consecutive_failures": {0},
    "ck_alerts_state_occurrence_count": {0},
    "ck_rules_level": {0, 16},
    "ck_alerts_state_rule_level": {0, 16},
    "ck_alerts_state_severity_score": {1, 15},
    "ck_alerts_state_risk_score": {0, 100},
}

# ★ الفهارس الجزئية التي تُنفِّذ قاعدة «الحذف الناعم يحرّر الاسم الفريد».
# الشرط في النموذج مجرّد نيّة حتى يُنشئه تهجير — فالفحص على قاعدة البيانات.
_SOFT_DELETE_UNIQUE_INDEXES = (
    "uq_users_username_active",
    "uq_users_email_active",
    "uq_asset_groups_name_active",
    "uq_assets_name_active",
    "uq_log_sources_name_active",
)


# ═══════════════════════════════════════════════════════════════════
# الاستعلامات المساعدة
# ═══════════════════════════════════════════════════════════════════
async def _constraint_definitions(session: AsyncSession) -> dict[str, str]:
    """تعريف كل قيد `CHECK` في المخطط العام — كما خزّنته PostgreSQL."""
    rows = (
        await session.execute(
            text(
                """
                SELECT c.conname, pg_get_constraintdef(c.oid) AS definition
                FROM pg_constraint c
                JOIN pg_class t ON t.oid = c.conrelid
                JOIN pg_namespace n ON n.oid = t.relnamespace
                WHERE c.contype = 'c' AND n.nspname = 'public'
                """
            )
        )
    ).all()
    return {name: definition for name, definition in rows}


async def _index_definitions(session: AsyncSession) -> dict[str, str]:
    """تعريف كل فهرس — للتحقق من شروط الفهارس الجزئية."""
    rows = (
        await session.execute(
            text("SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = 'public'")
        )
    ).all()
    return {name: definition for name, definition in rows}


async def _any_user_id(session: AsyncSession) -> uuid.UUID:
    """مُعرّف مستخدم حقيقي — لإنشاء صفوف تشير إلى فاعل موجود."""
    existing = (await session.execute(text("SELECT id FROM users LIMIT 1"))).scalar_one_or_none()
    if existing is not None:
        return existing

    user = User(username="fk-probe-user", email="probe@example.com", password_hash="x")
    session.add(user)
    await session.flush()
    return user.id


# ═══════════════════════════════════════════════════════════════════
# ١. التهجيرات — هل ما في قاعدة البيانات هو رأس السلسلة؟
# ═══════════════════════════════════════════════════════════════════
async def test_database_is_at_alembic_head(db_session: AsyncSession) -> None:
    """قاعدة البيانات على رأس سلسلة التهجيرات — لا متأخّرة عنه.

    تخطّي `conftest` يقبل قاعدة بيانات «مُهاجَرة جزئياً» ما دام جدول
    `alembic_version` موجوداً. وهذا الاختبار هو ما يرفض ذلك: قاعدة بيانات
    على تهجير قديم تُنتج أخطاء «عمود غير موجود» تبدو كخلل في الكود.
    """
    config = Config(str(_ALEMBIC_INI))
    config.set_main_option("script_location", str(_ALEMBIC_INI.parent / "migrations"))
    expected_head = ScriptDirectory.from_config(config).get_current_head()

    applied = (
        await db_session.execute(text("SELECT version_num FROM alembic_version"))
    ).scalar_one()

    assert applied == expected_head, (
        f"قاعدة البيانات على التهجير {applied} والرأس هو {expected_head} — "
        "نفّذ: alembic upgrade head"
    )


# ═══════════════════════════════════════════════════════════════════
# ٢. الجداول — لا جدول ناقص ولا جدول زائد
# ═══════════════════════════════════════════════════════════════════
async def test_table_set_matches_models(db_session: AsyncSession) -> None:
    """★ مجموعة الجداول في قاعدة البيانات = مجموعة النماذج، بلا زيادة ولا نقصان.

    الفحص ذو الاتجاهين مقصود:

    **ناقص** = نموذج مكتوب وتهجير منسيّ. وهو الفشل الذي يبدو نظيفاً تماماً:
    `alembic check` لا يشتكي، وكل الاختبارات تمرّ، والخطأ يظهر عند أول
    استعلام حقيقي في الإنتاج.

    **زائد** = تهجير أنشأ جدولاً ليس له نموذج. جدول لا يعرفه الكود **ولا
    يعرف أحد أنه موجود** — أي جدول شبح يُنسى فلا يُهاجَر ولا يُصان.
    """
    expected = set(Base.metadata.tables)

    actual = set(
        (
            await db_session.execute(
                text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
            )
        )
        .scalars()
        .all()
    ) - {"alembic_version"}

    assert actual - expected == set(), f"جداول بلا نموذج: {sorted(actual - expected)}"
    assert expected - actual == set(), f"نماذج بلا جدول: {sorted(expected - actual)}"
    assert len(actual) == 28, f"عدد الجداول تغيّر: {len(actual)} بدل 28"


# ═══════════════════════════════════════════════════════════════════
# ٣. ★ الانحراف — قيود القيم مقابل constants.py
# ═══════════════════════════════════════════════════════════════════
async def test_enum_constraints_match_constants(db_session: AsyncSession) -> None:
    """★ كل قيد قيمي يحمل قيم تعداد `constants.py` بالضبط.

    المقارنة **مجموعات** لا نصوص: صياغة PostgreSQL للقيد تختلف بحسب الشكل
    (`IN (...)` تصير أحياناً `= ANY (ARRAY[...])`)، ومقارنة النصّ تنظّم
    الاختبار على تفصيل في تنفيذ PostgreSQL لا على العقد. المستخرَج هو
    القيم المحصورة بين علامتي تنصيص، وهي نفسها في كل صياغة.
    """
    definitions = await _constraint_definitions(db_session)
    problems: list[str] = []

    for constraint, enum_cls in _ENUM_CONSTRAINTS.items():
        definition = definitions.get(constraint)
        if definition is None:
            problems.append(f"{constraint}: القيد غير موجود في قاعدة البيانات")
            continue

        actual = set(_LITERAL.findall(definition))
        expected = _enum_values(enum_cls)

        missing = expected - actual
        extra = actual - expected
        if missing:
            problems.append(
                f"{constraint}: قيم في constants.py وغير موجودة في القيد "
                f"({enum_cls.__name__}): {sorted(missing)} — تحتاج تهجيراً"
            )
        if extra:
            problems.append(f"{constraint}: قيم في القيد وليست في constants.py: {sorted(extra)}")

    assert not problems, "انحراف بين الكود وقاعدة البيانات:\n" + "\n".join(problems)


async def test_subset_constraints_match_constants(db_session: AsyncSession) -> None:
    """القيود التي تحمل جزءاً من التعداد — الجزء هو المتوقَّع بالضبط."""
    definitions = await _constraint_definitions(db_session)

    for constraint, expected in _SUBSET_CONSTRAINTS.items():
        definition = definitions[constraint]
        assert set(_LITERAL.findall(definition)) == expected, (
            f"{constraint}: المجموعة الجزئية تغيّرت — راجع آلة حالة التنبيه"
        )


async def test_numeric_constraints_match_bounds(db_session: AsyncSession) -> None:
    """حدود القيود الرقمية — تُقارن الأعداد لا النصّ (`BETWEEN` تتحوّل إلى مقارنتين)."""
    definitions = await _constraint_definitions(db_session)

    for constraint, expected in _NUMERIC_CONSTRAINTS.items():
        actual = {int(n) for n in _INTEGER.findall(definitions[constraint])}
        assert actual == expected, (
            f"{constraint}: الحدود المتوقَّعة {sorted(expected)} والمخزَّنة {sorted(actual)}"
        )


async def test_soft_delete_partial_unique_indexes_exist(db_session: AsyncSession) -> None:
    """★ الفهارس الفريدة الجزئية موجودة **وبشرطها** — لا فهرس فريد عادي.

    هذا هو الفرق الذي يقرّر إن كان الحذف الناعم قابلاً للاستخدام: بفهرس
    فريد عادي، يمنع الاسمُ المحذوفُ ناعماً إعادةَ استخدامه، فيظنّ المسؤول
    أن الاسم محجوز ولا يعرف السبب.
    """
    definitions = await _index_definitions(db_session)

    for index in _SOFT_DELETE_UNIQUE_INDEXES:
        definition = definitions.get(index)
        assert definition is not None, f"الفهرس {index} غير موجود"
        assert "UNIQUE" in definition.upper(), f"{index} ليس فهرساً فريداً"
        assert "deleted_at IS NULL" in definition, (
            f"{index} فريد بلا شرط الحذف الناعم — الاسم لن يتحرّر بعد الحذف"
        )


async def test_open_alert_queue_index_predicate_matches_statuses(
    db_session: AsyncSession,
) -> None:
    """★ فهرس طابور التنبيهات المفتوحة يحمل حالات «مفتوح» بالضبط.

    لو تباعد شرط الفهرس عن قائمة الحالات المفتوحة، لَما استُخدم الفهرس في
    استعلام اللوحة — فيتحوّل إلى مسح كامل لجدول ينمو بلا سقف. وهو تباطؤ
    لا يظهر في التطوير (بيانات قليلة) ويظهر في التشغيل.
    """
    definitions = await _index_definitions(db_session)

    assert set(_LITERAL.findall(definitions["ix_alerts_state_open_queue"])) == _OPEN_STATUSES, (
        "شرط الفهرس الجزئي لا يطابق حالات التنبيه المفتوحة في constants.py"
    )
    assert "NOT resolved" in definitions["ix_dlq_records_pending"], (
        "فهرس طابور الحجر فقد شرطه — سيحمل المُعالَج مع غير المُعالَج"
    )


# ═══════════════════════════════════════════════════════════════════
# ٤. البذر — التكرار الآمن، وحدود ما يملكه
# ═══════════════════════════════════════════════════════════════════
async def test_seed_creates_full_catalog(db_session: AsyncSession) -> None:
    """البذر يُنشئ كتالوج الصلاحيات والأدوار السبعة كاملةً."""
    await seed_system_metadata(db_session)

    permission_codes = set(
        (await db_session.execute(text("SELECT code FROM permissions"))).scalars().all()
    )
    role_names = set(
        (await db_session.execute(text("SELECT name FROM roles"))).scalars().all()
    )
    assert permission_codes == {permission.value for permission in PermissionEnum}
    assert role_names == {role.value for role in SystemRole}


async def test_seed_is_idempotent(db_session: AsyncSession) -> None:
    """★ الإقلاع الثاني لا يكتب شيئاً — وهذا هو **الدليل** على أمان التكرار.

    الدليل ليس قراءة الكود بل التقرير: كل عدّادات الإنشاء صفر. ومُعرّف
    `grp-all` ثابت، فلو كان البذر يُنشئ مجموعة جديدة كل إقلاع لتضاعفت
    المجموعات وتبعها تضاعف النطاقات — وهو عطل يبدأ صامتاً ويظهر كبطء.
    """
    await seed_system_metadata(db_session)
    second = await seed_system_metadata(db_session)

    assert second.is_noop, f"البذر كتب في الإقلاع الثاني: {second}"

    group_count = (
        await db_session.execute(
            text("SELECT count(*) FROM asset_groups WHERE id = :id"), {"id": SYSTEM_GROUP_ALL_ID}
        )
    ).scalar_one()
    assert group_count == 1


async def test_seed_never_re_grants_narrowed_data_scope(db_session: AsyncSession) -> None:
    """★★ أهم اختبار أمني في هذا الملف.

    ضيّق مسؤولُ الأمن رؤية `SOC_Analyst_L1` إلى مجموعة واحدة. ثم أُعيد
    إقلاع المنصة. لو أعاد البذر منح `grp-all`، لَرجع المحلل يرى المخزون
    كله — **تصعيد صلاحية صامت** لا يُسجَّل ولا يظهر في أي تقرير، وسببه
    إعادة تشغيل خدمة.

    الشرط المُختبَر: البذر لا يقترب من دور له صفّ نطاق واحد، بأي مجموعة.
    """
    await seed_system_metadata(db_session)

    l1_role_id = (
        await db_session.execute(
            text("SELECT id FROM roles WHERE name = :name"),
            {"name": SystemRole.ANALYST_L1.value},
        )
    ).scalar_one()

    # نطاق ضيّق بديل: مجموعة مخصّصة، وصفّ `grp-all` يُحذف كما يفعل المسؤول
    narrow_group_id = uuid7()
    await db_session.execute(
        text("""
            INSERT INTO asset_groups (id, name, is_system)
            VALUES (:gid, 'grp-branch-servers', false)
        """),
        {"gid": narrow_group_id},
    )
    await db_session.execute(
        text("DELETE FROM role_data_scopes WHERE role_id = :rid"), {"rid": l1_role_id}
    )
    await db_session.execute(
        text("INSERT INTO role_data_scopes (role_id, asset_group_id) VALUES (:rid, :gid)"),
        {"rid": l1_role_id, "gid": narrow_group_id},
    )

    second = await seed_system_metadata(db_session)

    assert second.data_scopes_created == 0, "البذر أعاد زرع نطاق بيانات قائم"

    scopes = set(
        (
            await db_session.execute(
                text("SELECT asset_group_id FROM role_data_scopes WHERE role_id = :rid"),
                {"rid": l1_role_id},
            )
        )
        .scalars()
        .all()
    )
    assert scopes == {narrow_group_id}, "★ البذر أعاد منح grp-all لدور مُضيَّق النطاق"


async def test_seed_revokes_permission_removed_from_matrix(db_session: AsyncSession) -> None:
    """صلاحية خارج مصفوفة `constants.py` تُسحب من دور النظام عند البذر.

    الإضافة وحدها كانت تُبقي منحاً حيّاً لصلاحية لم يعد الكود يقصد منحها —
    فرق بين ما يقوله الكود وما تقوله قاعدة البيانات، في الاتجاه الذي يمنح
    لا يسحب.
    """
    await seed_system_metadata(db_session)

    role_id = (
        await db_session.execute(
            text("SELECT id FROM roles WHERE name = :name"),
            {"name": SystemRole.INTEGRATOR.value},
        )
    ).scalar_one()
    # صلاحية ليست في مصفوفة Integrator (‏users:admin) — تُمنح يدوياً هنا
    permission_id = (
        await db_session.execute(text("SELECT id FROM permissions WHERE code = 'users:admin'"))
    ).scalar_one()
    await db_session.execute(
        text("INSERT INTO role_permissions (role_id, permission_id) VALUES (:rid, :pid)"),
        {"rid": role_id, "pid": permission_id},
    )

    report = await seed_system_metadata(db_session)

    assert report.role_permissions_removed == 1
    remaining = set(
        (
            await db_session.execute(
                text("""
                    SELECT p.code FROM role_permissions rp
                    JOIN permissions p ON p.id = rp.permission_id
                    WHERE rp.role_id = :rid
                """),
                {"rid": role_id},
            )
        )
        .scalars()
        .all()
    )
    assert remaining == {p.value for p in ROLE_PERMISSION_MATRIX[SystemRole.INTEGRATOR]}


async def test_role_permissions_match_matrix(db_session: AsyncSession) -> None:
    """كل دور نظام يحمل صلاحيات المصفوفة بالضبط — لا أكثر ولا أقل."""
    await seed_system_metadata(db_session)

    rows = (
        await db_session.execute(
            text("""
                SELECT r.name, p.code
                FROM role_permissions rp
                JOIN roles r ON r.id = rp.role_id
                JOIN permissions p ON p.id = rp.permission_id
                WHERE r.is_system
            """)
        )
    ).all()

    actual: dict[str, set[str]] = {}
    for role_name, code in rows:
        actual.setdefault(role_name, set()).add(code)

    expected = {
        role.value: {p.value for p in perms} for role, perms in ROLE_PERMISSION_MATRIX.items()
    }
    assert actual == expected


# ═══════════════════════════════════════════════════════════════════
# ٥. القيود تعمل فعلاً — إثبات لا ادّعاء
# ═══════════════════════════════════════════════════════════════════
async def test_soft_delete_frees_unique_name(db_session: AsyncSession) -> None:
    """★ الحذف الناعم يحرّر الاسم — والصف المحذوف يبقى للتدقيق.

    الاختبار يُثبت **السلوكين معاً**، لأن أحدهما بلا الآخر لا قيمة له:
    فهرس فريد جزئي يحقّق تحرير الاسم، ولو لم يبقَ الصف القديم لما كان
    هناك تدقيق.
    """
    suffix = uuid.uuid4().hex
    username = f"reused-{suffix}"
    before = (
        await db_session.execute(text("SELECT count(*) FROM users"))
    ).scalar_one()
    await db_session.execute(
        text("""
            INSERT INTO users (id, username, email, password_hash, deleted_at)
            VALUES (:uid, :username, :email, 'x', now())
        """),
        {
            "uid": uuid7(),
            "username": username,
            "email": f"old-{suffix}@example.com",
        },
    )
    # الاسم نفسه حيّاً — يجب أن يمرّ لأن الأول محذوف ناعماً
    db_session.add(
        User(username=username, email=f"new-{suffix}@example.com", password_hash="x")
    )
    await db_session.flush()

    after = (await db_session.execute(text("SELECT count(*) FROM users"))).scalar_one()
    assert after == before + 2, "الصف المحذوف ناعماً يجب أن يبقى في الجدول لا أن يُحذف فعلاً"


async def test_soft_delete_unique_index_still_blocks_duplicate_live_names(
    db_session: AsyncSession,
) -> None:
    """الفهرس الجزئي لا يُلغي القيد على الأحياء — وإلا صار الحذف الناعم ثغرة."""
    db_session.add(User(username="dup-user", email="a@example.com", password_hash="x"))
    await db_session.flush()

    db_session.add(User(username="dup-user", email="b@example.com", password_hash="x"))
    with pytest.raises(IntegrityError) as exc:
        await db_session.flush()
    assert "uq_users_username_active" in str(exc.value)
    await db_session.rollback()


async def test_criticality_range_is_enforced(db_session: AsyncSession) -> None:
    """`criticality` خارج 1-5 مرفوض — مضاعِف الخطورة لا يقبل رقماً فلكياً."""
    db_session.add(Asset(name="srv-bad-criticality", criticality=9))
    with pytest.raises(IntegrityError) as exc:
        await db_session.flush()
    assert "ck_assets_criticality" in str(exc.value)
    await db_session.rollback()


async def test_closed_alert_requires_details(db_session: AsyncSession) -> None:
    """★ آلة الحالة: تنبيه «مغلق» بلا وقت إغلاق ولا سبب مرفوض من القاعدة.

    هذا هو معنى نقل قاعدة العمل إلى قاعدة البيانات: لا يمكن خرقها بخطأ في
    طبقة الخدمة ولا بكتابة مباشرة. لو بقيت في طبقة الخدمة وحدها، لكفى
    سكربت تصحيح واحد لكتابة حالة لا يعرفها النموذج.
    """
    now = datetime.now(UTC)
    db_session.add(
        AlertState(
            alert_id="alert-bad-closure",
            rule_id="5710",
            title="Brute force",
            severity=AlertSeverity.HIGH.value,
            risk_score=70,
            status=AlertStatus.CLOSED.value,  # بلا closed_at ولا close_reason
            dedup_key="5710|203.0.113.44|srv-db-01|3600",
            first_seen=now,
            last_seen=now,
        )
    )
    with pytest.raises(IntegrityError) as exc:
        await db_session.flush()
    assert "ck_alerts_state_closed_requires_details" in str(exc.value)
    await db_session.rollback()


async def test_last_seen_cannot_precede_first_seen(db_session: AsyncSession) -> None:
    """نافذة التكرار متماسكة: `last_seen` لا يسبق `first_seen`."""
    now = datetime.now(UTC)
    db_session.add(
        AlertState(
            alert_id="alert-time-travel",
            rule_id="5710",
            title="Time travel",
            severity=AlertSeverity.MEDIUM.value,
            risk_score=40,
            dedup_key="5710|q|w|3600",
            first_seen=now,
            last_seen=now - timedelta(minutes=5),
        )
    )
    with pytest.raises(IntegrityError) as exc:
        await db_session.flush()
    assert "ck_alerts_state_last_seen_after_first" in str(exc.value)
    await db_session.rollback()


async def test_note_rejects_unknown_alert(db_session: AsyncSession) -> None:
    """المفتاح الأجنبي إلى `alerts_state` فعّال — لا تعليق على تنبيه غير موجود."""
    db_session.add(
        AlertNote(
            alert_id="alert-does-not-exist",
            user_id=await _any_user_id(db_session),
            body="تعليق على تنبيه غير موجود",
        )
    )
    with pytest.raises(IntegrityError) as exc:
        await db_session.flush()
    assert "fk_alert_notes_alert_id_alerts_state" in str(exc.value)
    await db_session.rollback()


async def test_blank_note_body_is_rejected(db_session: AsyncSession) -> None:
    """`NOT NULL` يقبل `'   '` — وهذا القيد هو ما يرفض المسافات البيضاء.

    تعليق فيه مسافات يمرّ كأنه موجود بينما هو غائب فعلاً، ويظهر في الواجهة
    كسطر فارغ لا يُعرف سببه.
    """
    now = datetime.now(UTC)
    db_session.add(
        AlertState(
            alert_id="alert-blank-note",
            rule_id="5710",
            title="Note test",
            severity=AlertSeverity.LOW.value,
            risk_score=20,
            dedup_key="5710|a|b|3600",
            first_seen=now,
            last_seen=now,
        )
    )
    await db_session.flush()

    db_session.add(
        AlertNote(
            alert_id="alert-blank-note",
            user_id=await _any_user_id(db_session),
            body="   ",
        )
    )
    with pytest.raises(IntegrityError) as exc:
        await db_session.flush()
    assert "ck_alert_notes_body" in str(exc.value)
    await db_session.rollback()


async def test_api_key_scopes_reject_unknown_permission(db_session: AsyncSession) -> None:
    """مفتاح API لا يحمل صلاحية خارج الكتالوج."""
    db_session.add(
        ApiKey(
            name="bad-key",
            prefix="soc_abcd1234",
            key_hash="hash-unknown-scope",
            scopes=["system:admin", "delete:everything"],
            owner_id=await _any_user_id(db_session),
        )
    )
    with pytest.raises(IntegrityError) as exc:
        await db_session.flush()
    assert "ck_api_keys_scopes" in str(exc.value)
    await db_session.rollback()


async def test_api_key_scopes_reject_empty_array(db_session: AsyncSession) -> None:
    """★ والقيد الثاني لازم: المصفوفة الفارغة **محتواة في كل شيء** فتمرّ من `<@`.

    لولا `cardinality(scopes) > 0` لَقَبِل الجدول مفتاحاً بلا صلاحية واحدة —
    ويمرّ من قيد الاحتواء لأن المجموعة الخالية جزئية من أي مجموعة.
    """
    db_session.add(
        ApiKey(
            name="empty-key",
            prefix="soc_empty000",
            key_hash="hash-empty-scope",
            scopes=[],
            owner_id=await _any_user_id(db_session),
        )
    )
    with pytest.raises(IntegrityError) as exc:
        await db_session.flush()
    assert "ck_api_keys_scopes_non_empty" in str(exc.value)
    await db_session.rollback()


async def test_permission_code_must_match_resource_action(db_session: AsyncSession) -> None:
    """`code` = `resource:action` دائماً — لا تعريفان متناقضان لصلاحية واحدة."""
    db_session.add(Permission(code="events:read", resource="alerts", action="read"))
    with pytest.raises(IntegrityError) as exc:
        await db_session.flush()
    assert "ck_permissions_code_matches_resource_action" in str(exc.value)
    await db_session.rollback()


async def test_role_severity_max_is_bounded_by_enum(db_session: AsyncSession) -> None:
    """سقف الخطورة على الدور مقبول إن كان من المُعدَّد، ومرفوض إن لم يكن."""
    role = Role(name="SOC_Analyst_Intern", severity_max=AlertSeverity.HIGH.value)
    db_session.add(role)
    await db_session.flush()
    assert role.severity_max == AlertSeverity.HIGH.value

    db_session.add(Role(name="Bad_Intern", severity_max="not_a_severity"))
    with pytest.raises(IntegrityError) as exc:
        await db_session.flush()
    assert "ck_roles_severity_max" in str(exc.value)
    await db_session.rollback()


async def test_defaults_come_from_the_database(db_session: AsyncSession) -> None:
    """القيم الافتراضية تُضبط من قاعدة البيانات — لا من التطبيق.

    فرق عملي: القيمة الافتراضية في التطبيق تُنسى في أي كتابة لا تمرّ به
    (سكربت، تهجير بيانات، إصلاح يدوي). أما `server_default` فيرافق الجدول
    أينما ذهب.
    """
    asset = Asset(name="srv-defaults")
    db_session.add(asset)
    await db_session.flush()
    await db_session.refresh(asset)

    assert asset.criticality == AssetCriticality.MEDIUM
    assert asset.asset_type == AssetType.UNKNOWN.value
    assert asset.status == AssetStatus.UNKNOWN.value
    assert asset.environment == Environment.PRODUCTION.value
    assert asset.discovery_source == DiscoverySource.MANUAL.value
    assert asset.exposure == Exposure.INTERNAL.value
    assert asset.tags == []
    assert asset.compliance_scope == []
    assert asset.logs_expected is True
    assert asset.deleted_at is None


async def test_primary_key_is_uuid7_and_timestamps_are_set(db_session: AsyncSession) -> None:
    """المفتاح مُولَّد بـUUIDv7، والأزمنة يضبطها الخادم لا التطبيق.

    ⚠️ **ما لا يقيسه هذا الاختبار، مُعلَناً لا مسكوتاً عنه:** داخل معاملة
    واحدة تكون `now()` في PostgreSQL هي زمن بداية المعاملة نفسه، فـ
    `created_at` و`updated_at` متساويان دائماً ولا يمكن تمييز «هل عمل
    `onupdate`؟» بمقارنتهما هنا. فحص `onupdate` يقع على النموذج (أسفل)،
    وهو موضعه الصحيح لأن `onupdate` خاصية تُطبَّق في طبقة SQLAlchemy لا في
    قاعدة البيانات.
    """
    asset = Asset(name="srv-pk-probe")
    db_session.add(asset)
    await db_session.flush()
    await db_session.refresh(asset)

    assert asset.id.version == 7 and asset.id.variant == uuid.RFC_4122
    assert asset.created_at is not None
    assert asset.updated_at is not None
    assert asset.created_at.tzinfo is not None, (
        "الزمن بلا منطقة زمنية — كل الأزمنة UTC مخزَّنة بـTIMESTAMPTZ"
    )

    # النموذج يشير إلى أن `updated_at` يُحدَّث آلياً — وغيابُه يعني سجلاً
    # بأزمنة جامدة بعد أول تعديل، بلا أن يظهر أي خطأ.
    assert Asset.__table__.c.updated_at.onupdate is not None
    assert Asset.__table__.c.created_at.onupdate is None, (
        "created_at لا يُعدَّل بعد الإنشاء — وجود onupdate عليه خطأ"
    )
