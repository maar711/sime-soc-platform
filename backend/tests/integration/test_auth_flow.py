"""تدفّق المصادقة الكامل على قاعدة بيانات حقيقية — الوسم `integration`.

━━━ ⚠️ لماذا يوجد هذا الملف أصلاً؟ ━━━

لأن الملفين الآخرين في المرحلة 5 **يعترفان صراحةً بما لا يستطيعان إثباته**:

- `test_rbac_matrix.py` يثبت أن كل مسار محروس بالصلاحية **المقصودة** — ولا
  ينفّذ استعلاماً واحداً، فلا يثبت أن PostgreSQL تمنح تلك الصلاحيات فعلاً.
- `test_auth_api.py` يثبت ترجمة قرارات الخدمة إلى HTTP — والخدمة بديل،
  فالقرار نفسه غير مُختبَر.

فبين «الكود يطلب `users:admin`» و«قاعدة البيانات تمنح `users:admin`» فجوة،
وهذا الملف هو ما يردمها. بدونه تبقى مصفوفة RBAC خضراء بينما جدول
`role_permissions` فارغ أو مزارع بمصفوفة أخرى — وهو أسوأ ما يمكن أن يمنح
ثقة زائفة في نظام صلاحيات.

━━━ ⚠️ وحالة هذا الملف: مكتوب ولم يُنفَّذ بعد ━━━

`pip install -e ".[dev]"` لم يُنفَّذ، وDocker لم يُشغَّل، فلا تهجير نُفِّذ ولا
قاعدة بيانات قائمة. ولهذا **لا يُمرّ هذا الملف بصمت**: كل اختبار فيه يعتمد
على تجهيزة `db_session`، وهي تنادي `conftest.require_database()` الذي
يتخطّى **بسبب مكتوب** يظهر في تقرير الاختبار («PostgreSQL غير متاحة — شغّل
Docker Desktop») أو («التهجيرات لم تُنفَّذ — نفّذ: alembic upgrade head»).

فالفارق يبقى ظاهراً في المخرجات: لا ضوء أخضر على فحص لم يحدث، ولا شهادة
سلامة على قاعدة بيانات لم تُلمَس.

━━━ ⚠️ ولماذا لا يُعاد البذر بين الاختبارات؟ ━━━

لأن `db_session` تلُفّ كل اختبار في معاملة **تُلغى في النهاية** مهما حدث
(راجع `conftest.py`) — فالبذر يقع داخل معاملة الاختبار ويسقط معها. فلا
`TRUNCATE`، ولا حالة مشتركة، ولا اعتماد بين الاختبارات.

⚠️ وهذا يستلزم أن يتحمّل البذر التكرار: هو مصمَّم لذلك («يستعيد البنية ولا
يمسّ السياسة»)، واختباران يبذران في معاملتين منفصلتين لا يتزاحمان.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.constants import SystemRole
from app.core.dependencies import build_principal, get_current_principal
from app.core.exceptions import (
    AccountDisabledError,
    AccountLockedError,
    AuthenticationError,
    TokenInvalidError,
)
from app.core.security import decode_access_token, hash_password
from app.db.models.identity import LoginAudit, Role, RoleDataScope, User, UserRole
from app.db.seed import ROLE_PERMISSION_MATRIX, SYSTEM_GROUP_ALL_ID, seed_system_metadata
from app.modules.authentication import service

# كلمة سر تتجاوز السياسة الحالية (12 حرفاً و3 أصناف على الأقل) — وإلا فشل
# الاختبار في `create_user`/`change_password` لسبب لا علاقة له بما يفحصه.
_PASSWORD = "Str0ng-Passphrase-42"
_NEW_PASSWORD = "An0ther-Passphrase-77"


# ═══════════════════════════════════════════════════════════════════
# أدوات بناء الحالة
# ═══════════════════════════════════════════════════════════════════
async def _seeded(session: AsyncSession) -> None:
    """يزرع البنية الكاملة من `constants.py` — صلاحيات وأدواراً ونطاقاً."""
    await seed_system_metadata(session)


async def _role(session: AsyncSession, role: SystemRole) -> Role:
    row = (
        await session.execute(select(Role).where(Role.name == role.value))
    ).scalar_one()
    return row


async def _user_with_role(
    session: AsyncSession, role: SystemRole, *, username: str | None = None
) -> User:
    """ينشئ مستخدماً بدور واحد — بكلمة سر مُجزَّأة فعلاً بـArgon2id.

    ⚠️ `hash_password` الحقيقية لا نصّ ثابت: اختبار يضع
    `password_hash="x"` كان سيفشل في كل مسار مصادقة برسالة Argon2 غامضة،
    أو — وهو الأسوأ — يمرّ لو قُبل أي هاش. والتجزئة هنا تجعل `verify_password`
    تمرّ على الصراط الحقيقي.
    """
    role_row = await _role(session, role)
    user = User(
        username=username or f"u-{uuid.uuid4().hex[:12]}",
        email=f"{uuid.uuid4().hex[:12]}@example.org",
        password_hash=hash_password(_PASSWORD),
        full_name="مستخدم اختبار",
    )
    session.add(user)
    await session.flush()

    # `granted_by = NULL`: منح أوّلي من النظام لا من مستخدم — نفس ما يفعله
    # البذر، ويطابق تعليق العمود («NULL للمنح الأول أو من منحه النظام»).
    session.add(UserRole(user_id=user.id, role_id=role_row.id, granted_by=None))
    await session.flush()
    return user


# ═══════════════════════════════════════════════════════════════════
# ★★ الفجوة التي لا يسدّها غيره: هل تمنح قاعدة البيانات ما يدّعيه الكود؟
# ═══════════════════════════════════════════════════════════════════
@pytest.mark.parametrize("role", list(SystemRole), ids=lambda r: r.value)
async def test_the_database_grants_exactly_the_matrix_permissions(
    db_session: AsyncSession, role: SystemRole
) -> None:
    """★★ كل دور يحصل من PostgreSQL على **نفس** ما في `ROLE_PERMISSION_MATRIX`.

    هذا هو الفحص الذي يصرّح `test_rbac_matrix.py` بأنه لا يستطيعه. وهما
    معاً يُغلقان الحجّة: ذاك يقول «المسار يطلب الصلاحية الصحيحة»، وهذا يقول
    «الحساب يملكها فعلاً». وأي منهما وحده قابل للصواب مع خطأ الآخر: مصفوفة
    صحيحة على جداول فارغة، أو جداول مملوءة على مسارات بلا حرّاس.

    ⚠️ والمقارنة **تساوٍ تام** لا احتواء: الاحتواء كان يمرّ لو منحت القاعدة
    الدور صلاحيات زائدة — وهي بالضبط حالة «تصعيد صلاحية» التي يمنعها
    `_assert_no_privilege_escalation` في طبقة الكود، ولا شيء يمنعها في
    الجداول إن كُتب فيها صفّ بيد.

    ⚠️ ولا يُفحَص `SuperAdmin` وحده: سبع حالات لأن كل دور قائمة صريحة،
    وواحد منها (ReadOnly) **مشتقّ** بـ`endswith(":read")` — فهو الأرجح
    للانحراف لو تغيّر الكتالوج، ولا يُحرس إلا بفحصه كغيره.

    ⚠️ **وما لا يُثبته هذا الاختبار — يُقال لا يُسكَت عنه:** أن المصفوفة
    نفسها صحيحة. المتوقَّع مأخوذ منها، والبذر يكتب إليها، فلو كانت هي
    الخطأ (منح `ReadOnly` صلاحية كتابة مثلاً) لمرّ الفحص أخضر. فالفحص
    **دائريّ في هذه الجزئية وحدها**، وهو يردم فجوة أخرى بعينها: أن تكون
    المصفوفة صحيحة والجداول لا تعكسها — بذر لم يُنفَّذ، أو صفّ كُتب بيد،
    أو استعلام قراءة يكسر اتحاد الأدوار. أما صواب المصفوفة نفسها فيحرسه
    `_assert_no_privilege_escalation` ثم **مراجعة بشرية على `constants.py`** —
    ولا بديل عنها، لأن أي اختبار يقارن المصفوفة بنفسها لا يفحص شيئاً.
    """
    await _seeded(db_session)
    user = await _user_with_role(db_session, role)

    principal = await build_principal(db_session, user)

    expected = {permission.value for permission in ROLE_PERMISSION_MATRIX[role]}
    assert principal.permissions == expected
    assert principal.roles == (role.value,)


# ═══════════════════════════════════════════════════════════════════
# الدخول مع تدقيقه
# ═══════════════════════════════════════════════════════════════════
async def test_a_successful_login_returns_tokens_whose_claims_carry_no_permissions(
    db_session: AsyncSession,
) -> None:
    """★ رمز الوصول الحقيقي لا يحمل صلاحيات ولا أدواراً — وهذا قرار لا سهو.

    ⚠️ ولا يُفحَص هذا على رمز مبنيّ يدوياً: الفحص الحقيقي أن **ما أصدرته
    `service.login` فعلاً** خالٍ منها. رمزٌ فيه `permissions` يبقى صالحاً
    بصلاحياته القديمة حتى انتهائه — أي أن سحب صلاحية من مستخدم لا يسري
    لمدة 15 دقيقة كاملة، وهي المدة التي تُبطَل فيها أي مراجعة أمنية.

    ويفشل هذا الاختبار بمجرّد إضافة `"permissions": [...]` إلى حمولة
    `create_access_token` — أي قبل أن يلاحظ أحد أن السحب توقّف عن السريان.
    """
    await _seeded(db_session)
    user = await _user_with_role(db_session, SystemRole.ANALYST_L1)

    issued = await service.login(
        db_session, username=user.username, password=_PASSWORD
    )

    claims = decode_access_token(issued.access_token)
    assert "permissions" not in claims
    assert "roles" not in claims
    for key in ("sub", "jti", "typ", "iss", "aud", "iat", "exp"):
        assert key in claims, f"الحمولة تفتقد {key}"
    assert claims["sub"] == str(user.id)
    assert claims["typ"] == "access"


async def test_the_principals_permissions_match_the_role_after_login(
    db_session: AsyncSession,
) -> None:
    """الصلاحيات تُبنى في الدخول بنفس دالة الطلب المحمي — فلا تفترقان.

    ⚠️ سبب الفحص: `IssuedAuth.principal` و`get_current_principal` يبنيان
    الهوية بدالة واحدة (`build_principal`) عن قصد. فلو انفصل البناءان،
    لأظهرت استجابة الدخول صلاحيات ثم اختفت عند أول تحديث صفحة — ويبدو ذلك
    عطلاً في الواجهة وهو في الحقيقة اختلاف مصدر.

    ⚠️ و`get_current_principal` **دالة عادية** لا كائن `Depends` — تُنادى
    مباشرةً بوسيطين. وهذا ما يُتيح الفحص بلا خادم: الفحص يقع على الدالة
    التي يناديها الإطار فعلاً، لا على نسخة منها في الاختبار.
    """
    await _seeded(db_session)
    user = await _user_with_role(db_session, SystemRole.ANALYST_L2)

    issued = await service.login(
        db_session, username=user.username, password=_PASSWORD
    )

    from_request = await get_current_principal(
        _FakeRequest(issued.access_token), db_session
    )
    assert issued.principal.permissions == from_request.permissions
    assert issued.principal.roles == from_request.roles


async def test_a_failed_login_is_audited_and_reveals_nothing(
    db_session: AsyncSession,
) -> None:
    """★ كل محاولة فاشلة تُكتب في `login_audit` — وهذا مطلب Prompt 06 حرفياً.

    ⚠️ ولا يُفحَص الاستثناء وحده: كتابة السطر هي **نصف المطلب**، وهي الجزء
    الذي يفشل صامتاً. `get_db_session` يتراجع عند أي استثناء، فبلا `commit`
    صريح في مسار الفشل (القرار ٤ في `service.py`) يضيع سطر التدقيق وعدّاد
    المحاولات معاً، **وتبدو كل استجابة صحيحة تماماً**. فوجود الصفّ في القاعدة
    بعد رفع الاستثناء هو الدليل على أن الإيداع وقع قبل الرفع.

    ⚠️ والرسالة لا تكشف وجود الحساب: أي حساب غير موجود يُرفض بنفس الخطأ
    العام، فلا يصير الـ API أداة تعداد أسماء. و`login` يتحقّق من هاش وهمي
    قبل الرفع (تسوية الزمن) — وهذا لا يُفحَص هنا لأنه فرق توقيت لا فرق سلوك.
    """
    await _seeded(db_session)
    user = await _user_with_role(db_session, SystemRole.READ_ONLY)

    with pytest.raises(AuthenticationError) as wrong_password:
        await service.login(
            db_session, username=user.username, password="definitely-not-it"
        )
    with pytest.raises(AuthenticationError) as unknown_user:
        await service.login(
            db_session, username="no-such-account", password="definitely-not-it"
        )

    # الرسالة نفسها للحالتين — لا قناة تعداد.
    assert wrong_password.value.detail == unknown_user.value.detail

    rows = (
        await db_session.execute(
            select(LoginAudit.username_attempted).where(
                LoginAudit.username_attempted.in_([user.username, "no-such-account"])
            )
        )
    ).scalars().all()
    # ⚠️ الاسم غير الموجود يُسجَّل **كما كُتب** لا كما وُجد — وهذا ما يجعل
    # التدقيق يكشف هجمات التعداد بدل أن يخفيها.
    assert set(rows) == {user.username, "no-such-account"}


async def test_exceeding_attempts_locks_the_account_even_against_the_right_password(
    db_session: AsyncSession,
) -> None:
    """★ القفل يُفحَص **بكلمة السر الصحيحة** — وإلا فهو تأخير لا حماية.

    ⚠️ هذا هو الفحص الذي يهمّ: اختبار أن الخامسة تُعيد 423 يثبت الرمز،
    ولا يثبت أن المهاجم توقّف. والسؤال الأمني هو: بعد استنفاد المحاولات،
    هل ينجح الاعتماد **الصحيح**؟ إن نجح، فالقفل زينة: العدّاد يرتفع والرمز
    يتغيّر والوصول يبقى مفتوحاً.

    ⚠️ وحدّ العدد **لا يُثبَّت نصاً**: الحدّ إعداد (`AUTH_MAX_FAILED_ATTEMPTS`)،
    وتثبيته كان يُفشل الاختبار عند تغيير سياسة مشروعة. المُثبَّت هو الأثر:
    القفل يقع، ويُسجَّل، ويُرفض بعده الاعتماد الصحيح.

    ⚠️ والحلقة تقبل الاستثناءين معاً لأن المحاولة التي تُفعّل القفل ترفع
    `AccountLockedError` وحدها قبلها (بينما `register_failed_attempt` يزيد
    العدّاد ثم يقفل بـ`>=`، فالمحاولة الخامسة هي التي تقفل عند الحدّ 5).
    فقبول أحدهما وحده كان يجعل الاختبار يعتمد على أي محاولة ستقفل — وهو
    تفصيل لا يهمّ بقدر ما يهمّ أن القفل وقع وأنه يمنع.
    """
    await _seeded(db_session)
    user = await _user_with_role(db_session, SystemRole.READ_ONLY)
    limit = get_settings().auth.max_failed_attempts

    for _ in range(limit):
        with pytest.raises((AuthenticationError, AccountLockedError)):
            await service.login(db_session, username=user.username, password="wrong")

    await db_session.refresh(user)
    assert user.is_locked is True
    assert user.locked_until is not None
    assert user.locked_until > datetime.now(UTC)
    assert user.failed_attempts >= limit

    # ★ والمحاولة الصحيحة الآن مرفوضة — القفل حقيقي لا شكلي.
    with pytest.raises(AccountLockedError):
        await service.login(db_session, username=user.username, password=_PASSWORD)


# ═══════════════════════════════════════════════════════════════════
# التدوير وإبطال الجلسات
# ═══════════════════════════════════════════════════════════════════
async def test_refresh_rotates_and_reusing_the_old_token_kills_every_session(
    db_session: AsyncSession,
) -> None:
    """★ إعادة استخدام رمز مُدوَّر تُبطل **كل** الجلسات وتُسجَّل — لا تُرفض فقط.

    ⚠️ كشف السرقة هو الغرض، لا رفض الرمز. والفرق عملي: رفضٌ صامت يُبقي
    السارق داخل الجلسة التي أنشأها بالتدوير، فيستمر بلا أن يعرف أحد. أما
    إبطال كل الجلسات فيقطع السارق والضحية معاً — وهو الثمن المعلَن الذي
    دفعه القرار ٨ في `service.py` عمداً.

    ⚠️ ويلزم لتشغيل هذا الفحص أن يكون التجديد **صفّاً جديداً** لا تحديثاً في
    المكان: لو مُحي الهاش القديم لصار «رمز مُعاد استخدامه» و«رمز لا وجود له»
    الحالة نفسها، ولبقي السطر القديم بلا أثر يُقارَن به — فيمرّ الكشف كأنه
    لم يكن.
    """
    await _seeded(db_session)
    user = await _user_with_role(db_session, SystemRole.READ_ONLY)

    issued = await service.login(db_session, username=user.username, password=_PASSWORD)
    rotated = await service.refresh(db_session, refresh_token=issued.refresh_token)

    assert rotated.refresh_token != issued.refresh_token

    # تقديم الرمز القديم = إعادة استخدام رمز مُدوَّر.
    with pytest.raises(TokenInvalidError):
        await service.refresh(db_session, refresh_token=issued.refresh_token)

    # ★ والرمز الجديد أيضاً صار مُبطَلاً — لأن الحساب كله سُحب.
    with pytest.raises(TokenInvalidError):
        await service.refresh(db_session, refresh_token=rotated.refresh_token)


async def test_changing_the_password_revokes_every_session(
    db_session: AsyncSession,
) -> None:
    """تغيير كلمة السر يُبطل كل الجلسات — وهو الإجراء المتوقَّع عند الشك في تسرّب."""
    await _seeded(db_session)
    user = await _user_with_role(db_session, SystemRole.READ_ONLY)

    issued = await service.login(db_session, username=user.username, password=_PASSWORD)
    principal = await build_principal(db_session, user)

    revoked = await service.change_password(
        db_session,
        principal=principal,
        current_password=_PASSWORD,
        new_password=_NEW_PASSWORD,
    )

    assert revoked >= 1
    with pytest.raises(TokenInvalidError):
        await service.refresh(db_session, refresh_token=issued.refresh_token)

    # والكلمة الجديدة تعمل — وإلا كان «الإبطال» قد أبطل الحساب نفسه.
    await service.login(db_session, username=user.username, password=_NEW_PASSWORD)


async def test_deactivating_a_user_cuts_access_immediately(
    db_session: AsyncSession,
) -> None:
    """★ التعطيل يسري على الجلسة القائمة فوراً — بخلاف القفل.

    ⚠️ هذا الاختبار يقيس **الفرق بين القفل والتعطيل** لا حالة واحدة منهما:
    القفل لا يُفحَص في `get_current_principal` عن قصد (وإلا صار حارس
    التخمين أداة حجب ضد صاحب الحساب)، بينما التعطيل قرار إداري غايته سحب
    الوصول — فيُفحَص في كل طلب.

    ⚠️ والرمزان واحد: `get_current_principal` يقرأ `is_active` من الصفّ في
    كل طلب، فحساب عُطِّل الآن يُرفض برمزه الصالح الآن. ولا يُفحَص بترويسة
    مصنوعة: الرمز صادر من `login` فعلاً، وهذا كل الفرق بين إثبات السلوك
    وإثبات وجود رمز.

    ⚠️ والتعطيل يقع **بعد** الدخول عمداً: لو أُعطِّل الحساب قبله لفشل
    `login` نفسه، ولما ثبت أن الجلسة القائمة انقطعت — وهو ما يهمّ هنا.
    """
    await _seeded(db_session)
    user = await _user_with_role(db_session, SystemRole.READ_ONLY)

    issued = await service.login(db_session, username=user.username, password=_PASSWORD)

    user.is_active = False
    await db_session.flush()

    with pytest.raises(AccountDisabledError):
        await get_current_principal(_FakeRequest(issued.access_token), db_session)


# ═══════════════════════════════════════════════════════════════════
# ★ نطاق البيانات — الفشل المُغلق، والمُثبِت الموعود في المهمة 79
# ═══════════════════════════════════════════════════════════════════
async def test_a_role_with_grp_all_is_unrestricted(
    db_session: AsyncSession,
) -> None:
    """`grp-all` تُترجم إلى `None` — أي «مفتوح» لا «لا يرى شيئاً»."""
    await _seeded(db_session)
    user = await _user_with_role(db_session, SystemRole.SUPER_ADMIN)

    principal = await build_principal(db_session, user)

    assert principal.data_scope_group_ids is None
    assert principal.is_unrestricted is True


async def test_removing_the_scope_rows_makes_the_role_see_nothing(
    db_session: AsyncSession,
) -> None:
    """★★ IDOR: دور بلا صفوف نطاق يرى **صفراً** — والفارق بين `None` و`∅`.

    هذا هو الفحص الذي تعتمد عليه القاعدة الأمنية كلها، وهو **المُثبِت الذي
    وُعد به في المهمة 79** والتي كانت تُحال إلى المرحلة 12.

    ⚠️ ما يُثبَت هنا شيئان، وكلٌّ منهما يفشل وحده:

    **١.** أن حذف الصفوف يُنتج `frozenset()` لا `None`. وهذه هي **كل** قاعدة
    الفشل المُغلق: لو أُعيد `None` عن دور بلا نطاق، لصار كل دور بلا صفّ
    نطاق — وهو خطأ إعداد شائع — **يرى المخزون كله** بدل أن يرى لا شيء.
    والعكس (جعل `None` تعني «لا شيء») يحجب `SuperAdmin` عن كل شيء.

    **٢.** أن `can_see_group` تحجب فعلاً، لا أن تحمل قيمة تُفحَص لاحقاً.
    الاثنان معاً يجعلان الحجب حكماً في الكائن لا أملاً في موضع الاستخدام.

    ⚠️ والحذف داخل معاملة الاختبار ويسقط معها (راجع رأس الملف) — فلا تُمسّ
    بيانات حقيقية، ولا يتأثّر اختبار تالٍ.
    """
    await _seeded(db_session)
    user = await _user_with_role(db_session, SystemRole.ANALYST_L1)
    role_row = await _role(db_session, SystemRole.ANALYST_L1)

    # الحالة الأولى: مبذور بنطاق `grp-all` — أي مفتوح.
    assert (await build_principal(db_session, user)).is_unrestricted is True

    await db_session.execute(
        delete(RoleDataScope).where(RoleDataScope.role_id == role_row.id)
    )
    await db_session.flush()

    principal = await build_principal(db_session, user)

    assert principal.data_scope_group_ids == frozenset()
    assert principal.is_unrestricted is False
    # ⚠️ ولا يُستثنى `grp-all` نفسه: دور بلا صفوف لا يرى حتى المجموعة
    # النظامية — وإلا كان الاستثناء باباً خلفياً يُعيد الحالة الأولى.
    assert principal.can_see_group(SYSTEM_GROUP_ALL_ID) is False
    assert principal.can_see_group(uuid.uuid4()) is False


# ═══════════════════════════════════════════════════════════════════
# أدوات صغيرة
# ═══════════════════════════════════════════════════════════════════
class _FakeRequest:
    """بديل `Request` يحمل ترويسة تفويض واحدة.

    ⚠️ لماذا كائن كامل بدل `SimpleNamespace`؟ لأن `_bearer_token` تقرأ
    `request.headers.get("Authorization")` — فالاختبار يحاكي **السطح
    الذي تستعمله الدالة فعلاً**، لا `Request` كلها. ولو وُسِّعت الدالة
    لتقرأ شيئاً آخر (عنوان العميل مثلاً) لانكشف ذلك فوراً بـ`AttributeError`
    بدل أن يمرّ الفحص على كائن يتصادف أنه يحمل ما يكفي.
    """

    def __init__(self, access_token: str) -> None:
        self.headers = {"Authorization": f"Bearer {access_token}"}
