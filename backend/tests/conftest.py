"""التجهيزات المشتركة للاختبارات.

━━━ القاعدة التي تحكم هذا الملف: الاختبار يفشل بصوت أو يتخطّى بسبب مذكور ━━━

اختبار تكامل يحتاج قاعدة بيانات. وحين لا تكون قاعدة البيانات متاحة —
وهي الحالة الغالبة على جهاز تصحيح لم تُشغَّل عليه Docker — هناك سلوكان:

  (١) يفشل الاختبار: فيصير «شغّل الاختبارات» و«قاعدة البيانات تعمل» شرطين
      مترابطين، ويفقد الأمر قيمته كفحص سريع. والأسوأ أن فريقاً يعتاد على
      رؤية فشل أحمر دائم يتوقّف عن قراءة الفشل — ولو كان فشلاً حقيقياً.
  (٢) يُتخطّى بصمت: فيبدو كل شيء أخضر والتحقق لم يحدث إطلاقاً. وهذا أسوأ
      من الفشل، لأنه يعطي **ثقة زائفة** — وهي بالضبط ما تمنعه قاعدة
      «لا تدّعِ ما لم تُنفّذه».

فاخترنا مساراً ثالثاً: `pytest.skip` **بسبب صريح مكتوب**، يظهر في تقرير
الاختبار ويقول ما ناقص وما الخطوة التالية. فالفارق بين «لم يُنفَّذ» و«نُفِّذ
ونجح» يبقى ظاهراً في المخرجات، لا مخفياً.
"""

from __future__ import annotations

import uuid
import warnings
from collections.abc import AsyncIterator
from datetime import datetime, UTC
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.api.v1.router import api_router
from app.core.config import get_settings
from app.core.constants import SystemRole
from app.core.exceptions import register_exception_handlers
from app.core.security import create_access_token
from app.db.models.assets import Asset
from app.db.dependency import get_db_session
from app.db.models.identity import Role, User
from app.db.models.sources import LogSource

# ═══════════════════════════════════════════════════════════════════
# وسم الاختبارات بحسب مجلدها — آلياً لا يدوياً
# ═══════════════════════════════════════════════════════════════════
# ⚠️ هذا الوسم **ليس تنظيماً تجميلياً**: بدونه لا يعمل `pytest -m unit`
# إطلاقاً. ملفات `tests/unit/` لا تحمل `pytestmark`، فالأمر يختار **صفراً**
# من الاختبارات ويُخرج نجاحاً — أي أن خطوة «شغّل اختبارات الوحدة» في أي
# خطّ تحقّق كانت تمرّ بلا أن تُنفّذ اختباراً واحداً. وهي أسوأ حالة ممكنة:
# ضوء أخضر على فحص لم يحدث، وهو بالضبط ما يمنعه رأس هذا الملف.
#
# ولماذا الوسم بالمجلد لا بسطر في كل ملف؟ لأن `pytestmark = pytest.mark.unit`
# في رأس كل ملف تعتمد على أن يتذكّر من يضيف ملفاً جديداً كتابتها. ومن نسيها
# لا يفشل: اختباره يبقى أخضر عند تشغيله وحده، ويختفي بصمت من التشغيل الكامل
# `-m unit`. والوسم بالمجلد يجعل الإغفال ممتنعاً بدل أن يكون معتمَداً على
# الانتباه — نفس المبدأ المطبَّق في `require_database` أدناه.
#
# ⚠️ وحين يفشل الوسم كله (حُذف هذا الخطّاف مثلاً) يخرج `pytest -m unit`
# برمز **5** («لم يُجمَع أي اختبار») لا برمز صفر — فالفشل مرئي لخطّ التحقّق
# الآلي ما دام يفحص رمز الخروج. وهذا سبب عدم كتابة اختبار يفحص الخطّاف
# نفسه: الفحص مدمج في pytest، واختبار يعيد تنفيذ ما يفعله pytest أصلاً
# يُضيف صيانة بلا تغطية.
_TESTS_ROOT = Path(__file__).resolve().parent

# المجلد ← الوسم. و`contract` مُدرَج قبل أن يوجد مجلدها: إضافتها لاحقاً
# تعمل بلا تعديل هنا، والمقابل أن مجلداً بلا مدخل يُنتج تحذيراً لا صمتاً.
_MARKER_BY_DIRECTORY = {
    "unit": pytest.mark.unit,
    "integration": pytest.mark.integration,
    "contract": pytest.mark.contract,
}


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """يوسم كل اختبار بحسب مجلده تحت `tests/`."""
    del config  # الخطّاف يتطلّب الوسيط ولا نستعمله
    for item in items:
        # ⚠️ المسار **نسبياً إلى `tests/`** لا مُطلقاً: البحث عن `unit` في
        # مسار مُطلق كان يطابق اسم مجلد في مسار المستودع نفسه (مثل
        # `.../integration-project/backend/tests/...`) فيُوسم كل شيء خطأً.
        # والجزء الأول بعد `tests/` هو المجموعة بحكم البنية لا بحكم الترتيب.
        try:
            relative = Path(str(item.path)).resolve().relative_to(_TESTS_ROOT)
        except ValueError:
            continue

        if len(relative.parts) < 2:
            # ملف اختبار مباشرةً في `tests/` — لا يدخل تحت أي وسم، فلا
            # يُشغّله `-m unit` ولا `-m integration`. التحذير يجعل خروجه
            # من التشغيل الكامل مرئياً بدل أن يُكتشف بعد أن يصير عادة.
            warnings.warn(
                f"اختبار بلا مجلد وسم: {relative} — ضعه في "
                "tests/unit أو tests/integration أو tests/contract",
                pytest.PytestCollectionWarning,
                stacklevel=1,
            )
            continue

        marker = _MARKER_BY_DIRECTORY.get(relative.parts[0])
        if marker is not None:
            item.add_marker(marker)


# ─── ذاكرة تشخيص الاتصال ────────────────────────────────────────────
# مسح الاتصال اختبارٌ بذاته، وتكراره في كل اختبار يضيف ثواني بلا فائدة.
# النتيجة تُخزَّن مرة واحدة، و`None` تعني «الاتصال سليم».
_connectivity_probe: dict[str, str | None] = {}


async def _probe_connectivity() -> str | None:
    """يتحقّق من إمكانية الوصول إلى PostgreSQL، ويعيد سبب التخطّي أو `None`.

    ⚠️ نفحص **وجود جدول `alembic_version`** لا مجرّد نجاح الاتصال. الفرق
    عملي: قاعدة بيانات تعمل وقابلة للاتصال لكن تهجيراتها لم تُنفَّذ تُنتج
    عشرات الأخطاء المتشابهة («العلاقة غير موجودة») تبدو كخلل في الكود وهي
    ليست كذلك. الفحص هنا يحوّلها إلى سطر واحد يقول الخطوة الناقصة.
    """
    engine = create_async_engine(get_settings().postgres.dsn, poolclass=NullPool)
    try:
        async with engine.connect() as connection:
            revision = (
                await connection.execute(text("SELECT to_regclass('public.alembic_version')"))
            ).scalar()
    except Exception as exc:  # noqa: BLE001 — أي فشل اتصال يعني التخطّي لا الفشل
        return (
            f"PostgreSQL غير متاحة ({type(exc).__name__}) — "
            "شغّل Docker Desktop ثم: docker compose --profile core up -d"
        )
    finally:
        await engine.dispose()

    if revision is None:
        return (
            "قاعدة البيانات متصلة لكن التهجيرات لم تُنفَّذ — "
            "نفّذ: cd database && alembic upgrade head"
        )
    return None


async def require_database() -> None:
    """يتخطّى الاختبار إن كانت قاعدة البيانات غير مهيّأة — بسبب مكتوب."""
    if "reason" not in _connectivity_probe:
        _connectivity_probe["reason"] = await _probe_connectivity()
    reason = _connectivity_probe["reason"]
    if reason:
        pytest.skip(reason)


@pytest.fixture(scope="session")
def settings():
    """الإعدادات المركزية — تعكس `.env` كما يقرأها التطبيق."""
    return get_settings()


@pytest.fixture
async def db_session() -> AsyncIterator[AsyncSession]:
    """جلسة داخل معاملة **تُلغى في النهاية** مهما حدث.

    ━━━ لماذا معاملة مُلغاة لا قاعدة بيانات تُفرَّغ بين الاختبارات؟ ━━━

    لأن التفريغ (`TRUNCATE`) يمحو البيانات المزروعة التي يحتاجها الاختبار
    التالي لإعداده، فيُضطر كل اختبار إلى البذر من جديد — وتصير الاختبارات
    بطيئة ومترابطة. أما لفّ كل اختبار في معاملة تُلغى، فيعطي **عزلاً كاملاً
    بلا كتابة دائمة**، ويسقط أثره لحظة انتهائه.

    ━━━ و`join_transaction_mode` ━━━

    البذر داخلياً ينادي `session.commit()`. بلا هذا الإعداد، إيداع الجلسة
    يُودِع المعاملة الخارجية أيضاً — فتُخترق العزلة وتتسرّب بيانات الاختبار
    إلى قاعدة البيانات الحقيقية. نمط `create_savepoint` يجعل إيداع الجلسة
    نقطة حفظ (Savepoint) داخل المعاملة الخارجية، فتبقى الإلغاءات النهائية
    شاملة وتبقى الاختبارات معزولة.

    ⚠️ محرّك جديد لكل اختبار: اختبارات هذا الملف قليلة، ووضوح دورة الحياة
    أنفع هنا من توفير أجزاء من الثانية يُدفع ثمنه بحالة مشتركة بين اختبارات.
    """
    await require_database()

    engine = create_async_engine(get_settings().postgres.dsn, poolclass=NullPool)
    try:
        async with engine.connect() as connection:
            transaction = await connection.begin()
            session = AsyncSession(
                bind=connection,
                expire_on_commit=False,
                join_transaction_mode="create_savepoint",
            )
            try:
                yield session
            finally:
                await session.close()
                # الإلغاء يقع حتى لو نجح الاختبار: لا نكتب شيئاً في القاعدة.
                await transaction.rollback()
    finally:
        await engine.dispose()


# ═══════════════════════════════════════════════════════════════════
# تجهيزات UC-03: مصادر السجلات
# ═══════════════════════════════════════════════════════════════════

@pytest.fixture
async def _app(db_session):
    """تطبيق FastAPI للاختبارات — يستخدم نفس معاملة الاختبار المعزولة."""
    from fastapi import FastAPI

    app = FastAPI()
    app.include_router(api_router, prefix="/api/v1")
    app.dependency_overrides[get_db_session] = lambda: db_session
    register_exception_handlers(app)
    return app


@pytest.fixture
async def client(_app) -> AsyncIterator[AsyncClient]:
    """عميل HTTP非同步 للاختبارات."""
    transport = ASGITransport(app=_app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


async def _get_or_create_role(session: AsyncSession, name: str) -> Role:
    """يسترجع دوراً بنظام أو ينشئه."""
    from sqlalchemy import select

    result = await session.execute(select(Role).where(Role.name == name))
    role = result.scalar_one_or_none()
    if role is None:
        role = Role(id=uuid.uuid4(), name=name, is_system=True)
        session.add(role)
        await session.flush()
    return role


async def _create_test_user(
    session: AsyncSession,
    username: str,
    role_name: str,
) -> User:
    """ينشئ مستخدم اختبار WITH دور."""
    role = await _get_or_create_role(session, role_name)
    user = User(
        id=uuid.uuid4(),
        username=username,
        email=f"{username}@test.internal",
        password_hash="!",
        is_active=True,
        password_changed_at=datetime.now(UTC),
    )
    session.add(user)
    await session.flush()

    from app.db.models.identity import UserRole

    session.add(UserRole(user_id=user.id, role_id=role.id))
    await session.flush()
    return user


@pytest.fixture
async def admin_user(db_session: AsyncSession) -> User:
    return await _create_test_user(db_session, "test_admin", str(SystemRole.SOC_ADMIN))


@pytest.fixture
async def analyst_user(db_session: AsyncSession) -> User:
    return await _create_test_user(db_session, "test_analyst", str(SystemRole.ANALYST_L1))


@pytest.fixture
async def viewer_user(db_session: AsyncSession) -> User:
    return await _create_test_user(db_session, "test_viewer", str(SystemRole.READ_ONLY))


def _auth_headers(user: User) -> dict[str, str]:
    token = create_access_token(subject=str(user.id))
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
async def admin_auth(admin_user: User) -> dict[str, str]:
    return _auth_headers(admin_user)


@pytest.fixture
async def analyst_auth(analyst_user: User) -> dict[str, str]:
    return _auth_headers(analyst_user)


@pytest.fixture
async def viewer_auth(viewer_user: User) -> dict[str, str]:
    return _auth_headers(viewer_user)


@pytest.fixture
async def asset(db_session: AsyncSession) -> Asset:
    a = Asset(
        id=uuid.uuid4(),
        name="test-asset-01",
        asset_type="server",
        criticality=3,
        environment="production",
        status="active",
        created_by=None,
    )
    db_session.add(a)
    await db_session.flush()
    return a


@pytest.fixture
async def log_source(db_session: AsyncSession, asset: Asset) -> LogSource:
    from app.core.constants import ConfigurationStatus, SourceStatus

    s = LogSource(
        id=uuid.uuid4(),
        name="test-log-source",
        source_type="linux",
        collector_type="syslog_ng",
        protocol="udp",
        endpoint="test.example.com",
        port=514,
        status=str(SourceStatus.UNVERIFIED),
        enabled=False,
        asset_id=asset.id,
        configuration_status=str(ConfigurationStatus.PENDING),
        health_status="unknown",
        original_format="json",
        environment="production",
        is_active=True,
        created_by=None,
    )
    db_session.add(s)
    await db_session.flush()
    return s


@pytest.fixture
async def verified_source(db_session: AsyncSession, asset: Asset) -> LogSource:
    from app.core.constants import CollectorHealth, ConfigurationStatus, SourceStatus

    s = LogSource(
        id=uuid.uuid4(),
        name="test-verified-source",
        source_type="windows",
        collector_type="wazuh_agent",
        protocol="tcp",
        endpoint="verified.example.com",
        port=1514,
        status=str(SourceStatus.VERIFIED),
        enabled=False,
        asset_id=asset.id,
        configuration_status=str(ConfigurationStatus.VALIDATED),
        health_status=str(CollectorHealth.ACTIVE),
        original_format="json",
        environment="production",
        is_active=True,
        created_by=None,
    )
    db_session.add(s)
    await db_session.flush()
    return s


@pytest.fixture
async def unverified_source(db_session: AsyncSession, asset: Asset) -> LogSource:
    from app.core.constants import ConfigurationStatus, SourceStatus

    s = LogSource(
        id=uuid.uuid4(),
        name="test-unverified-source",
        source_type="linux",
        collector_type="syslog_ng",
        protocol="udp",
        endpoint="unverified.example.com",
        port=514,
        status=str(SourceStatus.UNVERIFIED),
        enabled=False,
        asset_id=asset.id,
        configuration_status=str(ConfigurationStatus.PENDING),
        health_status="unknown",
        original_format="json",
        environment="production",
        is_active=True,
        created_by=None,
    )
    db_session.add(s)
    await db_session.flush()
    return s


@pytest.fixture
async def wazuh_source(db_session: AsyncSession, asset: Asset) -> LogSource:
    from app.core.constants import ConfigurationStatus, SourceStatus

    s = LogSource(
        id=uuid.uuid4(),
        name="test-wazuh-source",
        source_type="windows",
        collector_type="wazuh_agent",
        protocol="tcp",
        endpoint="wazuh-manager.example.com",
        port=1514,
        status=str(SourceStatus.VERIFIED),
        enabled=True,
        asset_id=asset.id,
        configuration_status=str(ConfigurationStatus.VALIDATED),
        health_status="active",
        original_format="json",
        environment="production",
        is_active=True,
        created_by=None,
    )
    db_session.add(s)
    await db_session.flush()
    return s


@pytest.fixture
async def syslog_source(db_session: AsyncSession, asset: Asset) -> LogSource:
    from app.core.constants import ConfigurationStatus, SourceStatus

    s = LogSource(
        id=uuid.uuid4(),
        name="test-syslog-source",
        source_type="linux",
        collector_type="syslog_ng",
        protocol="udp",
        endpoint="syslog.example.com",
        port=514,
        status=str(SourceStatus.VERIFIED),
        enabled=True,
        asset_id=asset.id,
        configuration_status=str(ConfigurationStatus.VALIDATED),
        health_status="active",
        original_format="json",
        environment="production",
        is_active=True,
        created_by=None,
    )
    db_session.add(s)
    await db_session.flush()
    return s
