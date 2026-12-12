"""اتصال PostgreSQL — البيانات الوصفية فقط.

المحرّك (Engine) كائن وحيد يُنشأ عند الإقلاع ويُغلق عند الإطفاء. الجلسات
تُنشأ لكل طلب على حدة عبر `get_db_session` — لا جلسة مشتركة بين الطلبات.

الاستخدام في مسار API (المراحل القادمة):

    from app.db.session import get_db_session

    @router.get("/assets")
    async def list_assets(session: AsyncSession = Depends(get_db_session)):
        ...
"""

from __future__ import annotations

from collections.abc import AsyncGenerator

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.core.config import get_settings
from app.core.logging import get_logger

logger = get_logger(__name__)

_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None
_replica_engine: AsyncEngine | None = None
_replica_session_factory: async_sessionmaker[AsyncSession] | None = None


def get_engine() -> AsyncEngine:
    """يُنشئ المحرّك عند أول استخدام (Lazy) — يمنع الاتصال في وقت الاستيراد."""
    global _engine
    if _engine is None:
        settings = get_settings()
        _engine = create_async_engine(
            settings.postgres.dsn,
            pool_size=settings.postgres.pool_size,
            pool_timeout=settings.postgres.pool_timeout,
            pool_pre_ping=True,   # يكتشف الاتصالات الميتة بدل إرجاع خطأ للمستخدم
            echo=False,
        )
        logger.debug("postgres_engine_created", host=settings.postgres.host)
    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    """مصنع الجلسات — يُنشأ مرة واحدة."""
    global _session_factory
    if _session_factory is None:
        _session_factory = async_sessionmaker(
            bind=get_engine(),
            class_=AsyncSession,
            expire_on_commit=False,  # تُقرأ الكائنات بعد الإيداع دون استعلام إضافي
            autoflush=False,
        )
    return _session_factory


async def get_db_session() -> AsyncGenerator[AsyncSession, None]:
    """اعتمادية FastAPI — جلسة واحدة لكل طلب، تُغلق دائماً حتى عند الاستثناء."""
    factory = get_session_factory()
    async with factory() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise


def get_replica_engine() -> AsyncEngine:
    """محرّك القراءة: replica إن كان مُعرّفاً، وإلا الأساسي."""
    global _replica_engine
    settings = get_settings()
    if not settings.postgres.replica_dsn:
        return get_engine()
    if _replica_engine is None:
        _replica_engine = create_async_engine(
            settings.postgres.replica_dsn,
            pool_size=max(2, settings.postgres.pool_size // 2),
            pool_timeout=settings.postgres.pool_timeout,
            pool_pre_ping=True,
            echo=False,
        )
        logger.debug("postgres_replica_engine_created")
    return _replica_engine


def get_replica_session_factory() -> async_sessionmaker[AsyncSession]:
    global _replica_session_factory
    if _replica_session_factory is None:
        _replica_session_factory = async_sessionmaker(
            bind=get_replica_engine(),
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )
    return _replica_session_factory


async def get_read_session() -> AsyncGenerator[AsyncSession, None]:
    """جلسة قراءة (replica-ready) — fallback تلقائي للأساسي عند غياب replica."""
    factory = get_replica_session_factory()
    async with factory() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise


async def dispose_engine() -> None:
    """يُغلق كل الاتصالات — يُنادى من lifespan عند إطفاء التطبيق."""
    global _engine, _session_factory, _replica_engine, _replica_session_factory
    if _engine is not None:
        await _engine.dispose()
        logger.debug("postgres_engine_disposed")
    if _replica_engine is not None:
        await _replica_engine.dispose()
        logger.debug("postgres_replica_engine_disposed")
    _engine = None
    _session_factory = None
    _replica_engine = None
    _replica_session_factory = None
