"""بيئة Alembic — تهجيرات غير متزامنة.

الرابط يُقرأ من إعدادات التطبيق لا من `alembic.ini` — حتى يبقى مصدر
الحقيقة واحداً، ولا تُودَع كلمة سر في ملف مُتتبَّع.

المسار إلى `backend/` يُحسب من موقع هذا الملف لا من مجلد التشغيل، فيعمل
الأمر نفسه من `database/` محلياً ومن `/app/database` داخل الحاوية.
"""

from __future__ import annotations

import asyncio
import sys
from logging.config import fileConfig
from pathlib import Path

from alembic import context
from sqlalchemy import pool
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import async_engine_from_config

# ─── جعل حزمة `app` قابلة للاستيراد بغضّ النظر عن مجلد التشغيل ──────
# database/migrations/env.py ← ثلاثة مستويات للأعلى = جذر المستودع
_REPO_ROOT = Path(__file__).resolve().parents[2]
_BACKEND_DIR = _REPO_ROOT / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.core.config import get_settings  # noqa: E402
from app.db.base import Base  # noqa: E402

# ⚠️ هذا الاستيراد ليس تجميلاً — بدونه لا يرى Alembic أي جدول.
# `Base.metadata` لا يعرف الجداول حتى تُستورد أصنافها، فـ`alembic check`
# يمرّ نظيفاً على مخطط ناقص، وهذا فشل صامت لا فشل ظاهر.
# الاستيراد المقصود غير مستخدم مباشرةً، ولهذا `noqa`.
from app.db import models  # noqa: E402,F401

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# الرابط يأتي من الإعدادات المركزية
_settings = get_settings()
config.set_main_option("sqlalchemy.url", _settings.postgres.dsn)

# البيانات الوصفية التي يقارن بها Alembic عند --autogenerate
target_metadata = Base.metadata


def run_migrations_offline() -> None:
    """الوضع دون اتصال — يولّد SQL نصياً بلا اتصال بقاعدة البيانات.

    مفيد لمراجعة ما سيتنفّذ على قاعدة الإنتاج قبل تنفيذه فعلاً.
    """
    context.configure(
        url=_settings.postgres.dsn,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        compare_server_default=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection: Connection) -> None:
    """الإعداد الفعلي للتهجير على اتصال قائم."""
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        # كشف تغيّر نوع العمود أو قيمته الافتراضية — بدونه يمرّ تغيير
        # نوع عمود بصمت ويظهر لاحقاً كخطأ بيانات لا كخطأ تهجير.
        compare_type=True,
        compare_server_default=True,
    )
    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations() -> None:
    """إنشاء محرّك غير متزامن ثم تنفيذ التهجيرات داخله."""
    connectable = async_engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)
    await connectable.dispose()


def run_migrations_online() -> None:
    asyncio.run(run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
