"""مصنع تطبيق الـ API — نقطة الدخول الوحيدة.

    uvicorn app.main:app --reload

هذا الملف يربط المكوّنات الأساسية فقط: التسجيل، الإعدادات، الوسائط، معالجات
الاستثناءات، وتجميع المسارات. لا منطق مجال هنا إطلاقاً — كل منطق مجال يعيش
في `app/modules/` (المراحل القادمة).
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse

from app.api.v1.router import api_router
from app.core.clients import close_clients, init_elasticsearch, init_redis
from app.core.config import get_settings
from app.core.constants import DependencyStatus
from app.core.exceptions import register_exception_handlers
from app.core.health import check_dependencies
from app.core.idempotency import IdempotencyMiddleware
from app.core.logging import configure_logging, get_logger
from app.core.middleware import RequestContextMiddleware
from app.core.rate_limit import RateLimitMiddleware
from app.core.security_hardening import (
    HTTPSRedirectMiddleware,
    OriginValidationMiddleware,
    RequestSizeLimitMiddleware,
    SecurityHeadersMiddleware,
)
from app.db.seed import seed_system_metadata
from app.db.session import dispose_engine, get_session_factory

logger = get_logger(__name__)

# ── خط الأنابيب الخلفي ──────────────────────────────────────────────
# الفاصل الزمني بين دورتي معالجة (ثوانٍ)، وحجم الدفعة لكل دورة.
PIPELINE_INTERVAL_SEC = 15
PIPELINE_BATCH = 500


async def _seed_metadata() -> None:
    """يبذر كتالوج الصلاحيات والأدوار ونطاق بياناتها — ولا يُسقط الإقلاع إن فشل.

    ━━━ لماذا لا يُسقط الإقلاع؟ ━━━

    لنفس سبب عدم إسقاطه عند فشل Elasticsearch أو Redis: منصة مراقبة تعمل
    جزئياً أفضل من منصة لا تعمل. وهنا تحديداً، **الصفحة التي ستُظهر المشكلة
    هي نفسها التي تحتاج التطبيق حياً** — لو منع فشلُ البذر الإقلاع، لما
    استطاع المشغّل أن يفتح `/system/health` ليعرف أن قاعدة البيانات هي
    السبب. فيصبح العطل تشخيصاً يدوياً على الطرفية بدل تقرير في المنصة.

    ━━━ ولماذا لا يكفي `except Exception` وحده؟ ━━━

    لأن الحالتين الأكثر وقوعاً — قاعدة بيانات لم تُشغَّل بعد، وتهجيرات لم
    تُنفَّذ بعد — تحتاجان رسالتين مختلفتين تماماً. من يقرأ «فشل البذر»
    ويذهب يفحص الشبكة وهو لم يُشغّل `alembic upgrade head` يكون قد أضاع
    وقتاً في الاتجاه الخطأ، والفرق بين الحالتين معلوم في الاستثناء نفسه.
    """
    try:
        async with get_session_factory()() as session:
            await seed_system_metadata(session)
            await session.commit()
    except Exception as exc:
        # `UndefinedTableError` تُغلّفها SQLAlchemy في ProgrammingError.
        # نفحص نوع الاستثناء الأصلي بالاسم بدل استيراد asyncpg هنا: هذا
        # الملف لا يعرف بمحرّك قاعدة البيانات، ولا ينبغي أن يعرف.
        is_missing_schema = type(getattr(exc, "orig", None)).__name__ == "UndefinedTableError"
        if is_missing_schema:
            logger.error(
                "system_metadata_seed_skipped_schema_missing",
                hint="الجداول غير موجودة — نفّذ: alembic upgrade head من مجلد database/",
                error=str(exc),
            )
        else:
            logger.warning(
                "system_metadata_seed_failed",
                hint="التطبيق يقلع بلا بيانات نظامية — تحقق من /system/health",
                error=str(exc),
            )


async def _reconcile_asset_inventory() -> None:
    """Rebuild the identifiers that link real events to registered assets.

    Runs after the metadata seed and never blocks startup. A failure here is
    reported but the platform still starts: the map may be incomplete, but the
    dashboard and health endpoints remain reachable for diagnosis.
    """
    try:
        from app.modules.assets.reconcile import reconcile_asset_identifiers

        async with get_session_factory()() as session:
            report = await reconcile_asset_identifiers(session)
            logger.info(
                "asset_inventory_reconciled",
                revived_assets=report.revived_assets,
                identifiers_created=report.identifiers_created,
                conflicts=len(report.conflicts),
            )
    except Exception as exc:
        logger.warning(
            "asset_inventory_reconcile_failed",
            hint="خريطة الأجهزة قد تبقى بلا عناوين حتى تُحل المشكلة",
            error=str(exc),
        )


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """دورة حياة التطبيق: تهيئة العملاء عند الإقلاع، وإغلاقها عند الإطفاء.

    ملاحظة مقصودة: فشل الاتصال بـ Elasticsearch أو Redis **لا يمنع الإقلاع**.
    التطبيق يقلع ويُبلّغ بحالتها في `/system/health`. السبب: منصة مراقبة
    تشتغل جزئياً أفضل من منصة لا تشتغل — والمُنسّق هو من يقرّر إن كانت
    النسخة جاهزة عبر `/system/health/ready`.
    """
    settings = get_settings()

    logger.info(
        "application_starting",
        service=settings.app.name,
        version=settings.app.version,
        environment=settings.app.env,
    )

    await init_redis()
    await init_elasticsearch()

    # فحص إقلاع فعلي — يظهر فوراً في السجلات أي اعتمادية غير متاحة
    probes = await check_dependencies(settings)
    for probe in probes:
        log = logger.warning if probe.status == DependencyStatus.UNAVAILABLE else logger.info
        log(
            "startup_dependency_check",
            dependency=probe.name,
            status=probe.status,
            latency_ms=probe.latency_ms,
            detail=probe.detail,
        )

    # البذر **بعد** الفحص لا قبله: تقرير الاعتماديات يجب أن يعكس الاتصال
    # الخام، لا اتصالاً سبق أن جرّبه البذر. وقاعدة البيانات الفارغة منصة
    # لا يستطيع أحد الدخول إليها، فالبذر ليس اختيارياً في التثبيت الجديد.
    await _seed_metadata()
    await _reconcile_asset_inventory()

    # ── حلقات خلفية ─────────────────────────────────────────────────
    # حلقات دورية مستقلة؛ فشل دورة لا يُسقط التطبيق:
    #   (1) دورة الجمع: تفحص PostgreSQL السجلات الخام المستلمة وتحولها إلى
    #       أحداث موحّدة وتنبيهات — ويظل Elasticsearch فهرساً اختيارياً.
    #   (2) إدخال أرشيف Wazuh إلى خط الأحداث نفسه عند وجود الملف.
    #   (3) تحديث صحة المصادر وتسليم الأحداث للمشتركين عبر Webhook.
    pipeline_task = asyncio.create_task(_run_pipeline_loop())
    handoff_task = asyncio.create_task(_run_handoff_delivery_loop())
    health_task = asyncio.create_task(_run_source_health_loop())
    wazuh_archive_task = asyncio.create_task(_run_wazuh_archive_ingestion_loop())

    logger.info("application_ready", api_prefix=settings.app.api_v1_prefix)

    yield

    logger.info("application_shutting_down")
    pipeline_task.cancel()
    handoff_task.cancel()
    health_task.cancel()
    wazuh_archive_task.cancel()
    with suppress(asyncio.CancelledError):
        await pipeline_task
    with suppress(asyncio.CancelledError):
        await handoff_task
    with suppress(asyncio.CancelledError):
        await health_task
    with suppress(asyncio.CancelledError):
        await wazuh_archive_task
    await close_clients()
    await dispose_engine()
    logger.info("application_stopped")


async def _run_pipeline_loop() -> None:
    """حلقة المعالجة الدورية — تفحص السجلات الخام في PostgreSQL.

    الفاصل الزمني 15 ثانية: يكفي للمعاينة الفورية دون إثقال Elasticsearch
    بفهرسة متكررة بلا جديد. PostgreSQL هي مصدر الطابور؛ Elasticsearch فهرس
    اختياري للأحداث، وفشل دورة واحدة لا يوقف المحاولة التالية.
    """
    from app.db.session import get_session_factory
    from app.modules.ingestion.service import run_pipeline_once

    logger.info("pipeline_loop_started", interval_sec=PIPELINE_INTERVAL_SEC)

    while True:
        try:
            async with get_session_factory()() as session:
                stats = await run_pipeline_once(limit=PIPELINE_BATCH, session=session)
                if stats.get("scanned", 0):
                    logger.info(
                        "pipeline_loop_tick",
                        scanned=stats.get("scanned"),
                        valid=stats.get("valid"),
                        invalid=stats.get("invalid"),
                        skipped=stats.get("skipped"),
                        failed=stats.get("failed", 0),
                        alerts=stats.get("alerts"),
                    )
        except asyncio.CancelledError:
            logger.info("pipeline_loop_stopped")
            raise
        except Exception as exc:
            logger.warning("pipeline_loop_error", error=str(exc))

        await asyncio.sleep(PIPELINE_INTERVAL_SEC)


async def _run_source_health_loop() -> None:
    """Updates collector/source health from real last-heartbeat and last-event evidence."""
    from datetime import UTC, datetime, timedelta

    from sqlalchemy import select

    from app.core.constants import CollectorHealth
    from app.db.models.sources import Collector, LogSource

    while True:
        try:
            async with get_session_factory()() as session:
                now = datetime.now(UTC)
                collectors = list(
                    (await session.execute(select(Collector).where(Collector.deleted_at.is_(None), Collector.is_active.is_(True)))).scalars().all()
                )
                for collector in collectors:
                    if collector.last_heartbeat is None:
                        collector.status = CollectorHealth.UNKNOWN
                    elif now - collector.last_heartbeat > timedelta(seconds=collector.expected_interval_sec * 3):
                        collector.status = CollectorHealth.SILENT
                    else:
                        collector.status = CollectorHealth.ACTIVE

                sources = list(
                    (await session.execute(select(LogSource).where(LogSource.deleted_at.is_(None), LogSource.enabled.is_(True)))).scalars().all()
                )
                for source in sources:
                    reference = source.last_event_at or source.last_seen
                    if reference is None:
                        source.health_status = CollectorHealth.UNKNOWN
                    elif source.expected_interval_sec and now - reference > timedelta(seconds=source.expected_interval_sec * 3):
                        source.health_status = CollectorHealth.SILENT
                    else:
                        source.health_status = CollectorHealth.ACTIVE
                await session.commit()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("source_health_loop_error", error_type=type(exc).__name__)
        await asyncio.sleep(30)


async def _run_wazuh_archive_ingestion_loop() -> None:
    """Persists archived Wazuh agent events through the standard SIME pipeline."""
    from app.modules.ingestion.wazuh_archive import ingest_wazuh_archive_once

    archive_settings = get_settings().wazuh_archive
    logger.info(
        "wazuh_archive_ingestion_loop_started",
        interval_sec=archive_settings.poll_interval_seconds,
    )
    while True:
        try:
            if archive_settings.path.is_file():
                async with get_session_factory()() as session:
                    stats = await ingest_wazuh_archive_once(
                        archive_path=archive_settings.path,
                        cursor_path=archive_settings.cursor_path,
                        session=session,
                        batch_size=archive_settings.batch_size,
                    )
                if stats["scanned"]:
                    logger.info(
                        "wazuh_archive_ingestion_tick",
                        scanned=stats["scanned"],
                        accepted=stats["accepted"],
                        quarantined=stats["quarantined"],
                        failed=stats["failed"],
                        skipped=stats["skipped"],
                    )
        except asyncio.CancelledError:
            logger.info("wazuh_archive_ingestion_loop_stopped")
            raise
        except Exception as exc:
            logger.warning(
                "wazuh_archive_ingestion_loop_error",
                error_type=type(exc).__name__,
            )
        await asyncio.sleep(archive_settings.poll_interval_seconds)


async def _run_handoff_delivery_loop() -> None:
    """Delivers persisted normalized events and retries failures with backoff."""
    import httpx

    from app.modules.handoff.worker import deliver_webhook_subscriptions_once

    handoff_settings = get_settings().handoff
    logger.info(
        "handoff_delivery_loop_started",
        interval_sec=handoff_settings.poll_interval_seconds,
    )
    async with httpx.AsyncClient(
        timeout=handoff_settings.request_timeout_seconds,
        follow_redirects=False,
        trust_env=False,
    ) as client:
        while True:
            try:
                async with get_session_factory()() as session:
                    stats = await deliver_webhook_subscriptions_once(session, client)
                    if stats["delivered"] or stats["failed"]:
                        logger.info(
                            "handoff_delivery_tick",
                            subscriptions=stats["subscriptions"],
                            delivered=stats["delivered"],
                            failed=stats["failed"],
                        )
            except asyncio.CancelledError:
                logger.info("handoff_delivery_loop_stopped")
                raise
            except Exception as exc:  # عطل عابر لا يوقف دورة التسليم
                logger.warning(
                    "handoff_delivery_loop_error",
                    error_type=type(exc).__name__,
                )
            await asyncio.sleep(handoff_settings.poll_interval_seconds)


def create_app() -> FastAPI:
    """يبني تطبيق FastAPI كاملاً. مفصولة عن `app` لتسهيل الاختبار."""
    settings = get_settings()

    # التسجيل أولاً — حتى تُسجَّل كل خطوة لاحقة بالتنسيق الصحيح
    configure_logging(settings)

    # التوثيق التفاعلي مُعطَّل في الإنتاج — لا يُكشف سطح الـ API للعموم
    expose_docs = not settings.app.is_production

    application = FastAPI(
        title=settings.app.name,
        version=settings.app.version,
        summary="منصة إدارة السجلات المركزية والمراقبة الأمنية (SOC Platform — Project 1)",
        description=(
            "منصة المراقبة الأمنية وإدارة السجلات المركزية — المشروع الأول في بيئة SOC معيارية.\n\n"
            "**دور النظام:** جمع السجلات من المصادر التسعة (`windows`, `linux`, `network_device`, "
            "`firewall`, `web_server`, `application`, `dns`, `dhcp`, `vpn`) ← فك الترميز ← الفهرسة المركزية في "
            "Elasticsearch ← التوحيد في مخطط ECS ← توليد التنبيه الأوّلي بالقواعد ← العرض في لوحة "
            "تفاعلية لحظية ← التسليم الآلي للمشروعين 2 و3."
        ),
        contact={
            "name": "SOC Platform Engineering",
            "url": "https://soc-platform.local",
        },
        license_info={
            "name": "SOC Graduation Project License",
        },
        lifespan=lifespan,
        docs_url="/docs" if expose_docs else None,
        redoc_url="/redoc" if expose_docs else None,
        openapi_url="/openapi.json" if expose_docs else None,
        swagger_ui_parameters={
            "persistAuthorization": True,
            "docExpansion": "list",
            "filter": True,
            "displayRequestDuration": True,
            "tryItOutEnabled": True,
            "syntaxHighlight.theme": "monokai",
        },
        openapi_tags=[
            {"name": "System", "description": "السلامة، الجاهزية، الإصدار، الإعدادات، وتكامل Elasticsearch/Kibana/Wazuh"},
            {"name": "المصادقة", "description": "تسجيل الدخول، تجديد الرموز (JWT)، وإنهاء الجلسات"},
            {"name": "المستخدمون", "description": "إدارة حسابات المحللين والمشغلين وحالة القفل"},
            {"name": "الأدوار", "description": "مصفوفة الصلاحيات (RBAC) والأدوار النظامية ونطاقات البيانات"},
            {"name": "التدقيق", "description": "سجل التدقيق غير القابل للتعديل لجميع العمليات الحساسة"},
            {"name": "الأصول", "description": "مخزون الأجهزة والخوادم والشبكات المراقَبة ومستوى خطورتها"},
            {"name": "مصادر السجلات", "description": "إدارة مصادر السجلات المدعومة ومراقبة نبضات التجميع وصحتها"},
            {"name": "لوحة المراقبة", "description": "مؤشرات القيادة الأمنية اللحظية (EPS، الخطورة، التوزيع، الحالة)"},
            {"name": "الأحداث", "description": "البحث والتصفية في الأحداث الموحّدة وفق مخطط ECS"},
            {"name": "التنبيهات", "description": "إدارة التنبيهات الأمنية وتغيير حالتها وإسنادها"},
            {"name": "الجودة", "description": "مؤشرات جودة التطبيع، السجلات المحجوزة (Quarantine/DLQ)، والحقول المسقطة"},
            {"name": "التسليم", "description": "ترحيل الحزم الموحّدة والتنبيهات إلى المشروع 2 و 3 بتوقيع HMAC-SHA256"},
            {"name": "جمع السجلات", "description": "نقاط إدخال السجلات الخام وتشغيل دورة خط المعالجة"},
        ],
    )

    # ─── الوسائط — الترتيب مهم ──────────────────────────────────────
    # Starlette يُطبّق **آخر** وسيط أُضيف أولاً. الترتيب المطلوب على الطلب:
    #   HTTPS ← CORS ← رؤوس الأمان ← الحدود ← الحجم ← CSRF ← السياق ← التطبيق
    # وCORS في الخارج ليمرّ رأسه على استجابات 429/403 التي تُنتجها الوسائط
    # الأخرى — وإلا قرأها المتصفح كخطأ شبكة بلا سبب.
    application.add_middleware(IdempotencyMiddleware)
    application.add_middleware(RequestContextMiddleware)
    application.add_middleware(OriginValidationMiddleware)
    application.add_middleware(RequestSizeLimitMiddleware)
    application.add_middleware(RateLimitMiddleware)
    application.add_middleware(SecurityHeadersMiddleware)
    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.app.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["*"],
        expose_headers=[
            settings.app.request_id_header,
            "X-RateLimit-Limit",
            "X-RateLimit-Remaining",
            "X-RateLimit-Reset",
        ],
    )
    application.add_middleware(HTTPSRedirectMiddleware)

    # ─── الاستثناءات — بصيغة RFC 9457 موحّدة ────────────────────────
    register_exception_handlers(application)

    # ─── المسارات ───────────────────────────────────────────────────
    application.include_router(api_router, prefix=settings.app.api_v1_prefix)

    @application.get("/", include_in_schema=False)
    async def root() -> RedirectResponse:
        """التحويل إلى التوثيق — أو إلى تقرير السلامة في الإنتاج."""
        target = "/docs" if expose_docs else f"{settings.app.api_v1_prefix}/system/health"
        return RedirectResponse(url=target)

    return application


app = create_app()
