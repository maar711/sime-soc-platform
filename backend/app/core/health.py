"""فحص سلامة الاعتماديات الخارجية.

هذا **تنفيذ حقيقي** لفحص الاتصال، لا محاكاة: كل فحص يُنفّذ عملية فعلية على
الخدمة (استعلام SQL، PING، استعلام حالة العنقود) ويقيس زمنها.

المبدأ الحاكم: لا يكذب التقرير أبداً. إن تعذّر الوصول إلى خدمة، يقول
`unavailable` مع السبب — ولا يُخفي الفشل ولا يرمي استثناءً يُسقط الـ API.
السلامة تقيس الواقع؛ ومن يعتمد على الواقع هو المُنسّق (Orchestrator).
"""

from __future__ import annotations

import asyncio
import time
from datetime import UTC, datetime

import httpx
from sqlalchemy import text

from app.core.clients import get_elasticsearch, get_redis
from app.core.config import Settings, get_settings
from app.core.constants import DependencyStatus
from app.core.logging import get_logger
from app.db.session import get_engine
from app.schemas.system import DependencyHealth, HealthResponse

logger = get_logger(__name__)

# لحظة إقلاع العملية — لحساب مدة التشغيل
_STARTED_AT = time.monotonic()
_STARTED_WALL = datetime.now(UTC)

# مهلة الفحص الواحد. قصيرة عن قصد: فحص السلامة يجب أن يجيب بسرعة،
# وخدمة لا تستجيب خلال 3 ثوانٍ تُعدّ غير متاحة من منظور تشغيلي.
PROBE_TIMEOUT_SECONDS = 3.0


def uptime_seconds() -> float:
    """مدة تشغيل العملية بالثواني."""
    return round(time.monotonic() - _STARTED_AT, 3)


def started_at() -> datetime:
    """لحظة إقلاع العملية (UTC)."""
    return _STARTED_WALL


# ═══════════════════════════════════════════════════════════════════
# الفحوص الفردية
# ═══════════════════════════════════════════════════════════════════
async def probe_postgres() -> DependencyHealth:
    """استعلام فعلي `SELECT 1` — أثقل قليلاً من فحص المنفذ لكنه يثبت أن
    قاعدة البيانات قادرة فعلاً على تنفيذ استعلام، لا مجرد قبول اتصال TCP."""
    started = time.perf_counter()
    try:
        engine = get_engine()
        async with asyncio.timeout(PROBE_TIMEOUT_SECONDS):
            async with engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
        latency = round((time.perf_counter() - started) * 1000, 2)
        return DependencyHealth(name="postgres", status=DependencyStatus.OK, latency_ms=latency)
    except TimeoutError:
        return DependencyHealth(
            name="postgres",
            status=DependencyStatus.UNAVAILABLE,
            detail=f"انتهت المهلة بعد {PROBE_TIMEOUT_SECONDS} ثانية",
        )
    except Exception as exc:
        return DependencyHealth(
            name="postgres",
            status=DependencyStatus.UNAVAILABLE,
            detail=f"{type(exc).__name__}: {exc}"[:300],
        )


async def probe_redis() -> DependencyHealth:
    """أمر `PING` فعلي."""
    started = time.perf_counter()
    try:
        redis = get_redis()
        async with asyncio.timeout(PROBE_TIMEOUT_SECONDS):
            await redis.ping()
        latency = round((time.perf_counter() - started) * 1000, 2)
        return DependencyHealth(name="redis", status=DependencyStatus.OK, latency_ms=latency)
    except RuntimeError as exc:
        return DependencyHealth(
            name="redis", status=DependencyStatus.NOT_CONFIGURED, detail=str(exc)[:300]
        )
    except TimeoutError:
        return DependencyHealth(
            name="redis",
            status=DependencyStatus.UNAVAILABLE,
            detail=f"انتهت المهلة بعد {PROBE_TIMEOUT_SECONDS} ثانية",
        )
    except Exception as exc:
        return DependencyHealth(
            name="redis",
            status=DependencyStatus.UNAVAILABLE,
            detail=f"{type(exc).__name__}: {exc}"[:300],
        )


async def probe_elasticsearch() -> DependencyHealth:
    """استعلام `_cluster/health` الفعلي.

    العنقود في حالة `yellow` يُعدّ `degraded` لا `unavailable` — لأن عنقوداً
    بعقدة واحدة يعمل ويكتب ويقرأ، لكن نسخه المتماثلة غير موزّعة. هذا شائع في
    بيئة التطوير ويجب ألا يُعطّل النظام.
    """
    started = time.perf_counter()
    try:
        es = get_elasticsearch()
        if es is None:
            return DependencyHealth(
                name="elasticsearch",
                status=DependencyStatus.NOT_CONFIGURED,
                detail="ELASTICSEARCH_HOSTS فارغ",
            )

        async with asyncio.timeout(PROBE_TIMEOUT_SECONDS):
            health = await es.cluster.health()

        latency = round((time.perf_counter() - started) * 1000, 2)
        cluster_status = health.get("status", "unknown")

        if cluster_status == "red":
            return DependencyHealth(
                name="elasticsearch",
                status=DependencyStatus.UNAVAILABLE,
                latency_ms=latency,
                detail=f"حالة العنقود: {cluster_status} — شاردات رئيسية غير مُسنَدة",
            )
        if cluster_status == "yellow":
            return DependencyHealth(
                name="elasticsearch",
                status=DependencyStatus.DEGRADED,
                latency_ms=latency,
                detail="حالة العنقود: yellow — يعمل، لكن النسخ المتماثلة غير موزّعة",
            )
        return DependencyHealth(
            name="elasticsearch",
            status=DependencyStatus.OK,
            latency_ms=latency,
            detail=f"حالة العنقود: {cluster_status}",
        )
    except TimeoutError:
        return DependencyHealth(
            name="elasticsearch",
            status=DependencyStatus.UNAVAILABLE,
            detail=f"انتهت المهلة بعد {PROBE_TIMEOUT_SECONDS} ثانية",
        )
    except Exception as exc:
        return DependencyHealth(
            name="elasticsearch",
            status=DependencyStatus.UNAVAILABLE,
            detail=f"{type(exc).__name__}: {exc}"[:300],
        )


async def probe_http_endpoint(
    *,
    name: str,
    endpoint: str,
    required: bool = False,
    verify_tls: bool = True,
    auth: httpx.BasicAuth | None = None,
) -> DependencyHealth:
    """Checks an internal HTTP health endpoint without exposing response bodies."""
    if not endpoint:
        return DependencyHealth(
            name=name,
            status=DependencyStatus.NOT_CONFIGURED,
            required=required,
            detail="عنوان الفحص غير مُهيّأ",
        )

    started = time.perf_counter()
    try:
        async with httpx.AsyncClient(
            timeout=PROBE_TIMEOUT_SECONDS,
            verify=verify_tls,
            trust_env=False,
            follow_redirects=False,
        ) as client:
            response = await client.get(endpoint, auth=auth)

        latency = round((time.perf_counter() - started) * 1000, 2)
        if 200 <= response.status_code < 400:
            return DependencyHealth(
                name=name,
                status=DependencyStatus.OK,
                required=required,
                latency_ms=latency,
                detail=f"HTTP {response.status_code}",
            )
        return DependencyHealth(
            name=name,
            status=DependencyStatus.UNAVAILABLE,
            required=required,
            latency_ms=latency,
            detail=f"استجاب الفحص برمز HTTP {response.status_code}",
        )
    except TimeoutError:
        return DependencyHealth(
            name=name,
            status=DependencyStatus.UNAVAILABLE,
            required=required,
            detail=f"انتهت المهلة بعد {PROBE_TIMEOUT_SECONDS} ثانية",
        )
    except httpx.HTTPError as exc:
        return DependencyHealth(
            name=name,
            status=DependencyStatus.UNAVAILABLE,
            required=required,
            detail=f"تعذّر الوصول إلى نقطة الفحص ({type(exc).__name__})",
        )


async def probe_syslog_ng(settings: Settings | None = None) -> DependencyHealth:
    """Checks the configured TCP Syslog listener without sending a log record."""
    settings = settings or get_settings()
    host = settings.health.syslog_host
    port = settings.collector.tcp_port
    started = time.perf_counter()
    writer: asyncio.StreamWriter | None = None
    try:
        async with asyncio.timeout(PROBE_TIMEOUT_SECONDS):
            _reader, writer = await asyncio.open_connection(host, port)
        latency = round((time.perf_counter() - started) * 1000, 2)
        return DependencyHealth(
            name="syslog-ng",
            status=DependencyStatus.OK,
            required=False,
            latency_ms=latency,
            detail=f"مستمع TCP متاح على {port}",
        )
    except TimeoutError:
        return DependencyHealth(
            name="syslog-ng",
            status=DependencyStatus.UNAVAILABLE,
            required=False,
            detail=f"تعذّر الوصول إلى مستمع TCP على {port}",
        )
    except OSError as exc:
        return DependencyHealth(
            name="syslog-ng",
            status=DependencyStatus.UNAVAILABLE,
            required=False,
            detail=f"تعذّر الوصول إلى مستمع Syslog ({type(exc).__name__})",
        )
    finally:
        if writer is not None:
            writer.close()
            await writer.wait_closed()


async def probe_wazuh_manager(settings: Settings | None = None) -> DependencyHealth:
    """Authenticates to the Wazuh API; the credential is never returned."""
    settings = settings or get_settings()
    if not settings.wazuh.is_configured:
        return DependencyHealth(
            name="wazuh-manager",
            status=DependencyStatus.NOT_CONFIGURED,
            required=False,
            detail="إعداد واجهة Wazuh API غير مكتمل",
        )

    endpoint = f"{settings.wazuh.api_url.rstrip('/')}/security/user/authenticate?raw=true"
    return await probe_http_endpoint(
        name="wazuh-manager",
        endpoint=endpoint,
        required=False,
        verify_tls=settings.wazuh.api_verify_tls,
        auth=httpx.BasicAuth(
            settings.wazuh.api_user,
            settings.wazuh.api_password,
        ),
    )


async def probe_wazuh_indexer(settings: Settings | None = None) -> DependencyHealth:
    """Checks the optional Wazuh Indexer cluster using its configured credentials."""
    settings = settings or get_settings()
    if not settings.wazuh_indexer.is_configured:
        return DependencyHealth(
            name="wazuh-indexer",
            status=DependencyStatus.NOT_CONFIGURED,
            required=False,
            detail="Wazuh Indexer غير مُهيّأ",
        )

    endpoint = f"{settings.wazuh_indexer.url.rstrip('/')}/_cluster/health"
    started = time.perf_counter()
    try:
        async with httpx.AsyncClient(
            timeout=PROBE_TIMEOUT_SECONDS,
            verify=settings.wazuh_indexer.verify_tls,
            trust_env=False,
        ) as client:
            response = await client.get(
                endpoint,
                auth=httpx.BasicAuth(
                    settings.wazuh_indexer.user,
                    settings.wazuh_indexer.password.get_secret_value(),
                ),
            )
        response.raise_for_status()
        cluster_status = response.json().get("status", "unknown")
        latency = round((time.perf_counter() - started) * 1000, 2)
        if cluster_status == "red":
            return DependencyHealth(
                name="wazuh-indexer",
                status=DependencyStatus.UNAVAILABLE,
                required=False,
                latency_ms=latency,
                detail="حالة العنقود: red",
            )
        if cluster_status == "yellow":
            return DependencyHealth(
                name="wazuh-indexer",
                status=DependencyStatus.DEGRADED,
                required=False,
                latency_ms=latency,
                detail="حالة العنقود: yellow",
            )
        return DependencyHealth(
            name="wazuh-indexer",
            status=DependencyStatus.OK,
            required=False,
            latency_ms=latency,
            detail=f"حالة العنقود: {cluster_status}",
        )
    except TimeoutError:
        return DependencyHealth(
            name="wazuh-indexer",
            status=DependencyStatus.UNAVAILABLE,
            required=False,
            detail=f"انتهت المهلة بعد {PROBE_TIMEOUT_SECONDS} ثانية",
        )
    except (httpx.HTTPError, ValueError):
        return DependencyHealth(
            name="wazuh-indexer",
            status=DependencyStatus.UNAVAILABLE,
            required=False,
            detail="تعذّر فحص Wazuh Indexer أو قراءة حالة العنقود",
        )


async def probe_wazuh_dashboard(settings: Settings | None = None) -> DependencyHealth:
    """Checks the Wazuh Dashboard status endpoint with its Indexer credentials."""
    settings = settings or get_settings()
    if not settings.wazuh_indexer.is_configured:
        return DependencyHealth(
            name="wazuh-dashboard",
            status=DependencyStatus.NOT_CONFIGURED,
            required=False,
            detail="بيانات اعتماد Wazuh Dashboard غير مُهيّأة",
        )

    return await probe_http_endpoint(
        name="wazuh-dashboard",
        endpoint=settings.health.wazuh_dashboard_url,
        verify_tls=False,
        auth=httpx.BasicAuth(
            settings.wazuh_indexer.user,
            settings.wazuh_indexer.password.get_secret_value(),
        ),
    )


# ═══════════════════════════════════════════════════════════════════
# التقرير المُجمَّع
# ═══════════════════════════════════════════════════════════════════
def _overall_status(probes: list[DependencyHealth]) -> DependencyStatus:
    """الحالة الإجمالية = الأسوأ بين الاعتماديات.

    `not_configured` لا تلوّث الإجمالي: خدمة غير مطلوبة في هذه النسخة ليست
    عيباً. لكن `unavailable` و`degraded` تظهران فوراً.
    """
    statuses = {p.status for p in probes if p.required}
    if not statuses:
        return DependencyStatus.OK
    if DependencyStatus.UNAVAILABLE in statuses:
        return DependencyStatus.UNAVAILABLE
    if DependencyStatus.DEGRADED in statuses:
        return DependencyStatus.DEGRADED
    return DependencyStatus.OK


async def check_dependencies(settings: Settings | None = None) -> list[DependencyHealth]:
    """يفحص كل الاعتماديات **بالتوازي** — زمن التقرير = أبطأ فحص لا مجموعها."""
    settings = settings or get_settings()
    probes_to_run = [
        ("postgres", True, probe_postgres()),
        ("redis", True, probe_redis()),
        ("elasticsearch", True, probe_elasticsearch()),
        (
            "frontend",
            True,
            probe_http_endpoint(
                name="frontend",
                endpoint=settings.health.frontend_url,
            ),
        ),
        (
            "wazuh-manager",
            False,
            probe_wazuh_manager(settings),
        ),
        (
            "syslog-ng",
            False,
            probe_syslog_ng(settings),
        ),
        (
            "filebeat",
            False,
            probe_http_endpoint(
                name="filebeat",
                endpoint=settings.health.filebeat_url,
            ),
        ),
        (
            "kibana",
            False,
            probe_http_endpoint(
                name="kibana",
                endpoint=settings.health.kibana_url,
            ),
        ),
        (
            "wazuh-dashboard",
            False,
            probe_wazuh_dashboard(settings),
        ),
        (
            "wazuh-indexer",
            False,
            probe_wazuh_indexer(settings),
        ),
    ]
    results = await asyncio.gather(
        *(probe for _, _, probe in probes_to_run),
        return_exceptions=True,
    )

    probes: list[DependencyHealth] = []
    for (name, required, _probe), result in zip(probes_to_run, results, strict=True):
        if isinstance(result, BaseException):
            # فشل غير متوقّع في الفحص نفسه — يُبلَّغ عنه بصراحة لا يُبتلع
            logger.error("health_probe_crashed", dependency=name, error=str(result))
            probes.append(
                DependencyHealth(
                    name=name,
                    status=DependencyStatus.UNAVAILABLE,
                    required=required,
                    detail=f"فشل الفحص ذاته: {type(result).__name__}",
                )
            )
        else:
            probes.append(result.model_copy(update={"required": required}))
    return probes


async def build_health_report(settings: Settings | None = None) -> HealthResponse:
    """يبني تقرير السلامة الكامل الذي تعرضه نقطة النهاية."""
    settings = settings or get_settings()
    probes = await check_dependencies(settings)
    return HealthResponse(
        status=_overall_status(probes),
        service=settings.app.name,
        version=settings.app.version,
        environment=settings.app.env,
        timestamp=datetime.now(UTC),
        uptime_seconds=uptime_seconds(),
        dependencies=probes,
    )


async def blocking_dependencies(settings: Settings | None = None) -> list[str]:
    """الاعتماديات التي تمنع الجاهزية.

    PostgreSQL إلزامي للجاهزية (البيانات الوصفية محور النظام).
    Redis و Elasticsearch غير إلزاميين **في هذه المرحلة**: التطبيق يقلع
    بدونهما وتظهر حالتهما `unavailable` في التقرير. إلزاميتهما تُضاف في
    المراحل التي تعتمد عليهما فعلياً (4 للجودة، 5 للبحث).
    """
    settings = settings or get_settings()
    probes = await check_dependencies(settings)
    return [
        p.name
        for p in probes
        if p.name == "postgres" and p.status == DependencyStatus.UNAVAILABLE
    ]
