"""نقاط نهاية النظام: السلامة، الجاهزية، الإصدار، المعلومات.

هذه أول نقاط نهاية فعلية في المشروع، وهي **تنفيذ حقيقي** لا عنصر نائب:
`/system/health` يفحص التخزين والمجمّعات والواجهات، ويقيس زمن استجابتها.

الفصل بين النقاط مقصود وليس تكراراً:

    /system/health/live   → هل العملية حيّة؟   (لا تلمس أي اعتمادية)
    /system/health/ready  → هل جاهزة للخدمة؟   (503 إن لم تكن)
    /system/health        → تقرير مفصّل         (200 دائماً)

الفرق مهم عملياً: نشر نسخة جديدة يجب ألا يُلغى لأن Elasticsearch بطيء،
ويجب أن يُلغى إذا كانت PostgreSQL غير متاحة.
"""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Response, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.dependencies import Principal, require_permission
from app.core.exceptions import NotFoundError, ValidationFailedError
from app.core.health import blocking_dependencies, build_health_report, started_at, uptime_seconds
from app.core.metrics import snapshot as metrics_snapshot
from app.core.resilience import breaker_snapshots
from app.db.dependency import get_db_session
from app.db.models.system import Integration, SystemSetting
from app.schemas.system import (
    HealthResponse,
    InfoResponse,
    LivenessResponse,
    ReadinessResponse,
    VersionResponse,
)

router = APIRouter(prefix="/system", tags=["System"])

_TABLE_PURPOSE: dict[str, tuple[str, str, bool]] = {
    "raw_events": ("raw", "السجل الخام قبل الفك والترميز وبصمة SHA-256", True),
    "normalized_events": ("normalized", "الأحداث الموحّدة ECS بعد الفك والتوحيد والفهرسة", True),
    "alerts_state": ("alerts", "التنبيهات الناتجة عن محرك القواعد", True),
    "dlq_records": ("quality", "طابور العزل وأخطاء الجودة والتحقق", True),
    "handoff_subscriptions": ("handoff", "اشتراكات التسليم للمنصتين 2 و3", True),
    "handoff_attempts": ("handoff", "محاولات التسليم والمؤشرات", True),
    "assets": ("inventory", "مخزون الأصول والأجهزة", False),
    "asset_identifiers": ("inventory", "عناوين وأسماء الأصول", False),
    "log_sources": ("sources", "مصادر السجلات وإعدادات المنافذ", False),
    "collectors": ("sources", "المجمّعات وحالة صحتها", False),
    "fp_feedback": ("quality", "ملاحظات الإيجابيات الكاذبة", False),
    "audit_log": ("audit", "سجل العمليات الإدارية", False),
    "login_audit": ("audit", "سجل محاولات الدخول", False),
}


@router.get("/data-lineage", name="data_lineage")
async def data_lineage(
    session: AsyncSession = Depends(get_db_session),
    _authorize: Principal = Depends(require_permission("system:admin")),
) -> dict[str, object]:
    """خريطة الجداول التي تمر عليها الفهرسة والفك والتوحيد والتسليم."""
    rows = (
        await session.execute(
            text(
                "SELECT relname, n_live_tup FROM pg_stat_user_tables "
                "WHERE schemaname = 'public' ORDER BY relname"
            )
        )
    ).all()
    tables = []
    for name, row_count in rows:
        domain, purpose, handoff_relevant = _TABLE_PURPOSE.get(
            name, ("other", "جدول مساند", False)
        )
        tables.append(
            {
                "table": name,
                "rows": int(row_count or 0),
                "domain": domain,
                "purpose": purpose,
                "handoff_relevant": handoff_relevant,
                "empty": int(row_count or 0) == 0,
            }
        )
    return {
        "contract": "normalized-event.v1",
        "handoff_contract": "handoff-event.v1",
        "tables": tables,
        "total_tables": len(tables),
        "handoff_tables": [row["table"] for row in tables if row["handoff_relevant"]],
    }


class SystemSettingOut(BaseModel):
    key: str
    value_type: str
    value: object
    category: str
    description: str | None
    is_editable: bool


class SystemSettingUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    value: object


class IntegrationOut(BaseModel):
    id: str
    code: str
    name: str
    kind: str
    status: str
    is_enabled: bool
    config: dict[str, object]
    secret_ref: str | None
    last_checked_at: datetime | None


@router.get("/settings", name="system_settings")
async def list_system_settings(
    session: AsyncSession = Depends(get_db_session),
    _authorize: None = Depends(require_permission("system:admin")),
) -> list[SystemSettingOut]:
    rows = list((await session.execute(select(SystemSetting).order_by(SystemSetting.category, SystemSetting.key))).scalars().all())
    return [
        SystemSettingOut(
            key=row.key,
            value_type=row.value_type,
            value=row.value,
            category=row.category,
            description=row.description,
            is_editable=row.is_editable,
        )
        for row in rows
    ]


@router.put("/settings/{key}", name="update_system_setting")
async def update_system_setting(
    key: str,
    payload: SystemSettingUpdate,
    session: AsyncSession = Depends(get_db_session),
    principal: Principal = Depends(require_permission("system:admin")),
) -> SystemSettingOut:
    row = (await session.execute(select(SystemSetting).where(SystemSetting.key == key))).scalar_one_or_none()
    if row is None:
        raise NotFoundError("الإعداد غير موجود")
    if not row.is_editable:
        raise ValidationFailedError("هذا الإعداد للقراءة فقط")
    row.value = payload.value
    row.updated_by = principal.user_id
    await session.commit()
    return SystemSettingOut(
        key=row.key,
        value_type=row.value_type,
        value=row.value,
        category=row.category,
        description=row.description,
        is_editable=row.is_editable,
    )


@router.get("/integrations", name="system_integrations")
async def list_integrations(
    session: AsyncSession = Depends(get_db_session),
    _authorize: None = Depends(require_permission("system:admin")),
) -> list[IntegrationOut]:
    rows = list((await session.execute(select(Integration).order_by(Integration.code))).scalars().all())
    return [
        IntegrationOut(
            id=str(row.id),
            code=row.code,
            name=row.name,
            kind=row.kind,
            status=row.status,
            is_enabled=row.is_enabled,
            config=row.config,
            secret_ref=row.secret_ref,
            last_checked_at=row.last_check_at,
        )
        for row in rows
    ]

# إصدار عقد الحدث — منفصل عن إصدار الكود عن قصد.
# يتغيّر فقط عند تغيير شكل الحدث المُسلَّم للمشروعين 2 و3.
EVENT_SCHEMA_VERSION = "1.0"


@router.get(
    "/health/live",
    response_model=LivenessResponse,
    summary="نبضة الحياة",
    description="يجيب بسؤال واحد: هل عملية الـ API تعمل؟ لا يلمس أي اعتمادية خارجية.",
)
async def liveness() -> LivenessResponse:
    settings = get_settings()
    return LivenessResponse(
        service=settings.app.name,
        version=settings.app.version,
        timestamp=datetime.now(UTC),
    )


@router.get(
    "/health/ready",
    response_model=ReadinessResponse,
    summary="الجاهزية للخدمة",
    description="يعيد 503 إن كانت اعتمادية إلزامية غير متاحة. تعتمد عليه المُنسّقات.",
    responses={503: {"description": "اعتمادية إلزامية غير متاحة"}},
)
async def readiness(response: Response) -> ReadinessResponse:
    blocking = await blocking_dependencies()
    if blocking:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return ReadinessResponse(ready=not blocking, blocking=blocking)


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="تقرير السلامة الكامل",
    description=(
        "يفحص PostgreSQL وRedis وElasticsearch والواجهة والمجمّعات والخدمات الاختيارية "
        "بالتوازي. يعيد حالة كل مكوّن وزمن استجابته. يعيد HTTP 200 دائماً — الحالة "
        "داخل الجسم لا في رمز الحالة."
    ),
)
async def health() -> HealthResponse:
    return await build_health_report()


@router.get(
    "/version",
    response_model=VersionResponse,
    summary="الإصدارات",
    description="إصدار الكود وإصدار عقد الحدث — منفصلان ليُدارا باستقلال.",
)
async def version() -> VersionResponse:
    settings = get_settings()
    return VersionResponse(
        service_version=settings.app.version,
        event_schema_version=EVENT_SCHEMA_VERSION,
    )


@router.get("/metrics", name="system_metrics")
async def metrics(
    _authorize: Principal = Depends(require_permission("system:admin")),
) -> dict[str, object]:
    """مقاييس تشغيلية فورية: الطلبات، الأخطاء، الزمن، وحالة القواطع."""
    return {**metrics_snapshot(), "circuit_breakers": breaker_snapshots()}


@router.get(
    "/info",
    response_model=InfoResponse,
    summary="معلومات التشغيل",
    description=(
        "الإعدادات الفعّالة مع تقنيع كل الأسرار بـ `***`. "
        "مفيدة لإثبات صحة التهيئة في التشغيل والمناقشة."
    ),
)
async def info() -> InfoResponse:
    settings = get_settings()
    return InfoResponse(
        service=settings.app.name,
        version=settings.app.version,
        environment=settings.app.env,
        debug=settings.app.debug,
        started_at=started_at(),
        uptime_seconds=uptime_seconds(),
        config=settings.safe_dump(),
    )


@router.get(
    "/stack-overview",
    summary="ملخص تكامل Elasticsearch و Kibana و Wazuh",
    description=(
        "يعرض حالة فهارس Elasticsearch (soc-raw-*, soc-events-*, soc-alerts-*, soc-quarantine-*)، "
        "وروابط Kibana و Wazuh Dashboard ومعلومات الاتصال الحية."
    ),
)
async def stack_overview(
    _authorize: None = Depends(require_permission("system:admin")),
) -> dict[str, object]:
    """يعيد نظرة موحدة على حزمة المراقبة والفهرسة المتكاملة."""
    from app.core.clients import get_elasticsearch

    settings = get_settings()
    es = get_elasticsearch()
    es_indices: list[dict[str, object]] = []
    es_status = "unavailable"

    if es is not None:
        try:
            cat = await es.cat.indices(index="soc-*", format="json")
            es_status = "connected"
            es_indices = [
                {
                    "index": row.get("index"),
                    "health": row.get("health"),
                    "docs_count": int(row.get("docs.count") or 0),
                    "store_size": row.get("store.size"),
                }
                for row in cat
            ]
        except Exception as exc:  # noqa: BLE001
            es_status = f"error:{type(exc).__name__}"

    return {
        "elasticsearch": {
            "status": es_status,
            "hosts": settings.elasticsearch.host_list,
            "indices_count": len(es_indices),
            "indices": es_indices,
        },
        "kibana": {
            "url": "http://localhost:5601",
            "data_views": ["soc-events-*", "soc-raw-*", "soc-alerts-*", "soc-quarantine-*"],
        },
        "wazuh": {
            "dashboard_url": "https://localhost:5602",
            "manager_api_url": "https://localhost:55000",
            "manager_api_user": settings.wazuh.api_user,
            "manager_ports": {"agent_events": 1514, "enrollment": 1515, "api": 55000},
            "indexer_url": "https://localhost:9201",
            "indexer_user": settings.wazuh_indexer.user,
            "archive_path": str(settings.wazuh_archive.path),
            "archive_exists": settings.wazuh_archive.path.is_file(),
            "credentials_note": (
                "Manager API password: WAZUH_API_PASSWORD | "
                "Indexer password: WAZUH_INDEXER_PASSWORD — both in .env"
            ),
        },
    }
