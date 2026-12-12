"""Public agent-ingest application — the only surface exposed to endpoint agents.

The main API on port 8000 contains authentication, users, roles, audit, reports,
and asset administration. Exposing that port to a LAN just so agents can push
logs would also expose the admin API. This application deliberately mounts only
``/api/v1/ingest/agent/*`` and a liveness probe, so Docker can publish it on the
ingest interface (``SOC_INGEST_BIND_ADDR``) while the admin API stays loopback.

Run it directly when not using Docker::

    uvicorn app.agent_ingest_app:app --host 0.0.0.0 --port 8081
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.core.clients import close_clients, init_elasticsearch, init_redis
from app.core.config import get_settings
from app.core.exceptions import register_exception_handlers
from app.core.logging import configure_logging, get_logger
from app.core.middleware import RequestContextMiddleware
from app.core.rate_limit import RateLimitMiddleware
from app.core.security_hardening import RequestSizeLimitMiddleware, SecurityHeadersMiddleware
from app.db.session import dispose_engine
from app.modules.ingestion.agent_router import router as agent_router

logger = get_logger(__name__)

# Shared with agent/sime_agent/discovery.py: the /healthz marker endpoints use
# to recognize this service on the LAN.
SERVICE_MARKER = "sime-agent-ingest"


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Initialise the clients the ingestion pipeline already relies on."""
    settings = get_settings()
    configure_logging(settings)
    await init_redis()
    await init_elasticsearch()
    if not settings.agent_ingest.is_configured:
        logger.warning(
            "agent_ingest_token_missing",
            hint="set SIME_AGENT_TOKEN in the environment before agents can push",
        )
    logger.info(
        "agent_ingest_ready",
        enabled=settings.agent_ingest.enabled,
        configured=settings.agent_ingest.is_configured,
        enrollment=settings.agent_ingest.can_enroll,
    )
    yield
    await close_clients()
    await dispose_engine()
    logger.info("agent_ingest_stopped")


def create_app() -> FastAPI:
    settings = get_settings()
    expose_docs = not settings.app.is_production
    application = FastAPI(
        title="SIME Agent Ingest",
        version=settings.app.version,
        summary="Endpoint-agent log intake for the SOC platform",
        lifespan=lifespan,
        docs_url="/docs" if expose_docs else None,
        redoc_url=None,
        openapi_url="/openapi.json" if expose_docs else None,
    )

    application.add_middleware(RequestContextMiddleware)
    application.add_middleware(RequestSizeLimitMiddleware)
    application.add_middleware(RateLimitMiddleware)
    application.add_middleware(SecurityHeadersMiddleware)

    register_exception_handlers(application)
    application.include_router(agent_router, prefix=settings.app.api_v1_prefix)

    @application.get("/", include_in_schema=False)
    async def root() -> dict[str, object]:
        """Landing page so opening the port in a browser is not a bare 404.

        This port only speaks the agent-ingest API. It is intentionally not the
        SOC web UI (that is the frontend on 5173 / the admin API on 8000).
        """
        prefix = settings.app.api_v1_prefix
        return {
            "service": SERVICE_MARKER,
            "status": "ok",
            "message": "SIME agent-ingest — this port is for endpoint agents, not the web UI.",
            "endpoints": {
                "health": "/healthz",
                "enroll": f"{prefix}/ingest/agent/enroll",
                "heartbeat": f"{prefix}/ingest/agent/heartbeat",
                "batch": f"{prefix}/ingest/agent/batch",
            },
        }

    @application.get("/healthz", include_in_schema=False)
    async def healthz() -> dict[str, object]:
        # The service marker lets endpoint agents auto-discover the platform on
        # the local network without mistaking another :8081 web server for it.
        return {
            "status": "ok",
            "service": SERVICE_MARKER,
            "version": settings.app.version,
            "agent_ingest_enabled": settings.agent_ingest.enabled,
            "agent_ingest_configured": settings.agent_ingest.is_configured,
            "agent_ingest_enrollment": settings.agent_ingest.can_enroll,
        }

    return application


app = create_app()
