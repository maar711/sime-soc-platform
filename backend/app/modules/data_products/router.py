"""مسارات منتج بيانات المشروع 1: العقود، SLO، بوابة الجودة، وصحة التسليم."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import Principal, require_permission
from app.db.dependency import get_db_session
from app.modules.data_products.contracts import (
    list_contracts_service,
    validate_payload_service,
)
from app.modules.data_products.service import (
    get_handoff_health_service,
    get_quality_gate_service,
    get_slo_snapshot_service,
)

router = APIRouter(prefix="/data-products", tags=["منتج بيانات المشروع 1"])

_session = get_db_session
_system_admin = require_permission("system:admin")
_quality_read = require_permission("quality:read")
_handoff_read = require_permission("handoff:read")

SessionDep = Annotated[AsyncSession, Depends(_session)]
SystemAdminDep = Annotated[Principal, Depends(_system_admin)]
QualityReadDep = Annotated[Principal, Depends(_quality_read)]
HandoffReadDep = Annotated[Principal, Depends(_handoff_read)]


class ContractValidateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    payload: dict[str, Any]
    version: str | None = None


@router.get("/contracts", name="data_product_contracts")
async def list_contracts(
    _authorize: SystemAdminDep,
) -> dict[str, Any]:
    return list_contracts_service()


@router.post("/contracts/{name}/validate", name="data_product_contract_validate")
async def validate_contract(
    name: str,
    body: ContractValidateRequest,
    _authorize: SystemAdminDep,
) -> dict[str, Any]:
    return validate_payload_service(name, body.version, body.payload)


@router.get("/slo", name="data_product_slo")
async def data_product_slo(
    session: SessionDep,
    _authorize: SystemAdminDep,
    window_hours: Annotated[int, Query(ge=1, le=168)] = 24,
) -> dict[str, Any]:
    return await get_slo_snapshot_service(session, window_hours)


@router.get("/quality-gate", name="data_product_quality_gate")
async def data_product_quality_gate(
    session: SessionDep,
    _authorize: QualityReadDep,
    window_hours: Annotated[int, Query(ge=1, le=168)] = 24,
) -> dict[str, Any]:
    return await get_quality_gate_service(session, window_hours)


@router.get("/handoff/health", name="data_product_handoff_health")
async def data_product_handoff_health(
    session: SessionDep,
    _authorize: HandoffReadDep,
    include_inactive: Annotated[bool, Query()] = False,
) -> dict[str, Any]:
    return await get_handoff_health_service(session, include_inactive=include_inactive)
