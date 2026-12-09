"""Remediation deadlines (SLAs) and the evidence report: how fast findings get fixed."""

from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.db import get_conn
from app.deps import OrgCtx, current_org, require_export, require_role
from app.errors import ApiError
from app.schemas.api import RemediationExport, RemediationReport, SlaPolicyIn, SlaPolicyOut
from app.services import audit, sla
from app.services.groups import require_group

router = APIRouter(tags=["Reports"])


@router.get("/sla", response_model=SlaPolicyOut)
async def get_sla(
    org: OrgCtx = Depends(current_org), conn: AsyncConnection = Depends(get_conn, scope="function")
) -> dict:
    return await sla.get_policy(conn, org.org_id)


@router.put("/sla", response_model=SlaPolicyOut)
async def put_sla(
    body: SlaPolicyIn,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> dict:
    if not (body.critical_days <= body.high_days <= body.medium_days <= body.low_days):
        raise ApiError(422, "SLA_ORDER", "Deadlines must not get shorter as severity drops (critical ≤ high ≤ medium ≤ low)")
    await conn.execute(
        text(
            """INSERT INTO sla_policies (org_id, critical_days, high_days, medium_days, low_days, kev_days, updated_by)
               VALUES (:o, :c, :h, :m, :l, :k, :by)
               ON CONFLICT (org_id) DO UPDATE SET critical_days = :c, high_days = :h, medium_days = :m,
                   low_days = :l, kev_days = :k, updated_at = now(), updated_by = :by"""
        ),
        {"o": org.org_id, "c": body.critical_days, "h": body.high_days, "m": body.medium_days,
         "l": body.low_days, "k": body.kev_days, "by": org.user_id},
    )  # fmt: skip
    await audit.record(conn, org.org_id, org.user_id, org.email, "sla.update", None, body.model_dump())
    return await sla.get_policy(conn, org.org_id)


@router.delete("/sla", response_model=SlaPolicyOut)
async def reset_sla(
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> dict:
    """Back to the defaults."""
    await conn.execute(text("DELETE FROM sla_policies WHERE org_id = :o"), {"o": org.org_id})
    await audit.record(conn, org.org_id, org.user_id, org.email, "sla.reset")
    return await sla.get_policy(conn, org.org_id)


@router.get("/reports/remediation", response_model=RemediationReport)
async def remediation(
    days: int = Query(default=90, ge=7, le=400),
    group_id: UUID | None = None,
    org: OrgCtx = Depends(current_org),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> dict:
    if group_id is not None:
        await require_group(conn, org.org_id, group_id)
    return await sla.remediation_report(conn, org.org_id, days, group_id)


@router.get("/reports/remediation/export", response_model=RemediationExport)
async def remediation_export(
    days: int = Query(default=90, ge=7, le=400),
    group_id: UUID | None = None,
    org: OrgCtx = Depends(require_export),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> RemediationExport:
    """One row per finding open now or closed in the period, for a CSV file."""
    if group_id is not None:
        await require_group(conn, org.org_id, group_id)
    items, truncated = await sla.export_rows(conn, org.org_id, days, group_id)
    return RemediationExport(items=items, truncated=truncated)
