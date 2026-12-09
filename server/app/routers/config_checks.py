"""Configuration checks: what the agents read about how each machine is set up (SSH, firewall, disk encryption ...).

Kept apart from Risks on purpose: a setting is not a CVE, so it never feeds Overview, alerts or Actions.
"""

from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends
from fastapi.responses import Response
from sqlalchemy.ext.asyncio import AsyncConnection

from app.db import get_conn
from app.deps import OrgCtx, current_org, require_export
from app.schemas.api import ConfigCheckDetailOut, ConfigMachineOut, ConfigOverviewOut
from app.services import config_checks

router = APIRouter(tags=["Configuration"])


@router.get("/config", response_model=ConfigOverviewOut)
async def overview(
    group_id: UUID | None = None,
    os_type: Literal["linux", "windows", "macos"] | None = None,
    org: OrgCtx = Depends(current_org),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> dict:
    """Pass and fail counts per check and per machine."""
    return await config_checks.overview(conn, org.org_id, group_id, os_type)


@router.get("/config/export.csv")
async def export(
    group_id: UUID | None = None,
    os_type: Literal["linux", "windows", "macos"] | None = None,
    org: OrgCtx = Depends(require_export),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> Response:
    """Every result, one row per machine and check, with the fix for each failure."""
    content = await config_checks.export_csv(conn, org.org_id, group_id, os_type)
    return Response(
        content=content,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="vras-configuration-checks.csv"', "Cache-Control": "no-store"},
    )


@router.get("/config/machines/{agent_id}", response_model=ConfigMachineOut)
async def machine(agent_id: UUID, org: OrgCtx = Depends(current_org), conn: AsyncConnection = Depends(get_conn, scope="function")) -> dict:
    """One machine's results, with why each matters and how to fix it, plus recent changes."""
    return await config_checks.machine_detail(conn, org.org_id, agent_id)


@router.get("/config/checks/{check_id}", response_model=ConfigCheckDetailOut)
async def check(
    check_id: str,
    group_id: UUID | None = None,
    org: OrgCtx = Depends(current_org),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> dict:
    """One check: why it matters, how to fix it, and which machines pass or fail."""
    return await config_checks.check_detail(conn, org.org_id, check_id, group_id)
