"""Language packages (Python, npm, Go, Maven, Rust) checked against OSV.dev, and the SBOM download. Kept apart from Risks on purpose."""

import json
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.db import get_conn
from app.deps import OrgCtx, current_org, require_role
from app.schemas.api import PackagesCheckOut, PackagesOut
from app.services import audit, packages

router = APIRouter(tags=["Packages"])


@router.get("/packages", response_model=PackagesOut)
async def list_packages(
    status: Literal["vulnerable", "clean", "unchecked", "all"] = "vulnerable",
    origin: Literal["all", "installed", "project"] = "all",
    ecosystem: Literal["PyPI", "npm", "Go", "Maven", "crates.io"] | None = None,
    search: str | None = Query(default=None, max_length=100),
    agent_id: UUID | None = None,
    group_id: UUID | None = None,
    limit: int = Query(default=50, ge=1, le=packages.MAX_PAGE),
    offset: int = Query(default=0, ge=0, le=100_000),
    org: OrgCtx = Depends(current_org),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> PackagesOut:
    """Language packages on your machines (installed, and listed in the project folders the owners chose), with OSV.dev advisories."""
    data = await packages.list_packages(
        conn, org.org_id, agent_id=agent_id, group_id=group_id, status=status, origin=origin, ecosystem=ecosystem,
        search=search, limit=limit, offset=offset,
    )
    return PackagesOut(**data)


@router.post("/packages/check", response_model=PackagesCheckOut)
async def check_now(
    org: OrgCtx = Depends(require_role("admin")), conn: AsyncConnection = Depends(get_conn, scope="function")
) -> PackagesCheckOut:
    """Ask OSV.dev now about package versions that have not been checked yet (the daily job does it too)."""
    data = await packages.check_now(conn, org.org_id)
    await audit.record(conn, org.org_id, org.user_id, org.email, "packages.check", None, {"asked": data["asked"], "recorded": data["recorded"]})
    return PackagesCheckOut(**data)


@router.get("/sbom")
async def download_sbom(
    agent_id: UUID | None = None,
    group_id: UUID | None = None,
    org: OrgCtx = Depends(require_role("analyst")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> Response:
    """A CycloneDX 1.5 software bill of materials (JSON) for one machine, one group or the whole organization."""
    org_name = (await conn.execute(text("SELECT name FROM organizations WHERE id = :o"), {"o": org.org_id})).scalar_one()
    doc, filename = await packages.build_sbom(conn, org.org_id, org_name, agent_id=agent_id, group_id=group_id)
    scope = "machine" if agent_id else "group" if group_id else "organization"
    await audit.record(
        conn, org.org_id, org.user_id, org.email, "sbom.export", str(agent_id or group_id or org.org_id),
        {"scope": scope, "components": len(doc["components"]), "vulnerabilities": len(doc["vulnerabilities"])},
    )
    return Response(
        content=json.dumps(doc, separators=(",", ":")).encode(),
        media_type="application/vnd.cyclonedx+json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control": "no-store"},
    )
