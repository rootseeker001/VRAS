"""Compliance audit packs: evidence mapped to the controls of Cyber Essentials, ISO 27001, PCI DSS and HIPAA."""

from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.db import get_conn
from app.deps import OrgCtx, require_role
from app.schemas.api import CompliancePack, ComplianceFramework
from app.services import audit, compliance, compliance_files, partners

router = APIRouter(tags=["Compliance"])

Framework = Literal["cyber_essentials", "iso27001", "pci_dss", "hipaa"]


async def _pack(conn: AsyncConnection, org: OrgCtx, framework: str, days: int, group_id: UUID | None) -> dict:
    name = (await conn.execute(text("SELECT name FROM organizations WHERE id = :o"), {"o": org.org_id})).scalar_one()
    return await compliance.build_pack(conn, org.org_id, name, framework, days=days, group_id=group_id)


@router.get("/compliance/frameworks", response_model=list[ComplianceFramework])
async def list_frameworks(org: OrgCtx = Depends(require_role("analyst"))) -> list[dict]:
    """The frameworks a pack can be made for."""
    return compliance.framework_list()


@router.get("/compliance/{framework}", response_model=CompliancePack)
async def get_pack(
    framework: Framework,
    days: int = Query(default=90, ge=7, le=400),
    group_id: UUID | None = None,
    org: OrgCtx = Depends(require_role("analyst")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> dict:
    """The evidence pack as data (what the Compliance page shows)."""
    return await _pack(conn, org, framework, days, group_id)


async def _download(framework: str, kind: str, days: int, group_id: UUID | None, org: OrgCtx, conn: AsyncConnection) -> Response:
    pack = await _pack(conn, org, framework, days, group_id)
    if kind == "csv":
        content, media = compliance_files.csv_bytes(pack), "text/csv; charset=utf-8"
    else:
        content, media = compliance_files.pdf_bytes(pack, await partners.branding_for_org(conn, org.org_id)), "application/pdf"
    await audit.record(
        conn, org.org_id, org.user_id, org.email, "compliance.export", framework,
        {"format": kind, "period_days": days, "group": bool(group_id), "fingerprint": pack["fingerprint"][:16]},
    )
    return Response(
        content=content,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{compliance_files.filename(pack, kind)}"', "Cache-Control": "no-store"},
    )


@router.get("/compliance/{framework}/csv")
async def download_csv(
    framework: Framework,
    days: int = Query(default=90, ge=7, le=400),
    group_id: UUID | None = None,
    org: OrgCtx = Depends(require_role("analyst")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> Response:
    return await _download(framework, "csv", days, group_id, org, conn)


@router.get("/compliance/{framework}/pdf")
async def download_pdf(
    framework: Framework,
    days: int = Query(default=90, ge=7, le=400),
    group_id: UUID | None = None,
    org: OrgCtx = Depends(require_role("analyst")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> Response:
    return await _download(framework, "pdf", days, group_id, org, conn)
