"""The Actions page: findings grouped into the updates that clear them."""

from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.db import get_conn
from app.deps import OrgCtx, current_org
from app.schemas.api import ActionsResponse
from app.services.actions import FindingRow, build_actions
from app.services.groups import add_group_filter, require_group

router = APIRouter(tags=["Dashboard"])

_OPEN_FINDINGS = text(
    """
    SELECT r.agent_id, COALESCE(a.display_name, a.hostname) AS hostname, r.cve_id, r.final_score,
           r.severity_label, r.fixed_version, r.fix_source,
           p.name, p.source_package, p.version, p.source_version, p.install_source, a.os_type,
           EXISTS (SELECT 1 FROM exploit_references x
                    WHERE x.cve_id = r.cve_id AND x.source = 'cisa_kev') AS in_kev,
           k.due_date, COALESCE(k.ransomware, FALSE) AS ransomware
    FROM risk_scores r
    JOIN installed_packages p ON p.id = r.package_id
    JOIN agents a ON a.id = r.agent_id
    LEFT JOIN kev_catalog k ON k.cve_id = r.cve_id
    WHERE r.org_id = :org AND r.status = 'open'
    """
)


async def load_findings(conn: AsyncConnection, org_id: UUID, group_id: UUID | None = None) -> list[FindingRow]:
    """Every open finding of the organization (or of one machine group), in the shape build_actions() needs."""
    sql = _OPEN_FINDINGS.text
    params: dict = {"org": org_id}
    if group_id is not None:
        await require_group(conn, org_id, group_id)
        where: list[str] = []
        add_group_filter(where, params, "r.agent_id", group_id)
        sql += " AND " + where[0]
    rows = await conn.execute(text(sql), params)
    return [
        FindingRow(
            agent_id=r.agent_id,
            hostname=r.hostname,
            cve_id=r.cve_id,
            score=float(r.final_score),
            severity=r.severity_label,
            fixed_version=r.fixed_version,
            fix_source=r.fix_source,
            name=r.name,
            source_package=r.source_package,
            version=r.version,
            source_version=r.source_version,
            install_source=r.install_source,
            os_type=r.os_type,
            in_kev=bool(r.in_kev),
            kev_due=r.due_date,
            ransomware=bool(r.ransomware),
        )
        for r in rows
    ]


@router.get("/actions", response_model=ActionsResponse)
async def list_actions(
    limit: int = Query(default=50, ge=1, le=200),
    group_id: UUID | None = None,
    org: OrgCtx = Depends(current_org),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> ActionsResponse:
    """The updates to do, most urgent first: CISA deadlines, then highest score, then most machines."""
    return ActionsResponse(**build_actions(await load_findings(conn, org.org_id, group_id), limit))
