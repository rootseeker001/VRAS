"""Software inventory: what is installed, in which version, on which machines (all organization-wide)."""

from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.db import get_conn
from app.deps import OrgCtx, current_org, require_export
from app.routers.dashboard import _like_pattern
from app.schemas.api import (
    SoftwareExport,
    SoftwareExportRow,
    SoftwareItem,
    SoftwareListResponse,
    SoftwareMachine,
    SoftwareMachinesResponse,
)
from app.services.groups import add_group_filter, require_group
from app.services.osfamily import FAMILIES, families

router = APIRouter(tags=["Software"])

EXPORT_LIMIT = 50_000
MAX_TERMS = 5
_SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_SOURCES = "^(dpkg|rpm|pip|npm|wmi|registry|manual|brew|app)$"


class _Filter:
    """WHERE clause shared by the list and the export. Built once, so they cannot disagree."""

    def __init__(self, where: list[str], params: dict, empty: bool = False) -> None:
        self.sql = " WHERE " + " AND ".join(where)
        self.params = params
        self.empty = empty  # a filter that can match nothing (an OS family with no machines)


async def _filter(
    conn: AsyncConnection,
    org: OrgCtx,
    search: str | None,
    os: str | None,
    install_source: str | None,
    agent_id: UUID | None,
    group_id: UUID | None = None,
) -> _Filter:
    where = ["a.org_id = :org"]
    params: dict = {"org": org.org_id}
    if group_id is not None:
        await require_group(conn, org.org_id, group_id)
        add_group_filter(where, params, "p.agent_id", group_id)
    if install_source:
        where.append("p.install_source = :src")
        params["src"] = install_source
    if agent_id:
        where.append("p.agent_id = :agent")
        params["agent"] = agent_id
    if os:
        machines = (
            await conn.execute(text("SELECT id, os_type, os_version FROM agents WHERE org_id = :o"), {"o": org.org_id})
        ).all()
        ids = [m.id for m in machines if os in families(m.os_type, m.os_version)]
        if not ids:
            return _Filter(where, params, empty=True)
        where.append("p.agent_id = ANY(CAST(:os_ids AS uuid[]))")
        params["os_ids"] = ids
    # "openssl 3.0.2": every word must match the name, version, source package or vendor.
    for i, term in enumerate((search or "").split()[:MAX_TERMS]):
        where.append(
            f"(p.name ILIKE :q{i} ESCAPE '\\' OR p.version ILIKE :q{i} ESCAPE '\\' "
            f"OR p.source_package ILIKE :q{i} ESCAPE '\\' OR p.vendor ILIKE :q{i} ESCAPE '\\')"
        )
        params[f"q{i}"] = _like_pattern(term)
    return _Filter(where, params)


_FROM = " FROM installed_packages p JOIN agents a ON a.id = p.agent_id"


@router.get("/software", response_model=SoftwareListResponse)
async def list_software(
    search: str | None = Query(default=None, max_length=100),
    os: str | None = Query(default=None, pattern="^(" + "|".join(FAMILIES) + ")$"),
    install_source: str | None = Query(default=None, pattern=_SOURCES),
    agent_id: UUID | None = None,
    group_id: UUID | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=10, le=200),
    org: OrgCtx = Depends(current_org),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> SoftwareListResponse:
    f = await _filter(conn, org, search, os, install_source, agent_id, group_id)
    if f.empty:
        return SoftwareListResponse(items=[], total=0, page=page, page_size=page_size)
    total = (
        await conn.execute(
            text(
                "SELECT count(*) FROM (SELECT 1" + _FROM + f.sql + " GROUP BY p.name, p.version, p.install_source) g"
            ),
            f.params,
        )
    ).scalar_one()
    rows = await conn.execute(
        text(
            """SELECT p.name, p.version, p.install_source, max(p.vendor) AS vendor,
                      count(DISTINCT p.agent_id) AS machine_count,
                      count(DISTINCT r.id) FILTER (WHERE r.status = 'open') AS open_findings,
                      max(CASE r.severity_label WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3
                                                WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 END)
                          FILTER (WHERE r.status = 'open') AS worst"""
            + _FROM
            + " LEFT JOIN risk_scores r ON r.package_id = p.id"
            + f.sql
            + """ GROUP BY p.name, p.version, p.install_source
                  ORDER BY machine_count DESC, p.name, p.version, p.install_source
                  LIMIT :lim OFFSET :off"""
        ),
        {**f.params, "lim": page_size, "off": (page - 1) * page_size},
    )
    by_rank = {v: k for k, v in _SEVERITY_RANK.items()}
    items = [
        SoftwareItem(
            name=r.name,
            version=r.version,
            install_source=r.install_source,
            vendor=r.vendor,
            machine_count=r.machine_count,
            open_findings=r.open_findings,
            worst_severity=by_rank.get(r.worst),
        )
        for r in rows
    ]
    return SoftwareListResponse(items=items, total=total, page=page, page_size=page_size)


@router.get("/software/machines", response_model=SoftwareMachinesResponse)
async def software_machines(
    name: str = Query(min_length=1, max_length=255),
    version: str = Query(max_length=255),
    install_source: str = Query(pattern=_SOURCES),
    group_id: UUID | None = None,
    org: OrgCtx = Depends(current_org),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> SoftwareMachinesResponse:
    """The machines that have exactly this program in exactly this version."""
    params: dict = {"org": org.org_id, "name": name, "version": version, "src": install_source}
    extra: list[str] = []
    if group_id is not None:
        await require_group(conn, org.org_id, group_id)
        add_group_filter(extra, params, "a.id", group_id)
    rows = await conn.execute(
        text(
            """SELECT a.id, COALESCE(a.display_name, a.hostname) AS hostname, a.os_type,
                      count(DISTINCT r.id) FILTER (WHERE r.status = 'open') AS open_findings
               FROM installed_packages p
               JOIN agents a ON a.id = p.agent_id
               LEFT JOIN risk_scores r ON r.package_id = p.id
               WHERE a.org_id = :org AND p.name = :name AND p.version = :version AND p.install_source = :src"""
            + "".join(" AND " + e for e in extra)
            + """
               GROUP BY a.id, a.display_name, a.hostname, a.os_type
               ORDER BY hostname, a.id LIMIT 500"""
        ),
        params,
    )
    return SoftwareMachinesResponse(
        machines=[
            SoftwareMachine(agent_id=r.id, hostname=r.hostname, os_type=r.os_type, open_findings=r.open_findings)
            for r in rows
        ]
    )


@router.get("/software/export", response_model=SoftwareExport)
async def export_software(
    search: str | None = Query(default=None, max_length=100),
    os: str | None = Query(default=None, pattern="^(" + "|".join(FAMILIES) + ")$"),
    install_source: str | None = Query(default=None, pattern=_SOURCES),
    agent_id: UUID | None = None,
    group_id: UUID | None = None,
    org: OrgCtx = Depends(require_export),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> SoftwareExport:
    """One row per machine and program, for a CSV file (same filters as the list)."""
    f = await _filter(conn, org, search, os, install_source, agent_id, group_id)
    if f.empty:
        return SoftwareExport(items=[], truncated=False)
    rows = (
        await conn.execute(
            text(
                """SELECT COALESCE(a.display_name, a.hostname) AS hostname, a.os_type, p.name, p.version, p.vendor,
                          p.install_source, p.source_package"""
                + _FROM
                + f.sql
                + " ORDER BY p.name, p.version, hostname, p.id LIMIT :lim"
            ),
            {**f.params, "lim": EXPORT_LIMIT + 1},
        )
    ).all()
    return SoftwareExport(
        items=[
            SoftwareExportRow(
                hostname=r.hostname,
                os_type=r.os_type,
                name=r.name,
                version=r.version,
                vendor=r.vendor,
                install_source=r.install_source,
                source_package=r.source_package,
            )
            for r in rows[:EXPORT_LIMIT]
        ],
        truncated=len(rows) > EXPORT_LIMIT,
    )
