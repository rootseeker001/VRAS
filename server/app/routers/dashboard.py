"""Dashboard endpoints (called by the React app with the user's login token)."""

from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.db import get_conn
from app.deps import OrgCtx, current_org, require_role
from app.errors import ApiError
from app.schemas.api import (
    DashboardSummary,
    GroupRef,
    HardwareOut,
    MachineOut,
    MachineRename,
    MachinesResponse,
    MachineUpdatesOut,
    RiskScoreOut,
    RisksListResponse,
    RiskStatusUpdate,
    RiskSummary,
    TopCve,
    TrendPoint,
    UpdateSummary,
)
from app.services import audit, lifecycle, updates
from app.services.hardware import display_os
from app.services.groups import add_group_filter, require_group
from app.services.osfamily import FAMILIES, families
from app.services.remediation import fix_command, safe_url
from app.services.pipeline import refresh_daily_counts

router = APIRouter(tags=["Dashboard"])

SEVERITIES = ("critical", "high", "medium", "low")

_RISK_SELECT = """
    SELECT r.id, r.cve_id, c.description AS cve_description,
           COALESCE(p.source_package, p.name) AS package_name, COALESCE(p.source_version, p.version) AS package_version,
           r.agent_id, COALESCE(a.display_name, a.hostname) AS hostname, r.cvss_score, r.epss_score, r.has_exploit,
           r.final_score, r.severity_label, r.status, r.resolved_at, r.computed_at,
           r.fixed_version, r.fix_source, p.name AS binary_name, p.install_source, a.os_type,
           c.reference_links -> 0 ->> 'url' AS advisory_url
    FROM risk_scores r
    JOIN cves c ON c.cve_id = r.cve_id
    JOIN installed_packages p ON p.id = r.package_id
    JOIN agents a ON a.id = r.agent_id
"""


def _risk_out(r) -> RiskScoreOut:
    return RiskScoreOut(
        id=r.id,
        cve_id=r.cve_id,
        cve_description=r.cve_description,
        package_name=r.package_name,
        package_version=r.package_version,
        agent_id=r.agent_id,
        hostname=r.hostname,
        cvss_score=float(r.cvss_score) if r.cvss_score is not None else None,
        epss_score=float(r.epss_score) if r.epss_score is not None else None,
        has_exploit=r.has_exploit,
        final_score=float(r.final_score),
        severity_label=r.severity_label,
        status=r.status,
        resolved_at=r.resolved_at,
        computed_at=r.computed_at,
        fixed_version=r.fixed_version,
        fix_source=r.fix_source,
        fix_command=fix_command(
            r.install_source,
            r.binary_name,
            r.fixed_version if r.fix_source == "upstream" else None,
            r.os_type,
        ),
        advisory_url=safe_url(r.advisory_url),
    )


def _like_pattern(term: str) -> str:
    escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


@router.get("/dashboard/summary", response_model=DashboardSummary)
async def dashboard_summary(
    group_id: UUID | None = None,
    org: OrgCtx = Depends(current_org),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> DashboardSummary:
    """Totals for the whole organization, or for one group. The 30-day trend is only kept for the
    whole organization, so it is empty when a group is chosen."""
    params: dict = {"o": org.org_id}
    a_where = ["a.org_id = :o", "a.is_active"]
    r_where = ["r.org_id = :o", "r.status = 'open'"]
    if group_id is not None:
        await require_group(conn, org.org_id, group_id)
        add_group_filter(a_where, params, "a.id", group_id)
        add_group_filter(r_where, params, "r.agent_id", group_id)
    machines = (
        await conn.execute(
            text(
                """SELECT count(*) AS total,
                          count(*) FILTER (WHERE a.last_seen_at > NOW() - INTERVAL '24 hours') AS active,
                          count(*) FILTER (WHERE a.last_seen_at IS NULL
                                              OR a.last_seen_at < NOW() - INTERVAL '48 hours') AS stale
                   FROM agents a WHERE """
                + " AND ".join(a_where)
            ),
            params,
        )
    ).one()
    counts = (
        await conn.execute(
            text(
                """SELECT count(*) FILTER (WHERE r.severity_label = 'CRITICAL') AS critical,
                          count(*) FILTER (WHERE r.severity_label = 'HIGH') AS high,
                          count(*) FILTER (WHERE r.severity_label = 'MEDIUM') AS medium,
                          count(*) FILTER (WHERE r.severity_label = 'LOW') AS low
                   FROM risk_scores r WHERE """
                + " AND ".join(r_where)
            ),
            params,
        )
    ).one()
    top = await conn.execute(
        text(
            """SELECT r.cve_id, c.description, count(DISTINCT r.agent_id) AS affected_machines,
                      max(r.final_score) AS final_score,
                      (array_agg(r.severity_label ORDER BY r.final_score DESC))[1] AS severity_label
               FROM risk_scores r JOIN cves c ON c.cve_id = r.cve_id
               WHERE """
            + " AND ".join(r_where)
            + """
               GROUP BY r.cve_id, c.description
               ORDER BY max(r.final_score) DESC, count(DISTINCT r.agent_id) DESC, r.cve_id
               LIMIT 5"""
        ),
        params,
    )
    trend = (
        []
        if group_id is not None
        else await conn.execute(
            text(
                """SELECT day, critical, high FROM risk_daily_counts
                   WHERE org_id = :o AND day > CURRENT_DATE - 30 ORDER BY day"""
            ),
            {"o": org.org_id},
        )
    )
    return DashboardSummary(
        total_machines=machines.total,
        active_machines=machines.active,
        stale_machines=machines.stale,
        open_risks=RiskSummary(**{s: getattr(counts, s) for s in SEVERITIES}),
        top_cves=[
            TopCve(
                cve_id=t.cve_id,
                description=t.description,
                affected_machines=t.affected_machines,
                final_score=float(t.final_score),
                severity_label=t.severity_label,
            )
            for t in top
        ],
        risk_trend=[TrendPoint(date=t.day, critical=t.critical, high=t.high) for t in trend],
    )


@router.get("/risks", response_model=RisksListResponse)
async def list_risks(
    severity: str | None = Query(default=None, pattern="^(LOW|MEDIUM|HIGH|CRITICAL)$"),
    status: str | None = Query(
        default=None, pattern="^(open|acknowledged|resolved|false_positive)$"
    ),
    agent_id: UUID | None = None,
    os: str | None = Query(default=None, pattern="^(" + "|".join(FAMILIES) + ")$"),
    group_id: UUID | None = None,
    search: str | None = Query(default=None, max_length=100),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=10, le=200),
    org: OrgCtx = Depends(current_org),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> RisksListResponse:
    where = ["r.org_id = :org"]
    params: dict = {"org": org.org_id}
    if severity:
        where.append("r.severity_label = :sev")
        params["sev"] = severity
    if status:
        where.append("r.status = :status")
        params["status"] = status
    if agent_id:
        where.append("r.agent_id = :agent")
        params["agent"] = agent_id
    if group_id is not None:
        await require_group(conn, org.org_id, group_id)
        add_group_filter(where, params, "r.agent_id", group_id)
    if os:
        # The family rules live in Python (services/osfamily.py), so resolve them to machine ids.
        machines = (
            await conn.execute(
                text("SELECT id, os_type, os_version FROM agents WHERE org_id = :o"), {"o": org.org_id}
            )
        ).all()
        ids = [m.id for m in machines if os in families(m.os_type, m.os_version)]
        if not ids:
            return RisksListResponse(items=[], total=0, page=page, page_size=page_size)
        where.append("r.agent_id = ANY(CAST(:os_ids AS uuid[]))")
        params["os_ids"] = ids
    if search and search.strip():
        where.append("(r.cve_id ILIKE :q ESCAPE '\\' OR p.name ILIKE :q ESCAPE '\\' OR p.source_package ILIKE :q ESCAPE '\\')")
        params["q"] = _like_pattern(search.strip())
    clause = " WHERE " + " AND ".join(where)

    total = (
        await conn.execute(
            text(
                "SELECT count(*) FROM risk_scores r JOIN installed_packages p ON p.id = r.package_id"
                + clause
            ),
            params,
        )
    ).scalar_one()
    rows = await conn.execute(
        text(
            _RISK_SELECT
            + clause
            + " ORDER BY r.final_score DESC, r.cve_id, r.id LIMIT :lim OFFSET :off"
        ),
        {**params, "lim": page_size, "off": (page - 1) * page_size},
    )
    return RisksListResponse(
        items=[_risk_out(r) for r in rows], total=total, page=page, page_size=page_size
    )


@router.patch("/risks/{risk_id}", response_model=RiskScoreOut)
async def update_risk_status(
    risk_id: UUID,
    body: RiskStatusUpdate,
    org: OrgCtx = Depends(require_role("analyst")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> RiskScoreOut:
    updated = await conn.execute(
        text(
            """UPDATE risk_scores SET
                   status = :s,
                   resolved_at = CASE WHEN :s = 'resolved' THEN NOW() ELSE NULL END,
                   resolved_by = CASE WHEN :s = 'resolved' THEN CAST(:u AS uuid) ELSE NULL END
               WHERE id = :id AND org_id = :o RETURNING id"""
        ),
        {"s": body.status, "u": org.user_id, "id": risk_id, "o": org.org_id},
    )
    if updated.first() is None:
        raise ApiError(404, "RISK_NOT_FOUND", "Risk finding not found")
    await refresh_daily_counts(conn, org.org_id)  # keep today's trend point in step with triage
    await audit.record(conn, org.org_id, org.user_id, org.email, "finding.status", str(risk_id), {"status": body.status})
    row = (
        await conn.execute(text(_RISK_SELECT + " WHERE r.id = :id"), {"id": risk_id})
    ).one()
    return _risk_out(row)


@router.get("/machines", response_model=MachinesResponse)
async def list_machines(
    group_id: UUID | None = None,
    org: OrgCtx = Depends(current_org),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> MachinesResponse:
    where = ["a.org_id = :o"]
    params: dict = {"o": org.org_id}
    if group_id is not None:
        await require_group(conn, org.org_id, group_id)
        add_group_filter(where, params, "a.id", group_id)
    rows = await conn.execute(
        text(
            """SELECT a.id, a.hostname, a.display_name, a.os_type, a.os_version, host(a.ip_address) AS ip_address,
                      a.last_seen_at, a.is_active, a.jobs_enabled, a.reboot_enabled, a.scripts_enabled, h.os_name, h.os_build, h.os_edition,
                      uc.checked_at AS upd_checked_at, uc.manager AS upd_manager, uc.total AS upd_total,
                      uc.security_total AS upd_security, uc.security_known AS upd_known,
                      (a.last_seen_at IS NULL OR a.last_seen_at < NOW() - INTERVAL '48 hours') AS stale,
                      count(r.id) FILTER (WHERE r.status = 'open' AND r.severity_label = 'CRITICAL') AS critical,
                      count(r.id) FILTER (WHERE r.status = 'open' AND r.severity_label = 'HIGH') AS high,
                      count(r.id) FILTER (WHERE r.status = 'open' AND r.severity_label = 'MEDIUM') AS medium,
                      count(r.id) FILTER (WHERE r.status = 'open' AND r.severity_label = 'LOW') AS low
               FROM agents a LEFT JOIN risk_scores r ON r.agent_id = a.id
                    LEFT JOIN machine_hardware h ON h.agent_id = a.id
                    LEFT JOIN machine_update_checks uc ON uc.agent_id = a.id
               WHERE """
            + " AND ".join(where)
            + """
               GROUP BY a.id, h.agent_id, uc.agent_id ORDER BY lower(COALESCE(a.display_name, a.hostname)), a.created_at"""
        ),
        params,
    )
    rows = rows.all()
    memberships: dict = {}
    if rows:
        for g in await conn.execute(
            text(
                """SELECT m.agent_id, g.id, g.name FROM machine_group_members m
                   JOIN machine_groups g ON g.id = m.group_id
                   WHERE g.org_id = :o ORDER BY lower(g.name), g.id"""
            ),
            {"o": org.org_id},
        ):
            memberships.setdefault(g.agent_id, []).append(GroupRef(id=g.id, name=g.name))
    items = [
        MachineOut(
            agent_id=r.id,
            hostname=r.hostname,
            display_name=r.display_name,
            os_families=families(r.os_type, r.os_version),
            os_type=r.os_type,
            os_version=display_os(r.os_version, r.os_name),  # what is shown; filters and support use the raw values
            ip_address=r.ip_address,
            last_seen_at=r.last_seen_at,
            is_active=r.is_active,
            stale=r.stale,
            groups=memberships.get(r.id, []),
            lifecycle=lifecycle.check(
                r.os_type, r.os_version, os_name=r.os_name, os_build=r.os_build, os_edition=r.os_edition
            ),
            jobs_enabled=r.jobs_enabled,
            reboot_enabled=r.reboot_enabled,
            scripts_enabled=r.scripts_enabled,
            updates=UpdateSummary(
                total=r.upd_total, security=r.upd_security, security_known=r.upd_known, checked_at=r.upd_checked_at, manager=r.upd_manager
            )
            if r.upd_checked_at is not None
            else None,
            risk_summary=RiskSummary(critical=r.critical, high=r.high, medium=r.medium, low=r.low),
        )
        for r in rows
    ]
    return MachinesResponse(items=items, total=len(items))


@router.get("/machines/{agent_id}/hardware", response_model=HardwareOut | None)
async def machine_hardware(
    agent_id: UUID,
    org: OrgCtx = Depends(current_org),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> HardwareOut | None:
    """What the machine's agent reported about the system and hardware (null before agent 0.3.0 reports)."""
    exists = (
        await conn.execute(text("SELECT 1 FROM agents WHERE id = :a AND org_id = :o"), {"a": agent_id, "o": org.org_id})
    ).first()
    if exists is None:
        raise ApiError(404, "MACHINE_NOT_FOUND", "Machine not found")
    row = (
        await conn.execute(text("SELECT * FROM machine_hardware WHERE agent_id = :a AND org_id = :o"), {"a": agent_id, "o": org.org_id})
    ).first()
    if row is None:
        return None
    data = dict(row._mapping)
    return HardwareOut(**{k: data[k] for k in HardwareOut.model_fields})


@router.get("/machines/{agent_id}/updates", response_model=MachineUpdatesOut | None)
async def machine_updates(
    agent_id: UUID,
    org: OrgCtx = Depends(current_org),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> MachineUpdatesOut | None:
    """Updates waiting on the machine, security ones first, with the open findings each would clear.
    Null when the machine's agent does not report updates (before agent 0.4.0, or no supported package manager)."""
    exists = (
        await conn.execute(text("SELECT 1 FROM agents WHERE id = :a AND org_id = :o"), {"a": agent_id, "o": org.org_id})
    ).first()
    if exists is None:
        raise ApiError(404, "MACHINE_NOT_FOUND", "Machine not found")
    return await updates.for_machine(conn, org.org_id, agent_id)


@router.patch("/machines/{agent_id}", response_model=MachineOut)
async def rename_machine(
    agent_id: UUID,
    body: MachineRename,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> MachineOut:
    """Give a machine a name of your own (empty clears it). Hostnames are not unique, so this is
    how an admin tells two machines called "kali" apart."""
    name = (body.display_name or "").strip() or None
    updated = await conn.execute(
        text("UPDATE agents SET display_name = :n WHERE id = :a AND org_id = :o RETURNING id"),
        {"n": name, "a": agent_id, "o": org.org_id},
    )
    if updated.first() is None:
        raise ApiError(404, "MACHINE_NOT_FOUND", "Machine not found")
    await audit.record(conn, org.org_id, org.user_id, org.email, "machine.rename", str(agent_id), {"name": name})
    machines = await list_machines(org=org, conn=conn)
    return next(m for m in machines.items if m.agent_id == agent_id)


@router.delete("/machines/{agent_id}", status_code=204)
async def remove_machine(
    agent_id: UUID,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> None:
    """Deregister a machine (also how you recover from a lost agent token)."""
    deleted = await conn.execute(
        text("DELETE FROM agents WHERE id = :a AND org_id = :o RETURNING hostname"),
        {"a": agent_id, "o": org.org_id},
    )
    gone = deleted.first()
    if gone is None:
        raise ApiError(404, "MACHINE_NOT_FOUND", "Machine not found")
    await audit.record(conn, org.org_id, org.user_id, org.email, "machine.delete", str(agent_id), {"hostname": gone.hostname})
