"""Owner console: every organization on the platform. Only users listed in platform_admins may call it."""

from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.db import get_conn
from app.deps import UserCtx, platform_admin
from app.errors import ApiError
from app.schemas.api import AdminOrg, AdminOrgUpdate, AdminStats
from app.services import audit

router = APIRouter(prefix="/admin", tags=["Owner console"])

_ORG_SELECT = """
SELECT o.id, o.name, o.plan, o.max_agents, o.created_at, o.suspended_at, o.billing_status,
       (SELECT count(*) FROM agents a WHERE a.org_id = o.id AND a.is_active) AS machines,
       (SELECT count(*) FROM org_members m WHERE m.org_id = o.id) AS members,
       (SELECT count(*) FROM risk_scores r WHERE r.org_id = o.id AND r.status = 'open'
                                              AND r.severity_label = 'CRITICAL') AS open_critical,
       (SELECT max(a.last_seen_at) FROM agents a WHERE a.org_id = o.id) AS last_seen_at,
       COALESCE((SELECT array_agg(m.email ORDER BY m.joined_at) FROM org_members m
                 WHERE m.org_id = o.id AND m.role = 'admin' AND m.email IS NOT NULL), '{}') AS admin_emails
FROM organizations o
"""


def _out(r) -> AdminOrg:
    return AdminOrg(
        id=r.id,
        name=r.name,
        plan=r.plan,
        max_agents=r.max_agents,
        machine_count=r.machines,
        member_count=r.members,
        open_critical=r.open_critical,
        admin_emails=list(r.admin_emails),
        last_seen_at=r.last_seen_at,
        created_at=r.created_at,
        suspended=r.suspended_at is not None,
        billing_status=r.billing_status,
    )


@router.get("/stats", response_model=AdminStats)
async def stats(
    _: UserCtx = Depends(platform_admin), conn: AsyncConnection = Depends(get_conn, scope="function")
) -> AdminStats:
    r = (
        await conn.execute(
            text(
                """SELECT (SELECT count(*) FROM organizations) AS orgs,
                          (SELECT count(DISTINCT user_id) FROM org_members) AS users,
                          (SELECT count(*) FROM agents WHERE is_active) AS machines,
                          (SELECT count(*) FROM risk_scores WHERE status = 'open' AND severity_label = 'CRITICAL') AS crit,
                          (SELECT count(*) FROM organizations WHERE suspended_at IS NOT NULL) AS suspended,
                          (SELECT count(*) FROM organizations WHERE created_at > NOW() - INTERVAL '7 days') AS recent"""
            )
        )
    ).one()
    return AdminStats(
        orgs=r.orgs, users=r.users, machines=r.machines, open_critical=r.crit,
        suspended_orgs=r.suspended, orgs_last_7_days=r.recent,
    )  # fmt: skip


@router.get("/orgs", response_model=list[AdminOrg])
async def list_orgs(
    _: UserCtx = Depends(platform_admin), conn: AsyncConnection = Depends(get_conn, scope="function")
) -> list[AdminOrg]:
    rows = await conn.execute(text(_ORG_SELECT + " ORDER BY o.created_at DESC LIMIT 1000"))
    return [_out(r) for r in rows]


@router.patch("/orgs/{org_id}", response_model=AdminOrg)
async def update_org(
    org_id: UUID,
    body: AdminOrgUpdate,
    owner: UserCtx = Depends(platform_admin),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> AdminOrg:
    exists = (await conn.execute(text("SELECT 1 FROM organizations WHERE id = :o"), {"o": org_id})).first()
    if exists is None:
        raise ApiError(404, "ORG_NOT_FOUND", "Organization not found")
    changes: dict = {}
    if body.plan is not None:
        await conn.execute(text("UPDATE organizations SET plan = :p, updated_at = NOW() WHERE id = :o"), {"p": body.plan, "o": org_id})
        changes["plan"] = body.plan
    if body.max_agents is not None:
        await conn.execute(
            text("UPDATE organizations SET max_agents = :m, updated_at = NOW() WHERE id = :o"), {"m": body.max_agents, "o": org_id}
        )
        changes["max_agents"] = body.max_agents
    if body.suspended is not None:
        await conn.execute(
            text("UPDATE organizations SET suspended_at = CASE WHEN :s THEN NOW() ELSE NULL END, updated_at = NOW() WHERE id = :o"),
            {"s": body.suspended, "o": org_id},
        )
        changes["suspended"] = body.suspended
    if changes:
        await audit.record(conn, org_id, owner.user_id, owner.email, "owner.update", str(org_id), changes)
    row = (await conn.execute(text(_ORG_SELECT + " WHERE o.id = :o"), {"o": org_id})).one()
    return _out(row)
