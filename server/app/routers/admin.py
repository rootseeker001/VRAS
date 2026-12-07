"""Owner console: every organization on the platform. Only users listed in platform_admins may call it."""

from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.db import get_conn
from app.deps import UserCtx, platform_admin
from app.errors import ApiError
from app.schemas.api import AdminOrg, AdminOrgUpdate, AdminPartner, AdminPartnerAttach, AdminPartnerCreate, AdminPartnerUpdate, AdminStats
from app.services import audit, partners

router = APIRouter(prefix="/admin", tags=["Owner console"])

_ORG_SELECT = """
SELECT o.id, o.name, o.plan, o.max_agents, o.created_at, o.suspended_at, o.billing_status,
       o.partner_id,
       (SELECT p.name FROM partners p WHERE p.id = o.partner_id) AS partner_name,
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
        partner_id=r.partner_id,
        partner_name=r.partner_name,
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


_PARTNER_SELECT = """
SELECT p.id, p.name, p.machine_pool, p.created_at,
       (SELECT count(*) FROM organizations o WHERE o.partner_id = p.id) AS clients,
       (SELECT count(*) FROM partner_members m WHERE m.partner_id = p.id) AS staff,
       (SELECT count(*) FROM agents a JOIN organizations o ON o.id = a.org_id
        WHERE o.partner_id = p.id AND a.is_active) AS machines,
       COALESCE((SELECT array_agg(m.email ORDER BY m.added_at) FROM partner_members m
                 WHERE m.partner_id = p.id AND m.role = 'admin' AND m.email IS NOT NULL), '{}') AS admin_emails
FROM partners p
"""


def _partner_out(r) -> AdminPartner:
    return AdminPartner(
        id=r.id, name=r.name, machine_pool=r.machine_pool, machines_used=r.machines, client_count=r.clients,
        staff_count=r.staff, admin_emails=list(r.admin_emails), created_at=r.created_at,
    )  # fmt: skip


@router.get("/partners", response_model=list[AdminPartner])
async def list_partners(
    _: UserCtx = Depends(platform_admin), conn: AsyncConnection = Depends(get_conn, scope="function")
) -> list[AdminPartner]:
    rows = await conn.execute(text(_PARTNER_SELECT + " ORDER BY lower(p.name) LIMIT 1000"))
    return [_partner_out(r) for r in rows]


@router.post("/partners", status_code=201, response_model=AdminPartner)
async def create_partner(
    body: AdminPartnerCreate,
    owner: UserCtx = Depends(platform_admin),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> AdminPartner:
    """Create an MSP partner and make an existing VRAS account its first admin."""
    name = body.name.strip()
    if not name:
        raise ApiError(400, "BAD_NAME", "Give the partner a name")
    dup = (await conn.execute(text("SELECT 1 FROM partners WHERE lower(name) = lower(:n)"), {"n": name})).first()
    if dup is not None:
        raise ApiError(409, "PARTNER_EXISTS", "A partner with that name already exists")
    pid = (
        await conn.execute(text("INSERT INTO partners (name, machine_pool) VALUES (:n, :m) RETURNING id"), {"n": name, "m": body.machine_pool})
    ).scalar_one()
    await partners.add_staff(conn, pid, body.admin_email, "admin")
    await partners.log(conn, pid, owner.email, "partner.create", {"machine_pool": body.machine_pool, "admin": body.admin_email.strip().lower()})
    return _partner_out((await conn.execute(text(_PARTNER_SELECT + " WHERE p.id = :p"), {"p": pid})).one())


async def _partner_or_404(conn: AsyncConnection, partner_id: UUID) -> None:
    if (await conn.execute(text("SELECT 1 FROM partners WHERE id = :p"), {"p": partner_id})).first() is None:
        raise ApiError(404, "PARTNER_NOT_FOUND", "Partner not found")


@router.patch("/partners/{partner_id}", response_model=AdminPartner)
async def update_partner(
    partner_id: UUID,
    body: AdminPartnerUpdate,
    owner: UserCtx = Depends(platform_admin),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> AdminPartner:
    await _partner_or_404(conn, partner_id)
    changes: dict = {}
    if body.name is not None:
        name = body.name.strip()
        if not name:
            raise ApiError(400, "BAD_NAME", "Give the partner a name")
        dup = (await conn.execute(text("SELECT 1 FROM partners WHERE lower(name) = lower(:n) AND id <> :p"), {"n": name, "p": partner_id})).first()
        if dup is not None:
            raise ApiError(409, "PARTNER_EXISTS", "A partner with that name already exists")
        await conn.execute(text("UPDATE partners SET name = :n, updated_at = now() WHERE id = :p"), {"n": name, "p": partner_id})
        changes["name"] = name
    if body.machine_pool is not None:
        await conn.execute(text("UPDATE partners SET machine_pool = :m, updated_at = now() WHERE id = :p"), {"m": body.machine_pool, "p": partner_id})
        changes["machine_pool"] = body.machine_pool
    if changes:
        await partners.log(conn, partner_id, owner.email, "partner.update", changes)
    return _partner_out((await conn.execute(text(_PARTNER_SELECT + " WHERE p.id = :p"), {"p": partner_id})).one())


@router.post("/partners/{partner_id}/clients", response_model=AdminPartner)
async def attach_client(
    partner_id: UUID,
    body: AdminPartnerAttach,
    owner: UserCtx = Depends(platform_admin),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> AdminPartner:
    """Put an existing organization under a partner. Its own members keep their access; partner staff gain access."""
    await _partner_or_404(conn, partner_id)
    org = (await conn.execute(text("SELECT name, partner_id FROM organizations WHERE id = :o"), {"o": body.org_id})).first()
    if org is None:
        raise ApiError(404, "ORG_NOT_FOUND", "Organization not found")
    if org.partner_id is not None:
        raise ApiError(409, "ALREADY_MANAGED", "That organization already belongs to a partner. Detach it first.")
    await conn.execute(text("UPDATE organizations SET partner_id = :p, updated_at = NOW() WHERE id = :o"), {"p": partner_id, "o": body.org_id})
    await audit.record(conn, body.org_id, owner.user_id, owner.email, "owner.partner_attach", str(partner_id), {})
    await partners.log(conn, partner_id, owner.email, "client.attach", {"client": org.name})
    return _partner_out((await conn.execute(text(_PARTNER_SELECT + " WHERE p.id = :p"), {"p": partner_id})).one())


@router.delete("/partners/{partner_id}/clients/{org_id}", response_model=AdminPartner)
async def detach_client(
    partner_id: UUID,
    org_id: UUID,
    owner: UserCtx = Depends(platform_admin),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> AdminPartner:
    """Take an organization out of a partner. It goes back to its own plan limits."""
    await _partner_or_404(conn, partner_id)
    org = (await conn.execute(text("SELECT name FROM organizations WHERE id = :o AND partner_id = :p"), {"o": org_id, "p": partner_id})).first()
    if org is None:
        raise ApiError(404, "ORG_NOT_FOUND", "That organization is not a client of this partner")
    await conn.execute(text("UPDATE organizations SET partner_id = NULL, updated_at = NOW() WHERE id = :o"), {"o": org_id})
    await audit.record(conn, org_id, owner.user_id, owner.email, "owner.partner_detach", str(partner_id), {})
    await partners.log(conn, partner_id, owner.email, "client.detach", {"client": org.name})
    return _partner_out((await conn.execute(text(_PARTNER_SELECT + " WHERE p.id = :p"), {"p": partner_id})).one())
