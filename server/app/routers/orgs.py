"""Who am I, create my organization, and invite machines."""

import re
import secrets
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.config import get_settings
from app.db import get_conn
from app.deps import OrgCtx, UserCtx, current_user, higher_role, require_role
from app.errors import ApiError
from app.schemas.api import MeResponse, OrgCreate, OrgOut, OrgTokenCreated, PartnerRef, PendingInvite
from app.services import audit, partners
from app.security import ORG_TOKEN_PREFIX, hash_token, new_token

router = APIRouter(tags=["Organization"])

MAX_PENDING_TOKENS = 100


def make_slug(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:40] or "org"
    return f"{base}-{secrets.token_hex(3)}"  # random suffix keeps slugs unique


async def _orgs_for(conn: AsyncConnection, user_id) -> list[OrgOut]:
    rows = await conn.execute(
        text(
            """SELECT o.id, o.name, o.slug, o.plan, m.role, pm.role AS partner_role, false AS via_partner,
                      m.joined_at AS sort_at, pa.name AS partner_name
               FROM org_members m JOIN organizations o ON o.id = m.org_id
               LEFT JOIN partners pa ON pa.id = o.partner_id
               LEFT JOIN partner_members pm ON pm.partner_id = o.partner_id AND pm.user_id = m.user_id
               WHERE m.user_id = :u
               UNION ALL
               SELECT o.id, o.name, o.slug, o.plan, pm.role, NULL, true, o.created_at, pa.name
               FROM partner_members pm JOIN organizations o ON o.partner_id = pm.partner_id
               JOIN partners pa ON pa.id = o.partner_id
               WHERE pm.user_id = :u
                 AND NOT EXISTS (SELECT 1 FROM org_members x WHERE x.org_id = o.id AND x.user_id = :u)
               ORDER BY via_partner, sort_at, name LIMIT 1000"""
        ),
        {"u": user_id},
    )
    out = []
    for r in rows:
        role, via = r.role, r.via_partner
        # A direct member who is also staff of the client's partner keeps the higher role.
        if r.partner_role is not None and higher_role(role, r.partner_role) != role:
            role, via = r.partner_role, True
        out.append(OrgOut(id=r.id, name=r.name, slug=r.slug, plan=r.plan, role=role, via_partner=via, partner_name=r.partner_name))
    return out


@router.get("/me", response_model=MeResponse)
async def me(
    user: UserCtx = Depends(current_user), conn: AsyncConnection = Depends(get_conn, scope="function")
) -> MeResponse:
    invites = []
    if user.email and user.email_verified:
        rows = await conn.execute(
            text(
                """SELECT i.id, o.name AS org_name, i.role, i.expires_at, m.email AS invited_by
                   FROM org_invites i JOIN organizations o ON o.id = i.org_id
                   LEFT JOIN org_members m ON m.user_id = i.invited_by AND m.org_id = i.org_id
                   WHERE i.email = lower(:e) AND i.accepted_at IS NULL AND i.expires_at > NOW()
                   ORDER BY i.created_at"""
            ),
            {"e": user.email},
        )
        invites = [
            PendingInvite(id=r.id, org_name=r.org_name, role=r.role, invited_by=r.invited_by, expires_at=r.expires_at)
            for r in rows
        ]
    owner = (
        await conn.execute(text("SELECT 1 FROM platform_admins WHERE user_id = :u"), {"u": user.user_id})
    ).first()
    staff = await partners.membership(conn, user.user_id)
    return MeResponse(
        user_id=user.user_id,
        email=user.email,
        orgs=await _orgs_for(conn, user.user_id),
        partner=None
        if staff is None
        else PartnerRef(
            id=staff["id"],
            name=staff["name"],
            role=staff["role"],
            machine_pool=staff["machine_pool"],
            machines_used=await partners.machines_used(conn, staff["id"]),
        ),
        pending_invites=invites,
        is_platform_admin=owner is not None,
    )


@router.post("/orgs", status_code=201, response_model=OrgOut)
async def create_org(
    body: OrgCreate,
    user: UserCtx = Depends(current_user),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> OrgOut:
    """First-login onboarding: create your organization; you become its admin."""
    org = (
        await conn.execute(
            text("INSERT INTO organizations (name, slug) VALUES (:n, :s) RETURNING id, name, slug, plan"),
            {"n": body.name, "s": make_slug(body.name)},
        )
    ).one()
    await conn.execute(
        text("INSERT INTO org_members (org_id, user_id, role, email) VALUES (:o, :u, 'admin', lower(:e))"),
        {"o": org.id, "u": user.user_id, "e": user.email},
    )
    await audit.record(conn, org.id, user.user_id, user.email, "org.create", str(org.id), {"name": org.name})
    return OrgOut(id=org.id, name=org.name, slug=org.slug, plan=org.plan, role="admin")


@router.post("/org/tokens", status_code=201, response_model=OrgTokenCreated)
async def create_org_token(
    org: OrgCtx = Depends(require_role("admin")), conn: AsyncConnection = Depends(get_conn, scope="function")
) -> OrgTokenCreated:
    """Dashboard 'Add Machine': a single-use token the install script exchanges for an agent token."""
    pending = (
        await conn.execute(
            text(
                "SELECT count(*) FROM org_tokens WHERE org_id = :o AND used_at IS NULL AND expires_at > NOW()"
            ),
            {"o": org.org_id},
        )
    ).scalar_one()
    if pending >= MAX_PENDING_TOKENS:
        raise ApiError(429, "TOO_MANY_TOKENS", "Too many unused invite tokens; wait for some to expire")
    token = new_token(ORG_TOKEN_PREFIX)
    expires = datetime.now(UTC) + timedelta(hours=get_settings().org_token_ttl_hours)
    await conn.execute(
        text(
            """INSERT INTO org_tokens (org_id, token_hash, created_by, expires_at)
               VALUES (:o, :h, :u, :e)"""
        ),
        {"o": org.org_id, "h": hash_token(token), "u": org.user_id, "e": expires},
    )
    await audit.record(conn, org.org_id, org.user_id, org.email, "token.create", None, {"expires": expires.isoformat()})
    return OrgTokenCreated(org_token=token, expires_at=expires)
