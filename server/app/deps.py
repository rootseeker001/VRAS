"""FastAPI dependencies: who is calling, and what are they allowed to do."""

import time
from dataclasses import dataclass
from uuid import UUID

from fastapi import Depends, Header
from fastapi.concurrency import run_in_threadpool
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.db import get_conn, get_engine
from app.errors import ApiError
from app.security import AGENT_TOKEN_PREFIX, JWTError, decode_supabase_jwt, hash_token

bearer = HTTPBearer(auto_error=False)

ROLE_RANK = {"viewer": 1, "analyst": 2, "admin": 3}


@dataclass(frozen=True)
class AgentCtx:
    agent_id: UUID
    org_id: UUID
    hostname: str


@dataclass(frozen=True)
class UserCtx:
    user_id: UUID
    email: str | None


@dataclass(frozen=True)
class OrgCtx:
    user_id: UUID
    org_id: UUID
    role: str
    email: str | None = None


async def current_agent(
    creds: HTTPAuthorizationCredentials | None = Depends(bearer),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> AgentCtx:
    """Authenticate a machine by its agent token."""
    token = creds.credentials if creds else ""
    if not token.startswith(AGENT_TOKEN_PREFIX):
        raise ApiError(401, "AUTH_INVALID_TOKEN", "Invalid or missing agent token")
    row = (
        await conn.execute(
            text(
                """SELECT a.id, a.org_id, a.hostname, o.suspended_at
                   FROM agents a JOIN organizations o ON o.id = a.org_id
                   WHERE a.token_hash = :h AND a.is_active"""
            ),
            {"h": hash_token(token)},
        )
    ).first()
    if row is None:
        raise ApiError(401, "AUTH_INVALID_TOKEN", "Invalid or revoked agent token")
    if row.suspended_at is not None:
        raise ApiError(403, "ORG_SUSPENDED", "This organization is suspended. Contact the VRAS owner.")
    return AgentCtx(agent_id=row.id, org_id=row.org_id, hostname=row.hostname)


_MFA_CACHE: dict[UUID, tuple[float, bool]] = {}
_MFA_CACHE_SECONDS = 30


async def _has_verified_mfa(user_id: UUID) -> bool:
    """Has this user switched on two-factor sign-in? Cached briefly; false where Supabase's table is absent."""
    now = time.monotonic()
    hit = _MFA_CACHE.get(user_id)
    if hit and now - hit[0] < _MFA_CACHE_SECONDS:
        return hit[1]
    async with get_engine().connect() as conn:
        has_table = (await conn.execute(text("SELECT to_regclass('auth.mfa_factors') IS NOT NULL"))).scalar()
        enrolled = False
        if has_table:
            enrolled = (
                await conn.execute(
                    text("SELECT 1 FROM auth.mfa_factors WHERE user_id = :u AND status = 'verified' LIMIT 1"),
                    {"u": user_id},
                )
            ).first() is not None
    if len(_MFA_CACHE) > 5000:
        _MFA_CACHE.clear()
    _MFA_CACHE[user_id] = (now, enrolled)
    return enrolled


async def current_user(
    creds: HTTPAuthorizationCredentials | None = Depends(bearer),
) -> UserCtx:
    """Authenticate a dashboard user by their Supabase login token."""
    if creds is None:
        raise ApiError(401, "AUTH_MISSING_TOKEN", "Missing bearer token")
    try:
        # PyJWKClient does blocking network I/O the first time, so keep it off the event loop.
        claims = await run_in_threadpool(decode_supabase_jwt, creds.credentials)
        user = UserCtx(user_id=UUID(claims["sub"]), email=claims.get("email"))
    except (JWTError, ValueError) as exc:
        raise ApiError(401, "AUTH_INVALID_TOKEN", "Invalid or expired login token") from exc
    # A password-only session (aal1) must not work for someone who turned two-factor on:
    # otherwise a stolen password would be enough to call the API directly.
    if claims.get("aal") == "aal1" and await _has_verified_mfa(user.user_id):
        raise ApiError(401, "MFA_REQUIRED", "Enter your two-factor code to continue")
    return user


async def current_org(
    user: UserCtx = Depends(current_user),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
    x_org_id: str | None = Header(default=None),
) -> OrgCtx:
    """The org the user is acting in. Users in several orgs pick one with X-Org-Id."""
    params: dict = {"u": user.user_id}
    sql = (
        "SELECT m.org_id, m.role, o.suspended_at FROM org_members m JOIN organizations o ON o.id = m.org_id"
        " WHERE m.user_id = :u"
    )
    if x_org_id:
        try:
            params["o"] = UUID(x_org_id)
        except ValueError as exc:
            raise ApiError(400, "BAD_ORG_ID", "X-Org-Id must be a UUID") from exc
        sql += " AND m.org_id = :o"
    row = (await conn.execute(text(sql + " ORDER BY m.joined_at LIMIT 1"), params)).first()
    if row is None:
        raise ApiError(403, "NO_ORG", "You do not belong to an organization yet")
    if row.suspended_at is not None:
        raise ApiError(403, "ORG_SUSPENDED", "This organization is suspended. Contact the VRAS owner.")
    return OrgCtx(user_id=user.user_id, org_id=row.org_id, role=row.role, email=user.email)


async def platform_admin(
    user: UserCtx = Depends(current_user),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> UserCtx:
    """The product owner. Anyone else gets 404 so the owner console is not even discoverable."""
    row = (
        await conn.execute(text("SELECT 1 FROM platform_admins WHERE user_id = :u"), {"u": user.user_id})
    ).first()
    if row is None:
        raise ApiError(404, "NOT_FOUND", "Not found")
    return user


def require_role(minimum: str):
    """Dependency factory: require at least this role (viewer < analyst < admin)."""

    async def _check(org: OrgCtx = Depends(current_org)) -> OrgCtx:
        if ROLE_RANK.get(org.role, 0) < ROLE_RANK[minimum]:
            raise ApiError(403, "FORBIDDEN", f"This action needs the '{minimum}' role or higher")
        return org

    return _check
