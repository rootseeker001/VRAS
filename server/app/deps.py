"""FastAPI dependencies: who is calling, and what are they allowed to do."""

from dataclasses import dataclass
from uuid import UUID

from fastapi import Depends, Header
from fastapi.concurrency import run_in_threadpool
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.db import get_conn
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
            text("SELECT id, org_id, hostname FROM agents WHERE token_hash = :h AND is_active"),
            {"h": hash_token(token)},
        )
    ).first()
    if row is None:
        raise ApiError(401, "AUTH_INVALID_TOKEN", "Invalid or revoked agent token")
    return AgentCtx(agent_id=row.id, org_id=row.org_id, hostname=row.hostname)


async def current_user(
    creds: HTTPAuthorizationCredentials | None = Depends(bearer),
) -> UserCtx:
    """Authenticate a dashboard user by their Supabase login token."""
    if creds is None:
        raise ApiError(401, "AUTH_MISSING_TOKEN", "Missing bearer token")
    try:
        # PyJWKClient does blocking network I/O the first time, so keep it off the event loop.
        claims = await run_in_threadpool(decode_supabase_jwt, creds.credentials)
        return UserCtx(user_id=UUID(claims["sub"]), email=claims.get("email"))
    except (JWTError, ValueError) as exc:
        raise ApiError(401, "AUTH_INVALID_TOKEN", "Invalid or expired login token") from exc


async def current_org(
    user: UserCtx = Depends(current_user),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
    x_org_id: str | None = Header(default=None),
) -> OrgCtx:
    """The org the user is acting in. Users in several orgs pick one with X-Org-Id."""
    params: dict = {"u": user.user_id}
    sql = "SELECT org_id, role FROM org_members WHERE user_id = :u"
    if x_org_id:
        try:
            params["o"] = UUID(x_org_id)
        except ValueError as exc:
            raise ApiError(400, "BAD_ORG_ID", "X-Org-Id must be a UUID") from exc
        sql += " AND org_id = :o"
    row = (await conn.execute(text(sql + " ORDER BY joined_at LIMIT 1"), params)).first()
    if row is None:
        raise ApiError(403, "NO_ORG", "You do not belong to an organization yet")
    return OrgCtx(user_id=user.user_id, org_id=row.org_id, role=row.role)


def require_role(minimum: str):
    """Dependency factory: require at least this role (viewer < analyst < admin)."""

    async def _check(org: OrgCtx = Depends(current_org)) -> OrgCtx:
        if ROLE_RANK.get(org.role, 0) < ROLE_RANK[minimum]:
            raise ApiError(403, "FORBIDDEN", f"This action needs the '{minimum}' role or higher")
        return org

    return _check
