"""FastAPI dependencies: who is calling, and what are they allowed to do."""

import time
from datetime import UTC, datetime
from dataclasses import dataclass
from uuid import UUID

from fastapi import Depends, Header, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.db import get_conn, get_engine
from app.errors import ApiError
from app.security import AGENT_TOKEN_PREFIX, API_KEY_PREFIX, JWTError, decode_supabase_jwt, hash_token

bearer = HTTPBearer(auto_error=False)

ROLE_RANK = {"viewer": 1, "analyst": 2, "admin": 3}


def higher_role(a: str, b: str) -> str:
    """The more powerful of two roles."""
    return a if ROLE_RANK.get(a, 0) >= ROLE_RANK.get(b, 0) else b


@dataclass(frozen=True)
class AgentCtx:
    agent_id: UUID
    org_id: UUID
    hostname: str


@dataclass(frozen=True)
class UserCtx:
    user_id: UUID
    email: str | None
    # False when the login provider says it has NOT verified the address (a social sign-in can carry one).
    # Such an address is shown, but never used to match invitations: anyone could type it into a provider.
    email_verified: bool = True


@dataclass(frozen=True)
class OrgCtx:
    user_id: UUID | None  # None when the caller is an API key (a key is not a person)
    org_id: UUID
    role: str
    email: str | None = None
    api_key_id: UUID | None = None


@dataclass(frozen=True)
class PartnerCtx:
    user_id: UUID
    partner_id: UUID
    partner_name: str
    role: str
    email: str | None = None


# What a read-only API key may call: GET on these routes and nothing else. Everything that names people (members,
# invitations, the audit log, recipients of saved reports), money (billing), secrets (webhooks, tokens, keys) or the
# whole-organization export is deliberately absent. An allow-list means a route added later is closed to keys until
# someone decides otherwise.
API_KEY_ROUTES = frozenset(
    {
        "/dashboard/summary",
        "/risks",
        "/risks/{risk_id}",
        "/actions",
        "/machines",
        "/machines/{agent_id}/hardware",
        "/machines/{agent_id}/updates",
        "/software",
        "/software/export",
        "/software/machines",
        "/groups",
        "/sla",
        "/reports/remediation",
        "/reports/remediation/export",
        "/reports/download",
    }
)
API_KEY_USE_RECORDED_EVERY = "10 minutes"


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
    return await _user_from_creds(creds)


async def _user_from_creds(creds: HTTPAuthorizationCredentials | None) -> UserCtx:
    if creds is None:
        raise ApiError(401, "AUTH_MISSING_TOKEN", "Missing bearer token")
    try:
        # PyJWKClient does blocking network I/O the first time, so keep it off the event loop.
        claims = await run_in_threadpool(decode_supabase_jwt, creds.credentials)
        verified = (claims.get("user_metadata") or {}).get("email_verified") is not False
        user = UserCtx(user_id=UUID(claims["sub"]), email=claims.get("email"), email_verified=verified)
    except (JWTError, ValueError) as exc:
        raise ApiError(401, "AUTH_INVALID_TOKEN", "Invalid or expired login token") from exc
    # A password-only session (aal1) must not work for someone who turned two-factor on:
    # otherwise a stolen password would be enough to call the API directly.
    if claims.get("aal") == "aal1" and await _has_verified_mfa(user.user_id):
        raise ApiError(401, "MFA_REQUIRED", "Enter your two-factor code to continue")
    return user


def _route_template(request: Request) -> str:
    route = request.scope.get("route")
    path = getattr(route, "path", None) or request.url.path
    return path.split("/api/v1", 1)[-1] or "/"


async def _org_from_api_key(request: Request, token: str, conn: AsyncConnection) -> OrgCtx:
    """A read-only API key: a viewer of its own organization, limited to GET on API_KEY_ROUTES."""
    row = (
        await conn.execute(
            text(
                """SELECT k.id, k.org_id, k.name, k.expires_at, k.revoked_at, o.suspended_at
                   FROM api_keys k JOIN organizations o ON o.id = k.org_id WHERE k.key_hash = :h"""
            ),
            {"h": hash_token(token)},
        )
    ).first()
    if row is None or row.revoked_at is not None:
        raise ApiError(401, "AUTH_INVALID_TOKEN", "Invalid or revoked API key")
    if row.expires_at is not None and row.expires_at <= datetime.now(UTC):
        raise ApiError(401, "AUTH_INVALID_TOKEN", "This API key has expired")
    if row.suspended_at is not None:
        raise ApiError(403, "ORG_SUSPENDED", "This organization is suspended. Contact the VRAS owner.")
    if request.method != "GET" or _route_template(request) not in API_KEY_ROUTES:
        raise ApiError(403, "API_KEY_SCOPE", "API keys are read-only and can only call the reporting endpoints")
    await conn.execute(
        text(
            f"""UPDATE api_keys SET last_used_at = now()
                WHERE id = :i AND (last_used_at IS NULL OR last_used_at < now() - interval '{API_KEY_USE_RECORDED_EVERY}')"""
        ),
        {"i": row.id},
    )
    return OrgCtx(user_id=None, org_id=row.org_id, role="viewer", email=f"API key: {row.name}", api_key_id=row.id)


async def current_org(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(bearer),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
    x_org_id: str | None = Header(default=None),
) -> OrgCtx:
    """The org the caller is acting in. Users in several orgs pick one with X-Org-Id; an API key has exactly one."""
    if creds is not None and creds.credentials.startswith(API_KEY_PREFIX):
        return await _org_from_api_key(request, creds.credentials, conn)
    user = await _user_from_creds(creds)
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
    role = row.role if row is not None else None
    if row is not None:
        # A partner's staff member who also has a direct role in a client keeps the higher of the two.
        prow = (
            await conn.execute(
                text(
                    "SELECT pm.role FROM partner_members pm JOIN organizations o ON o.partner_id = pm.partner_id"
                    " WHERE pm.user_id = :u AND o.id = :o"
                ),
                {"u": user.user_id, "o": row.org_id},
            )
        ).first()
        if prow is not None:
            role = higher_role(role, prow.role)
    if row is None:
        # Staff of an MSP partner reach every client organization of that partner at their partner role.
        psql = (
            "SELECT o.id AS org_id, pm.role, o.suspended_at FROM partner_members pm"
            " JOIN organizations o ON o.partner_id = pm.partner_id WHERE pm.user_id = :u"
        )
        if "o" in params:
            psql += " AND o.id = :o"
        row = (await conn.execute(text(psql + " ORDER BY o.name LIMIT 1"), dict(params))).first()
        role = row.role if row is not None else None
    if row is None:
        raise ApiError(403, "NO_ORG", "You do not belong to an organization yet")
    if row.suspended_at is not None:
        raise ApiError(403, "ORG_SUSPENDED", "This organization is suspended. Contact the VRAS owner.")
    return OrgCtx(user_id=user.user_id, org_id=row.org_id, role=role, email=user.email)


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


async def current_partner(
    user: UserCtx = Depends(current_user),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> PartnerCtx:
    """The MSP partner this person works for. Anyone else gets 404, so partner pages are not discoverable."""
    row = (
        await conn.execute(
            text(
                """SELECT pm.partner_id, pm.role, p.name FROM partner_members pm
                   JOIN partners p ON p.id = pm.partner_id WHERE pm.user_id = :u"""
            ),
            {"u": user.user_id},
        )
    ).first()
    if row is None:
        raise ApiError(404, "NOT_FOUND", "Not found")
    return PartnerCtx(user_id=user.user_id, partner_id=row.partner_id, partner_name=row.name, role=row.role, email=user.email)


def require_partner_role(minimum: str):
    async def _check(p: PartnerCtx = Depends(current_partner)) -> PartnerCtx:
        if ROLE_RANK.get(p.role, 0) < ROLE_RANK[minimum]:
            raise ApiError(403, "FORBIDDEN", f"This action needs the '{minimum}' role or higher")
        return p

    return _check


async def require_export(org: OrgCtx = Depends(current_org)) -> OrgCtx:
    """Downloading a file (CSV export, report download) needs the analyst role. A viewer can read the screens but not take
    the data away. A read-only API key is the exception: an admin made it on purpose for scripts, and it can only reach
    the few routes in API_KEY_ROUTES."""
    if org.api_key_id is None and ROLE_RANK.get(org.role, 0) < ROLE_RANK["analyst"]:
        raise ApiError(403, "FORBIDDEN", "Downloading exports needs the 'analyst' role or higher")
    return org


def require_role(minimum: str):
    """Dependency factory: require at least this role (viewer < analyst < admin)."""

    async def _check(org: OrgCtx = Depends(current_org)) -> OrgCtx:
        if ROLE_RANK.get(org.role, 0) < ROLE_RANK[minimum]:
            raise ApiError(403, "FORBIDDEN", f"This action needs the '{minimum}' role or higher")
        return org

    return _check
