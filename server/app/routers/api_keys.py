"""Read-only API keys: admins create, list and revoke them; the keys themselves authenticate in app/deps.py."""

from datetime import UTC, datetime, timedelta
from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.db import get_conn
from app.deps import OrgCtx, require_role
from app.errors import ApiError
from app.schemas.api import ApiKeyCreate, ApiKeyCreated, ApiKeyOut
from app.security import API_KEY_PREFIX, hash_token, new_token
from app.services import audit

router = APIRouter(prefix="/api-keys", tags=["API keys"])

MAX_ACTIVE_KEYS = 20
PREFIX_SHOWN = len(API_KEY_PREFIX) + 4

_COLUMNS = "id, name, key_prefix, created_at, created_by_email, expires_at, last_used_at, revoked_at"


def _out(r) -> dict:
    now = datetime.now(UTC)
    status = "revoked" if r.revoked_at else "expired" if r.expires_at and r.expires_at <= now else "active"
    return {
        "id": r.id, "name": r.name, "key_prefix": r.key_prefix, "status": status, "created_at": r.created_at,
        "created_by_email": r.created_by_email, "expires_at": r.expires_at, "last_used_at": r.last_used_at,
        "revoked_at": r.revoked_at,
    }  # fmt: skip


@router.get("", response_model=list[ApiKeyOut])
async def list_keys(
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> list[ApiKeyOut]:
    rows = await conn.execute(
        text(f"SELECT {_COLUMNS} FROM api_keys WHERE org_id = :o ORDER BY (revoked_at IS NOT NULL), created_at DESC"),
        {"o": org.org_id},
    )
    return [ApiKeyOut(**_out(r)) for r in rows]


@router.post("", status_code=201, response_model=ApiKeyCreated)
async def create_key(
    body: ApiKeyCreate,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> ApiKeyCreated:
    """Create a read-only key. The full key is in this response only; VRAS keeps just its hash."""
    # Serialise creators of one organization so the limit below cannot be raced past.
    await conn.execute(text("SELECT 1 FROM organizations WHERE id = :o FOR UPDATE"), {"o": org.org_id})
    active = (
        await conn.execute(
            text(
                """SELECT count(*) FROM api_keys
                   WHERE org_id = :o AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())"""
            ),
            {"o": org.org_id},
        )
    ).scalar_one()
    if active >= MAX_ACTIVE_KEYS:
        raise ApiError(409, "KEY_LIMIT", f"An organization can have {MAX_ACTIVE_KEYS} active API keys. Revoke one first.")
    key = new_token(API_KEY_PREFIX)
    expires = datetime.now(UTC) + timedelta(days=body.expires_in_days) if body.expires_in_days else None
    row = (
        await conn.execute(
            text(
                f"""INSERT INTO api_keys (org_id, name, key_prefix, key_hash, created_by, created_by_email, expires_at)
                    VALUES (:o, :n, :p, :h, :u, :e, :x) RETURNING {_COLUMNS}"""
            ),
            {"o": org.org_id, "n": body.name, "p": key[:PREFIX_SHOWN], "h": hash_token(key), "u": org.user_id, "e": org.email, "x": expires},
        )
    ).one()
    await audit.record(
        conn, org.org_id, org.user_id, org.email, "api_key.create", str(row.id),
        {"name": body.name, "expires_in_days": body.expires_in_days},
    )  # fmt: skip
    return ApiKeyCreated(**_out(row), key=key)


@router.delete("/{key_id}", status_code=204)
async def revoke_key(
    key_id: UUID,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> None:
    """Stop a key working, at once. The row stays in the list (as revoked) so there is a record of it."""
    row = (
        await conn.execute(
            text(
                """UPDATE api_keys SET revoked_at = COALESCE(revoked_at, now())
                   WHERE id = :i AND org_id = :o RETURNING name"""
            ),
            {"i": key_id, "o": org.org_id},
        )
    ).first()
    if row is None:
        raise ApiError(404, "KEY_NOT_FOUND", "API key not found")
    await audit.record(conn, org.org_id, org.user_id, org.email, "api_key.revoke", str(key_id), {"name": row.name})
