"""Audit trail: who did what inside an organization."""

import json
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection


async def record(
    conn: AsyncConnection,
    org_id: UUID,
    actor_id: UUID | None,
    actor_email: str | None,
    action: str,
    target: str | None = None,
    detail: dict | None = None,
) -> None:
    """Add one line to the org's audit log. Runs in the caller's transaction, so a failed action leaves no line."""
    await conn.execute(
        text(
            """INSERT INTO audit_log (org_id, actor_id, actor_email, action, target, detail)
               VALUES (:o, :a, :e, :act, :t, CAST(:d AS jsonb))"""
        ),
        {
            "o": org_id,
            "a": actor_id,
            "e": actor_email,
            "act": action,
            "t": target,
            "d": json.dumps(detail) if detail else None,
        },
    )
