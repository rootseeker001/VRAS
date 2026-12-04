"""Alert rules ("email me on CRITICAL") and the log of alerts that fired."""

from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.db import get_conn
from app.deps import OrgCtx, current_org, require_role
from app.errors import ApiError
from app.schemas.api import (
    AlertEventOut,
    AlertRuleCreate,
    AlertRuleCreated,
    AlertRuleOut,
)

router = APIRouter(prefix="/alerts", tags=["Alerts"])

MAX_RULES_PER_ORG = 50


@router.get("/rules", response_model=list[AlertRuleOut])
async def list_rules(
    org: OrgCtx = Depends(current_org), conn: AsyncConnection = Depends(get_conn, scope="function")
) -> list[AlertRuleOut]:
    rows = await conn.execute(
        text(
            """SELECT id, name, severity_threshold, notify_email, is_active, created_at
               FROM alert_rules WHERE org_id = :o ORDER BY created_at"""
        ),
        {"o": org.org_id},
    )
    return [
        AlertRuleOut(
            id=r.id,
            name=r.name,
            severity_threshold=r.severity_threshold,
            notify_email=list(r.notify_email or []),
            is_active=r.is_active,
            created_at=r.created_at,
        )
        for r in rows
    ]


@router.post("/rules", status_code=201, response_model=AlertRuleCreated)
async def create_rule(
    body: AlertRuleCreate,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> AlertRuleCreated:
    existing = (
        await conn.execute(
            text("SELECT count(*) FROM alert_rules WHERE org_id = :o"), {"o": org.org_id}
        )
    ).scalar_one()
    if existing >= MAX_RULES_PER_ORG:
        raise ApiError(409, "TOO_MANY_RULES", f"At most {MAX_RULES_PER_ORG} alert rules per organization")
    rule_id = (
        await conn.execute(
            text(
                """INSERT INTO alert_rules (org_id, name, severity_threshold, notify_email, created_by)
                   VALUES (:o, :n, :s, CAST(:e AS text[]), :u) RETURNING id"""
            ),
            {
                "o": org.org_id,
                "n": body.name,
                "s": body.severity_threshold,
                "e": [str(e) for e in body.notify_email],
                "u": org.user_id,
            },
        )
    ).scalar_one()
    return AlertRuleCreated(id=rule_id)


@router.delete("/rules/{rule_id}", status_code=204)
async def delete_rule(
    rule_id: UUID,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> None:
    deleted = await conn.execute(
        text("DELETE FROM alert_rules WHERE id = :r AND org_id = :o RETURNING id"),
        {"r": rule_id, "o": org.org_id},
    )
    if deleted.first() is None:
        raise ApiError(404, "RULE_NOT_FOUND", "Alert rule not found")


@router.get("/events", response_model=list[AlertEventOut])
async def list_events(
    limit: int = Query(default=50, ge=1, le=200),
    org: OrgCtx = Depends(current_org),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> list[AlertEventOut]:
    rows = await conn.execute(
        text(
            """SELECT e.id, e.cve_id, COALESCE(a.display_name, a.hostname) AS hostname, r.name AS rule_name, e.sent_at, e.channels
               FROM alert_events e
               JOIN alert_rules r ON r.id = e.rule_id
               LEFT JOIN agents a ON a.id = e.agent_id
               WHERE e.org_id = :o ORDER BY e.sent_at DESC LIMIT :n"""
        ),
        {"o": org.org_id, "n": limit},
    )
    return [
        AlertEventOut(
            id=r.id,
            cve_id=r.cve_id,
            hostname=r.hostname,
            rule_name=r.rule_name,
            sent_at=r.sent_at,
            channels=list(r.channels or []),
        )
        for r in rows
    ]
