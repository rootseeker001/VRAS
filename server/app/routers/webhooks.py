"""Webhook alert destinations: Slack, Microsoft Teams, Discord or any URL that accepts JSON."""

from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.config import Settings, get_settings
from app.db import get_conn, get_engine
from app.deps import OrgCtx, current_org, require_role
from app.errors import ApiError
from app.schemas.api import WebhookCreate, WebhookOut, WebhookTestResult, WebhookUpdate
from app.services import audit, webhooks

router = APIRouter(prefix="/webhooks", tags=["Alerts"])

_COLUMNS = """id, name, kind, url, on_new_finding, severity_threshold, on_new_kev, on_machine_stale,
              on_exploit_watch, is_active, created_at, last_attempt_at, last_ok_at, last_error, failures"""


def _masked(url: str) -> str:
    """The host and the last 4 characters: enough to recognise the webhook, useless to anyone else."""
    host = url.split("/")[2] if url.count("/") >= 2 else "?"
    return f"https://{host}/…{url[-4:]}"


def _out(r) -> WebhookOut:
    return WebhookOut(
        id=r.id,
        name=r.name,
        kind=r.kind,
        url_masked=_masked(r.url),
        on_new_finding=r.on_new_finding,
        severity_threshold=r.severity_threshold,
        on_new_kev=r.on_new_kev,
        on_machine_stale=r.on_machine_stale,
        on_exploit_watch=r.on_exploit_watch,
        is_active=r.is_active,
        created_at=r.created_at,
        last_attempt_at=r.last_attempt_at,
        last_ok_at=r.last_ok_at,
        last_error=r.last_error,
        failures=r.failures,
    )


async def _one(conn: AsyncConnection, org: OrgCtx, webhook_id: UUID):
    row = (
        await conn.execute(
            text(f"SELECT {_COLUMNS} FROM webhook_endpoints WHERE id = :i AND org_id = :o"),
            {"i": webhook_id, "o": org.org_id},
        )
    ).first()
    if row is None:
        raise ApiError(404, "WEBHOOK_NOT_FOUND", "Webhook not found")
    return row


@router.get("", response_model=list[WebhookOut])
async def list_webhooks(
    org: OrgCtx = Depends(current_org), conn: AsyncConnection = Depends(get_conn, scope="function")
) -> list[WebhookOut]:
    rows = await conn.execute(
        text(f"SELECT {_COLUMNS} FROM webhook_endpoints WHERE org_id = :o ORDER BY created_at, id"),
        {"o": org.org_id},
    )
    return [_out(r) for r in rows]


@router.post("", response_model=WebhookOut, status_code=201)
async def create_webhook(
    body: WebhookCreate,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> WebhookOut:
    if not (body.on_new_finding or body.on_new_kev or body.on_machine_stale or body.on_exploit_watch):
        raise ApiError(422, "NO_EVENTS", "Choose at least one thing to be told about")
    try:  # syntax and a live look-up, so a typo or a private address is caught now, not at 3 a.m.
        host, _ = webhooks.check_url(body.url)
        await webhooks.resolve_public(host)
    except webhooks.UnsafeUrl as exc:
        raise ApiError(400, "WEBHOOK_URL_REJECTED", str(exc)) from None
    count = (
        await conn.execute(text("SELECT count(*) FROM webhook_endpoints WHERE org_id = :o"), {"o": org.org_id})
    ).scalar_one()
    if count >= webhooks.MAX_ENDPOINTS:
        raise ApiError(409, "TOO_MANY_WEBHOOKS", f"At most {webhooks.MAX_ENDPOINTS} webhooks per organization")
    row = (
        await conn.execute(
            text(
                f"""INSERT INTO webhook_endpoints (org_id, name, kind, url, on_new_finding, severity_threshold,
                                                   on_new_kev, on_machine_stale, on_exploit_watch, created_by)
                    VALUES (:o, :n, :k, :u, :f, :s, :kev, :st, :ew, :by) RETURNING {_COLUMNS}"""
            ),
            {
                "o": org.org_id, "n": body.name, "k": body.kind, "u": body.url, "f": body.on_new_finding,
                "s": body.severity_threshold, "kev": body.on_new_kev, "st": body.on_machine_stale, "ew": body.on_exploit_watch, "by": org.user_id,
            },
        )  # fmt: skip
    ).one()
    await audit.record(
        conn, org.org_id, org.user_id, org.email, "webhook.create", str(row.id), {"name": body.name, "kind": body.kind}
    )
    return _out(row)


@router.patch("/{webhook_id}", response_model=WebhookOut)
async def update_webhook(
    webhook_id: UUID,
    body: WebhookUpdate,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> WebhookOut:
    """Pause or resume. To change anything else, delete the webhook and add it again."""
    await _one(conn, org, webhook_id)
    await conn.execute(
        text("UPDATE webhook_endpoints SET is_active = :a WHERE id = :i AND org_id = :o"),
        {"a": body.is_active, "i": webhook_id, "o": org.org_id},
    )
    await audit.record(
        conn, org.org_id, org.user_id, org.email, "webhook.resume" if body.is_active else "webhook.pause", str(webhook_id)
    )
    return _out(await _one(conn, org, webhook_id))


@router.delete("/{webhook_id}", status_code=204)
async def delete_webhook(
    webhook_id: UUID,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> None:
    row = await _one(conn, org, webhook_id)
    await conn.execute(text("DELETE FROM webhook_endpoints WHERE id = :i AND org_id = :o"), {"i": webhook_id, "o": org.org_id})
    await audit.record(conn, org.org_id, org.user_id, org.email, "webhook.delete", str(webhook_id), {"name": row.name})


@router.post("/{webhook_id}/test", response_model=WebhookTestResult)
async def test_webhook(
    webhook_id: UUID,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
    settings: Settings = Depends(get_settings),
) -> WebhookTestResult:
    """Send a sample message now and say what happened."""
    row = await _one(conn, org, webhook_id)
    org_name = (await conn.execute(text("SELECT name FROM organizations WHERE id = :o"), {"o": org.org_id})).scalar_one()
    await audit.record(conn, org.org_id, org.user_id, org.email, "webhook.test", str(webhook_id), {"name": row.name})
    link = settings.dashboard_url.rstrip("/") if settings.dashboard_url else None
    endpoint = webhooks.Endpoint(row.id, org.org_id, row.name, row.kind, row.url)
    ok, reason = await webhooks.deliver(get_engine(), endpoint, org_name, webhooks.test_message(org_name, link))
    return WebhookTestResult(ok=ok, detail="Message delivered." if ok else reason)
