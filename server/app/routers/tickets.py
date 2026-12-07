"""Ticket hand-off: where tickets go (set up once by an admin) and turning an Actions card into a ticket."""

import re
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Query
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncConnection

from app.config import Settings, get_settings
from app.db import get_conn
from app.deps import OrgCtx, current_org, require_role
from app.errors import ApiError
from app.routers.actions import load_findings
from app.schemas.api import (
    TicketDestinationCreate,
    TicketDestinationOut,
    TicketDestinationsOut,
    TicketResult,
    TicketSend,
    TicketTextOut,
)
from app.services import audit, secrets_box, tickets, webhooks
from app.services.actions import build_actions

router = APIRouter(tags=["Tickets"])

_COLUMNS = "id, name, kind, target, project_key, issue_type, created_at, last_used_at, last_ok_at, last_error"
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _label(r) -> str:
    if r.kind == "webhook":
        host = r.target.split("/")[2] if r.target.count("/") >= 2 else "?"
        return f"https://{host}/…{r.target[-4:]}"  # the address is a secret
    if r.kind == "jira_api":
        return f"{tickets.site_host(r.target)} · {r.project_key}"
    return r.target


def _out(r) -> TicketDestinationOut:
    return TicketDestinationOut(
        id=r.id, name=r.name, kind=r.kind, target_label=_label(r), created_at=r.created_at,
        last_used_at=r.last_used_at, last_ok_at=r.last_ok_at, last_error=r.last_error,
    )  # fmt: skip


async def _destination(conn: AsyncConnection, org_id: UUID, dest_id: UUID):
    row = (
        await conn.execute(
            text(f"SELECT {_COLUMNS}, account_email, secret_enc FROM ticket_destinations WHERE id = :i AND org_id = :o"),
            {"i": dest_id, "o": org_id},
        )
    ).first()
    if row is None:
        raise ApiError(404, "TICKET_DESTINATION_NOT_FOUND", "Ticket destination not found")
    return row


@router.get("/tickets/destinations", response_model=TicketDestinationsOut)
async def list_destinations(
    org: OrgCtx = Depends(current_org), conn: AsyncConnection = Depends(get_conn, scope="function")
) -> TicketDestinationsOut:
    rows = await conn.execute(
        text(f"SELECT {_COLUMNS} FROM ticket_destinations WHERE org_id = :o ORDER BY created_at, id"), {"o": org.org_id}
    )
    return TicketDestinationsOut(destinations=[_out(r) for r in rows], tokens_available=secrets_box.configured())


def _need(value: str | None, message: str) -> str:
    if not value:
        raise ApiError(422, "TICKET_DESTINATION_INVALID", message)
    return value


async def _public_host(url: str) -> None:
    try:
        host, _ = webhooks.check_url(url)
        await webhooks.resolve_public(host)
    except webhooks.UnsafeUrl as exc:
        raise ApiError(400, "TICKET_DESTINATION_REJECTED", str(exc)) from None


@router.post("/tickets/destinations", response_model=TicketDestinationOut, status_code=201)
async def create_destination(
    body: TicketDestinationCreate,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> TicketDestinationOut:
    dest_id = uuid4()
    target: str
    project = issue_type = email = sealed = None
    if body.kind in ("github_link", "github_api"):
        target = _need(body.repo, "Enter the repository as owner/name, for example acme/security-tasks.")
        if not tickets.REPO_RE.match(target):
            raise ApiError(422, "TICKET_DESTINATION_INVALID", "The repository must look like owner/name, for example acme/security-tasks.")
    elif body.kind == "webhook":
        target = _need(body.url, "Enter the address that should receive the tickets.")
        await _public_host(target)
    else:
        site = _need(body.site, "Enter your Jira address, for example your-team.atlassian.net.")
        try:
            target = tickets.normalize_site(site)
        except webhooks.UnsafeUrl as exc:
            raise ApiError(400, "TICKET_DESTINATION_REJECTED", str(exc)) from None
        await _public_host(target)
        project = _need(body.project_key, "Enter the Jira project key, for example SEC.").upper()
        if not tickets.JIRA_PROJECT_RE.match(project):
            raise ApiError(422, "TICKET_DESTINATION_INVALID", "A Jira project key is capital letters and digits, for example SEC.")
        issue_type = body.issue_type or "Task"
        email = _need(body.email, "Enter the e-mail address of the Jira account that owns the API token.")
        if not _EMAIL_RE.match(email):
            raise ApiError(422, "TICKET_DESTINATION_INVALID", "That is not an e-mail address.")

    if body.kind in ("github_api", "jira_api"):
        token = _need(body.token, "Enter the access token.")
        if not secrets_box.configured():
            raise ApiError(503, secrets_box.NOT_CONFIGURED, "Creating tickets with a token is not switched on for this VRAS server")
        probe = (
            await tickets.github_check(target, token)
            if body.kind == "github_api"
            else await tickets.jira_check(target, project or "", email or "", token)
        )
        if not probe.ok:
            raise ApiError(400, "TICKET_DESTINATION_REJECTED", probe.detail)
        sealed = secrets_box.seal(token, f"{org.org_id}:{dest_id}")

    count = (
        await conn.execute(text("SELECT count(*) FROM ticket_destinations WHERE org_id = :o"), {"o": org.org_id})
    ).scalar_one()
    if count >= tickets.MAX_DESTINATIONS:
        raise ApiError(409, "TOO_MANY_TICKET_DESTINATIONS", f"At most {tickets.MAX_DESTINATIONS} ticket destinations per organization")
    try:
        async with conn.begin_nested():
            row = (
                await conn.execute(
                    text(
                        f"""INSERT INTO ticket_destinations (id, org_id, name, kind, target, project_key, issue_type,
                                                              account_email, secret_enc, created_by)
                            VALUES (:id, :o, :n, :k, :t, :p, :it, :em, :s, :by) RETURNING {_COLUMNS}"""
                    ),
                    {"id": dest_id, "o": org.org_id, "n": body.name, "k": body.kind, "t": target, "p": project,
                     "it": issue_type, "em": email, "s": sealed, "by": org.user_id},
                )  # fmt: skip
            ).one()
    except IntegrityError:
        raise ApiError(409, "TICKET_DESTINATION_EXISTS", "A destination with this name already exists") from None
    await audit.record(
        conn, org.org_id, org.user_id, org.email, "ticket_destination.create", str(dest_id), {"name": body.name, "kind": body.kind}
    )
    return _out(row)


@router.delete("/tickets/destinations/{dest_id}", status_code=204)
async def delete_destination(
    dest_id: UUID,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> None:
    row = await _destination(conn, org.org_id, dest_id)
    await conn.execute(text("DELETE FROM ticket_destinations WHERE id = :i AND org_id = :o"), {"i": dest_id, "o": org.org_id})
    await audit.record(conn, org.org_id, org.user_id, org.email, "ticket_destination.delete", str(dest_id), {"name": row.name})


# ------------------------------------------------------------------ tickets


async def _find_action(conn: AsyncConnection, org_id: UUID, key: str, group_id: UUID | None) -> dict:
    built = build_actions(await load_findings(conn, org_id, group_id), limit=1_000_000)
    for a in built["actions"] + built["no_fix"]:
        if a["key"] == key:
            return a
    raise ApiError(404, "ACTION_NOT_FOUND", "This update is no longer on the list (it may have been fixed). Reload the page.")


async def _org_name(conn: AsyncConnection, org_id: UUID) -> str:
    return (await conn.execute(text("SELECT name FROM organizations WHERE id = :o"), {"o": org_id})).scalar_one()


@router.get("/actions/{key}/ticket", response_model=TicketTextOut)
async def ticket_text(
    key: str,
    group_id: UUID | None = Query(default=None),
    org: OrgCtx = Depends(current_org),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
    settings: Settings = Depends(get_settings),
) -> TicketTextOut:
    """The ticket text for one update, for "copy as text" and "e-mail". Nothing is sent."""
    action = await _find_action(conn, org.org_id, key, group_id)
    t = tickets.build(action, await _org_name(conn, org.org_id), settings.dashboard_url or None)
    return TicketTextOut(title=t.title, body=t.body, email_body=t.email_body)


@router.post("/actions/{key}/ticket", response_model=TicketResult)
async def create_ticket(
    key: str,
    body: TicketSend,
    org: OrgCtx = Depends(require_role("analyst")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
    settings: Settings = Depends(get_settings),
) -> TicketResult:
    """Send one update to a saved destination. A failed hand-off is an answer (ok: false), not an error."""
    dest = await _destination(conn, org.org_id, body.destination_id)
    action = await _find_action(conn, org.org_id, key, body.group_id)
    org_name = await _org_name(conn, org.org_id)
    dashboard = settings.dashboard_url or None
    detail = {"destination": dest.name, "kind": dest.kind, "package": action["package_name"], "installed": action["installed_version"]}

    if dest.kind == "github_link":
        await audit.record(conn, org.org_id, org.user_id, org.email, "ticket.open", dest.name, detail)
        return TicketResult(
            ok=True,
            detail="Opening GitHub with the ticket filled in. Review it there and press Submit.",
            open_url=tickets.github_new_issue_url(dest.target, action, org_name, dashboard),
        )

    sent = (
        await conn.execute(
            text(
                """SELECT count(*) FROM audit_log WHERE org_id = :o AND action IN ('ticket.create', 'ticket.failed')
                   AND created_at > now() - interval '1 hour'"""
            ),
            {"o": org.org_id},
        )
    ).scalar_one()
    if sent >= tickets.MAX_PER_HOUR:
        raise ApiError(429, "TICKET_RATE_LIMIT", f"At most {tickets.MAX_PER_HOUR} tickets per hour. Try again later.")

    text_ = tickets.build(action, org_name, dashboard)
    if dest.kind == "webhook":
        ok, why = await webhooks.post_json(dest.target, tickets.webhook_payload(action, text_, org_name))
        result = tickets.Created(ok, "Ticket sent." if ok else why)
    else:
        token = secrets_box.unseal(dest.secret_enc, f"{org.org_id}:{dest.id}")
        if dest.kind == "github_api":
            result = await tickets.github_create(dest.target, token, text_)
        else:
            result = await tickets.jira_create(dest.target, dest.project_key, dest.issue_type or "Task", dest.account_email, token, text_)

    await conn.execute(
        text(
            """UPDATE ticket_destinations SET last_used_at = now(),
                      last_ok_at = CASE WHEN :ok THEN now() ELSE last_ok_at END,
                      last_error = CASE WHEN :ok THEN NULL ELSE :err END
               WHERE id = :i"""
        ),
        {"ok": result.ok, "err": None if result.ok else result.detail[:300], "i": dest.id},
    )
    await audit.record(
        conn, org.org_id, org.user_id, org.email, "ticket.create" if result.ok else "ticket.failed", dest.name,
        {**detail, "ref": result.ref} if result.ok else {**detail, "error": result.detail[:200]},
    )  # fmt: skip
    return TicketResult(ok=result.ok, detail=result.detail, ticket_url=result.url, ticket_ref=result.ref)
