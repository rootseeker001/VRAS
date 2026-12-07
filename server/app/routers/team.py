"""Organization settings, team members, invitations, audit log, export and deletion."""

from datetime import UTC, datetime, timedelta
from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.config import get_settings
from app.db import get_conn
from app.deps import OrgCtx, UserCtx, current_org, current_user, require_role
from app.errors import ApiError
from app.schemas.api import (
    AuditEntry,
    AuditResponse,
    InviteCreate,
    InviteOut,
    MemberOut,
    MemberRoleUpdate,
    OrgDelete,
    OrgDetail,
    OrgUpdate,
)
from app.services import audit
from app.services.notifier import send_email

router = APIRouter(tags=["Team"])

INVITE_TTL_DAYS = 14
MAX_OPEN_INVITES = 50
MAX_MEMBERS = 200


async def _org_detail(conn: AsyncConnection, org_id: UUID) -> OrgDetail:
    r = (
        await conn.execute(
            text(
                """SELECT o.id, o.name, o.slug, o.plan, o.max_agents, o.weekly_digest, o.created_at,
                          (SELECT count(*) FROM agents a WHERE a.org_id = o.id AND a.is_active) AS machines,
                          (SELECT count(*) FROM org_members m WHERE m.org_id = o.id) AS members
                   FROM organizations o WHERE o.id = :o"""
            ),
            {"o": org_id},
        )
    ).one()
    return OrgDetail(
        id=r.id,
        name=r.name,
        slug=r.slug,
        plan=r.plan,
        max_agents=r.max_agents,
        machine_count=r.machines,
        member_count=r.members,
        weekly_digest=r.weekly_digest,
        created_at=r.created_at,
    )


@router.get("/org", response_model=OrgDetail)
async def get_org(
    org: OrgCtx = Depends(current_org), conn: AsyncConnection = Depends(get_conn, scope="function")
) -> OrgDetail:
    return await _org_detail(conn, org.org_id)


@router.patch("/org", response_model=OrgDetail)
async def update_org(
    body: OrgUpdate,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> OrgDetail:
    changes = body.model_dump(exclude_none=True)
    if "name" in changes:
        changes["name"] = changes["name"].strip()
        if not changes["name"]:
            raise ApiError(422, "BAD_NAME", "The organization name cannot be empty")
    if changes:
        sets = ", ".join(f"{k} = :{k}" for k in changes)  # keys come from the schema, never from the client
        await conn.execute(
            text(f"UPDATE organizations SET {sets}, updated_at = NOW() WHERE id = :o"), {**changes, "o": org.org_id}
        )
        await audit.record(conn, org.org_id, org.user_id, org.email, "org.update", None, changes)
    return await _org_detail(conn, org.org_id)


# ---------------------------------------------------------------- members


async def _admin_count(conn: AsyncConnection, org_id: UUID) -> int:
    return (
        await conn.execute(text("SELECT count(*) FROM org_members WHERE org_id = :o AND role = 'admin'"), {"o": org_id})
    ).scalar_one()


@router.get("/org/members", response_model=list[MemberOut])
async def list_members(
    org: OrgCtx = Depends(current_org), conn: AsyncConnection = Depends(get_conn, scope="function")
) -> list[MemberOut]:
    rows = await conn.execute(
        text("SELECT user_id, email, role, joined_at FROM org_members WHERE org_id = :o ORDER BY joined_at, user_id"),
        {"o": org.org_id},
    )
    return [
        MemberOut(user_id=r.user_id, email=r.email, role=r.role, joined_at=r.joined_at, is_you=r.user_id == org.user_id)
        for r in rows
    ]


@router.patch("/org/members/{user_id}", response_model=MemberOut)
async def change_role(
    user_id: UUID,
    body: MemberRoleUpdate,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> MemberOut:
    member = (
        await conn.execute(
            text("SELECT role FROM org_members WHERE org_id = :o AND user_id = :u FOR UPDATE"),
            {"o": org.org_id, "u": user_id},
        )
    ).first()
    if member is None:
        raise ApiError(404, "MEMBER_NOT_FOUND", "That person is not in this organization")
    if member.role == "admin" and body.role != "admin" and await _admin_count(conn, org.org_id) <= 1:
        raise ApiError(409, "LAST_ADMIN", "An organization needs at least one admin. Make someone else an admin first.")
    await conn.execute(
        text("UPDATE org_members SET role = :r WHERE org_id = :o AND user_id = :u"),
        {"r": body.role, "o": org.org_id, "u": user_id},
    )
    await audit.record(
        conn, org.org_id, org.user_id, org.email, "member.role", str(user_id), {"from": member.role, "to": body.role}
    )
    row = (
        await conn.execute(
            text("SELECT user_id, email, role, joined_at FROM org_members WHERE org_id = :o AND user_id = :u"),
            {"o": org.org_id, "u": user_id},
        )
    ).one()
    return MemberOut(user_id=row.user_id, email=row.email, role=row.role, joined_at=row.joined_at, is_you=user_id == org.user_id)


@router.delete("/org/members/{user_id}", status_code=204)
async def remove_member(
    user_id: UUID,
    org: OrgCtx = Depends(current_org),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> None:
    """Admins remove anyone; any member may remove themselves (leave). The last admin cannot go."""
    if user_id != org.user_id and org.role != "admin":
        raise ApiError(403, "FORBIDDEN", "Only admins can remove other people")
    member = (
        await conn.execute(
            text("SELECT role, email FROM org_members WHERE org_id = :o AND user_id = :u FOR UPDATE"),
            {"o": org.org_id, "u": user_id},
        )
    ).first()
    if member is None:
        raise ApiError(404, "MEMBER_NOT_FOUND", "That person is not in this organization")
    if member.role == "admin" and await _admin_count(conn, org.org_id) <= 1:
        raise ApiError(409, "LAST_ADMIN", "An organization needs at least one admin. Make someone else an admin first.")
    await conn.execute(text("DELETE FROM org_members WHERE org_id = :o AND user_id = :u"), {"o": org.org_id, "u": user_id})
    await audit.record(
        conn, org.org_id, org.user_id, org.email, "member.leave" if user_id == org.user_id else "member.remove",
        str(user_id), {"email": member.email},
    )  # fmt: skip


# ---------------------------------------------------------------- invitations


def _invite_email(org_name: str, role: str, inviter: str | None) -> tuple[str, str]:
    from html import escape

    base = get_settings().dashboard_url
    who = escape(inviter) if inviter else "An administrator"
    subject = f"You are invited to {org_name} on VRAS"
    html = (
        f"<p>{who} invited you to join <b>{escape(org_name)}</b> on VRAS as <b>{escape(role)}</b>.</p>"
        f"<p>Open <a href='{escape(base)}'>{escape(base)}</a> and sign up or sign in with <b>this email address</b>; "
        "the invitation will be waiting for you. It expires in 14 days.</p>"
    )
    return subject, html


@router.get("/org/invites", response_model=list[InviteOut])
async def list_invites(
    org: OrgCtx = Depends(require_role("admin")), conn: AsyncConnection = Depends(get_conn, scope="function")
) -> list[InviteOut]:
    rows = await conn.execute(
        text(
            """SELECT id, email, role, created_at, expires_at FROM org_invites
               WHERE org_id = :o AND accepted_at IS NULL AND expires_at > NOW() ORDER BY created_at DESC"""
        ),
        {"o": org.org_id},
    )
    return [InviteOut(id=r.id, email=r.email, role=r.role, created_at=r.created_at, expires_at=r.expires_at) for r in rows]


@router.post("/org/invites", status_code=201, response_model=InviteOut)
async def create_invite(
    body: InviteCreate,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> InviteOut:
    email = body.email.lower()
    already = (
        await conn.execute(
            text("SELECT 1 FROM org_members WHERE org_id = :o AND email = :e"), {"o": org.org_id, "e": email}
        )
    ).first()
    if already:
        raise ApiError(409, "ALREADY_MEMBER", "That person is already in this organization")
    counts = (
        await conn.execute(
            text(
                """SELECT (SELECT count(*) FROM org_invites WHERE org_id = :o AND accepted_at IS NULL
                                                                   AND expires_at > NOW()) AS open,
                          (SELECT count(*) FROM org_members WHERE org_id = :o) AS members"""
            ),
            {"o": org.org_id},
        )
    ).one()
    if counts.open >= MAX_OPEN_INVITES or counts.members >= MAX_MEMBERS:
        raise ApiError(429, "TOO_MANY_INVITES", "Too many open invitations or members; revoke some first")
    expires = datetime.now(UTC) + timedelta(days=INVITE_TTL_DAYS)
    # Re-inviting the same address replaces the old open invitation (new role, fresh expiry).
    await conn.execute(
        text("DELETE FROM org_invites WHERE org_id = :o AND email = :e AND accepted_at IS NULL"),
        {"o": org.org_id, "e": email},
    )
    inv = (
        await conn.execute(
            text(
                """INSERT INTO org_invites (org_id, email, role, invited_by, expires_at)
                   VALUES (:o, :e, :r, :u, :x) RETURNING id, created_at"""
            ),
            {"o": org.org_id, "e": email, "r": body.role, "u": org.user_id, "x": expires},
        )
    ).one()
    await audit.record(conn, org.org_id, org.user_id, org.email, "invite.create", email, {"role": body.role})
    org_name = (await conn.execute(text("SELECT name FROM organizations WHERE id = :o"), {"o": org.org_id})).scalar_one()
    subject, html = _invite_email(org_name, body.role, org.email)
    sent = await send_email(get_settings(), [email], subject, html)
    return InviteOut(id=inv.id, email=email, role=body.role, created_at=inv.created_at, expires_at=expires, email_sent=sent)


@router.delete("/org/invites/{invite_id}", status_code=204)
async def revoke_invite(
    invite_id: UUID,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> None:
    gone = (
        await conn.execute(
            text("DELETE FROM org_invites WHERE id = :i AND org_id = :o AND accepted_at IS NULL RETURNING email"),
            {"i": invite_id, "o": org.org_id},
        )
    ).first()
    if gone is None:
        raise ApiError(404, "INVITE_NOT_FOUND", "Invitation not found")
    await audit.record(conn, org.org_id, org.user_id, org.email, "invite.revoke", gone.email)


async def _my_invite(conn: AsyncConnection, user: UserCtx, invite_id: UUID):
    """An open invitation addressed to the signed-in person's e-mail (Supabase has verified it)."""
    if not user.email_verified:
        raise ApiError(
            403, "EMAIL_NOT_VERIFIED", "Your sign-in provider has not verified this e-mail address, so the invitation cannot be used"
        )
    row = (
        await conn.execute(
            text(
                """SELECT id, org_id, role FROM org_invites
                   WHERE id = :i AND email = lower(:e) AND accepted_at IS NULL AND expires_at > NOW() FOR UPDATE"""
            ),
            {"i": invite_id, "e": user.email or ""},
        )
    ).first()
    if row is None:
        raise ApiError(404, "INVITE_NOT_FOUND", "Invitation not found, expired, or addressed to a different email")
    return row


@router.post("/invites/{invite_id}/accept", status_code=204)
async def accept_invite(
    invite_id: UUID,
    user: UserCtx = Depends(current_user),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> None:
    inv = await _my_invite(conn, user, invite_id)
    await conn.execute(
        text(
            """INSERT INTO org_members (org_id, user_id, role, email, invited_by)
               VALUES (:o, :u, :r, lower(:e), (SELECT invited_by FROM org_invites WHERE id = :i))
               ON CONFLICT DO NOTHING"""
        ),
        {"o": inv.org_id, "u": user.user_id, "r": inv.role, "e": user.email, "i": invite_id},
    )
    await conn.execute(text("UPDATE org_invites SET accepted_at = NOW() WHERE id = :i"), {"i": invite_id})
    await audit.record(conn, inv.org_id, user.user_id, user.email, "invite.accept", user.email, {"role": inv.role})


@router.post("/invites/{invite_id}/decline", status_code=204)
async def decline_invite(
    invite_id: UUID,
    user: UserCtx = Depends(current_user),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> None:
    inv = await _my_invite(conn, user, invite_id)
    await conn.execute(text("DELETE FROM org_invites WHERE id = :i"), {"i": invite_id})
    await audit.record(conn, inv.org_id, user.user_id, user.email, "invite.decline", user.email)


# ---------------------------------------------------------------- audit, export, delete


@router.get("/org/audit", response_model=AuditResponse)
async def audit_log(
    before: int | None = None,
    limit: int = 50,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> AuditResponse:
    limit = max(1, min(limit, 200))
    rows = (
        await conn.execute(
            text(
                """SELECT id, actor_email, action, target, detail, created_at FROM audit_log
                   WHERE org_id = :o AND (CAST(:b AS bigint) IS NULL OR id < :b)
                   ORDER BY id DESC LIMIT :l"""
            ),
            {"o": org.org_id, "b": before, "l": limit + 1},
        )
    ).all()
    page = rows[:limit]
    return AuditResponse(
        items=[
            AuditEntry(id=r.id, actor_email=r.actor_email, action=r.action, target=r.target, detail=r.detail, created_at=r.created_at)
            for r in page
        ],
        next_before=page[-1].id if len(rows) > limit else None,
    )


@router.get("/org/export")
async def export_org(
    org: OrgCtx = Depends(require_role("admin")), conn: AsyncConnection = Depends(get_conn, scope="function")
) -> dict:
    """Everything VRAS holds about this organization, as one JSON document (machines, findings, members)."""
    detail = await _org_detail(conn, org.org_id)
    machines = await conn.execute(
        text(
            """SELECT id, hostname, display_name, os_type, os_version, host(ip_address) AS ip_address,
                      first_seen_at, last_seen_at, is_active FROM agents WHERE org_id = :o ORDER BY hostname"""
        ),
        {"o": org.org_id},
    )
    findings = await conn.execute(
        text(
            """SELECT r.cve_id, r.agent_id, p.name AS package, p.version, r.cvss_score, r.epss_score, r.has_exploit,
                      r.final_score, r.severity_label, r.status, r.computed_at
               FROM risk_scores r JOIN installed_packages p ON p.id = r.package_id
               WHERE r.org_id = :o ORDER BY r.final_score DESC LIMIT 100000"""
        ),
        {"o": org.org_id},
    )
    members = await conn.execute(
        text("SELECT email, role, joined_at FROM org_members WHERE org_id = :o ORDER BY joined_at"), {"o": org.org_id}
    )
    history = await conn.execute(
        text(
            """SELECT cve_id, hostname, package_name, package_version, severity_label, final_score, was_kev,
                      fixed_version, first_seen_at, first_seen_estimated, closed_at, closed_reason
               FROM finding_history WHERE org_id = :o ORDER BY first_seen_at DESC LIMIT 100000"""
        ),
        {"o": org.org_id},
    )
    groups = await conn.execute(
        text(
            """SELECT g.name, COALESCE(array_agg(m.agent_id ORDER BY m.agent_id) FILTER (WHERE m.agent_id IS NOT NULL),
                                      '{}') AS machine_ids
               FROM machine_groups g LEFT JOIN machine_group_members m ON m.group_id = g.id
               WHERE g.org_id = :o GROUP BY g.id ORDER BY lower(g.name)"""
        ),
        {"o": org.org_id},
    )
    hardware_rows = await conn.execute(
        text(
            """SELECT agent_id, updated_at, os_name, os_build, os_edition, manufacturer, model, serial_number, cpu_model,
                      cpu_cores, ram_mb, disks, mac_addresses, uptime_seconds, reboot_required
               FROM machine_hardware WHERE org_id = :o ORDER BY agent_id"""
        ),
        {"o": org.org_id},
    )
    update_rows = await conn.execute(
        text(
            """SELECT agent_id, name, arch, installed_version, available_version, is_security, repo, title, severity, cve_ids,
                      reboot_required
               FROM pending_updates WHERE org_id = :o ORDER BY agent_id, name"""
        ),
        {"o": org.org_id},
    )
    key_rows = await conn.execute(
        text(
            """SELECT id, name, key_prefix, created_by_email, created_at, expires_at, last_used_at, revoked_at
               FROM api_keys WHERE org_id = :o ORDER BY created_at"""
        ),
        {"o": org.org_id},
    )  # never the hash
    hooks = await conn.execute(
        text(
            """SELECT name, kind, on_new_finding, severity_threshold, on_new_kev, on_machine_stale, on_exploit_watch, is_active
               FROM webhook_endpoints WHERE org_id = :o ORDER BY created_at"""
        ),
        {"o": org.org_id},
    )  # the addresses are secrets and are left out on purpose
    window_rows = await conn.execute(
        text(
            """SELECT w.name, g.name AS group_name, w.days, w.start_time, w.duration_minutes, w.timezone, w.is_active
               FROM maintenance_windows w LEFT JOIN machine_groups g ON g.id = w.group_id
               WHERE w.org_id = :o ORDER BY lower(w.name)"""
        ),
        {"o": org.org_id},
    )
    policy_rows = await conn.execute(
        text(
            """SELECT p.name, p.is_active, p.scope, p.auto_approve, p.reboot, p.max_attempts, p.exclude, p.soak_days,
                      p.min_success_pct,
                      (SELECT array_agg(g.name ORDER BY r.position) FROM update_policy_rings r
                       JOIN machine_groups g ON g.id = r.group_id WHERE r.policy_id = p.id) AS rings
               FROM update_policies p WHERE p.org_id = :o ORDER BY lower(p.name)"""
        ),
        {"o": org.org_id},
    )
    config_rows = await conn.execute(
        text(
            """SELECT COALESCE(a.display_name, a.hostname) AS machine, r.check_id, r.status, r.detail, r.checked_at
               FROM config_results r JOIN agents a ON a.id = r.agent_id WHERE a.org_id = :o ORDER BY 1, r.check_id"""
        ),
        {"o": org.org_id},
    )
    config_change_rows = await conn.execute(
        text(
            """SELECT COALESCE(a.display_name, a.hostname) AS machine, c.check_id, c.from_status, c.to_status, c.changed_at
               FROM config_changes c JOIN agents a ON a.id = c.agent_id WHERE a.org_id = :o ORDER BY c.changed_at DESC"""
        ),
        {"o": org.org_id},
    )
    await audit.record(conn, org.org_id, org.user_id, org.email, "org.export")
    return {
        "exported_at": datetime.now(UTC).isoformat(),
        "organization": detail.model_dump(mode="json"),
        "members": [dict(r._mapping) for r in members],
        "machines": [dict(r._mapping) for r in machines],
        "findings": [dict(r._mapping) for r in findings],
        "finding_history": [dict(r._mapping) for r in history],
        "groups": [dict(r._mapping) for r in groups],
        "webhooks": [dict(r._mapping) for r in hooks],
        "hardware": [dict(r._mapping) for r in hardware_rows],
        "pending_updates": [dict(r._mapping) for r in update_rows],
        "config_results": [dict(r._mapping) for r in config_rows],
        "config_changes": [dict(r._mapping) for r in config_change_rows],
        "api_keys": [dict(r._mapping) for r in key_rows],
        "maintenance_windows": [{**dict(r._mapping), "start_time": r.start_time.strftime("%H:%M")} for r in window_rows],
        "update_policies": [dict(r._mapping) for r in policy_rows],
    }


@router.delete("/org", status_code=204)
async def delete_org(
    body: OrgDelete,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> None:
    """Permanently delete the organization and everything in it. The caller must type the org's exact name."""
    name = (await conn.execute(text("SELECT name FROM organizations WHERE id = :o"), {"o": org.org_id})).scalar_one()
    if body.confirm_name.strip() != name:
        raise ApiError(422, "CONFIRM_MISMATCH", "Type the organization's exact name to confirm deletion")
    await conn.execute(text("DELETE FROM organizations WHERE id = :o"), {"o": org.org_id})
