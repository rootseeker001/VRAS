"""Update policies and rings: rules that ask for updates ring by ring. Everyone can read them; admins manage them."""

from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncConnection

from app.db import get_conn
from app.deps import OrgCtx, current_org, require_role
from app.errors import ApiError
from app.schemas.api import PolicyIn, PolicyOut, PolicyRingOut, PolicyStatus
from app.services import audit, policies

router = APIRouter(prefix="/policies", tags=["Policies"])

_COLS = """p.id, p.name, p.is_active, p.scope, p.auto_approve, p.auto_approve_confirmed_by, p.reboot, p.max_attempts,
           p.exclude, p.soak_days, p.min_success_pct, p.updated_by, p.updated_by_email, p.created_at, p.updated_at"""


async def _admins(conn: AsyncConnection, org_id: UUID) -> int:
    return (await conn.execute(text("SELECT count(*) FROM org_members WHERE org_id = :o AND role = 'admin'"), {"o": org_id})).scalar_one()


async def _load(conn: AsyncConnection, org: OrgCtx, policy_id: UUID | None = None) -> list[PolicyOut]:
    rows = (
        await conn.execute(
            text(f"SELECT {_COLS} FROM update_policies p WHERE p.org_id = :o {'AND p.id = :i' if policy_id else ''} ORDER BY lower(p.name), p.id"),
            {"o": org.org_id, **({"i": policy_id} if policy_id else {})},
        )
    ).all()
    if not rows:
        return []
    ring_rows = (
        await conn.execute(
            text(
                """SELECT r.policy_id, r.position, r.group_id, g.name,
                          (SELECT count(*) FROM machine_group_members m JOIN agents a ON a.id = m.agent_id
                           WHERE m.group_id = r.group_id AND a.is_active) AS machine_count
                   FROM update_policy_rings r JOIN machine_groups g ON g.id = r.group_id AND g.org_id = r.org_id
                   WHERE r.org_id = :o ORDER BY r.position"""
            ),
            {"o": org.org_id},
        )
    ).all()
    admins = await _admins(conn, org.org_id)
    out = []
    for r in rows:
        confirmed = bool(r.auto_approve and r.auto_approve_confirmed_by)
        needs = bool(r.auto_approve and not r.auto_approve_confirmed_by)
        out.append(
            PolicyOut(
                id=r.id, name=r.name, is_active=r.is_active, scope=r.scope, auto_approve=r.auto_approve,
                auto_approve_active=confirmed, needs_confirmation=needs,
                can_confirm=needs and org.role == "admin" and (admins < 2 or r.updated_by != org.user_id),
                confirmed_by=r.auto_approve_confirmed_by, reboot=r.reboot, max_attempts=r.max_attempts,
                exclude=list(r.exclude or []), soak_days=r.soak_days, min_success_pct=r.min_success_pct,
                rings=[
                    PolicyRingOut(position=x.position, group_id=x.group_id, group_name=x.name, machine_count=x.machine_count)
                    for x in ring_rows if x.policy_id == r.id
                ],
                updated_by_email=r.updated_by_email, created_at=r.created_at, updated_at=r.updated_at,
            )
        )  # fmt: skip
    return out


async def _check(conn: AsyncConnection, org_id: UUID, body: PolicyIn) -> None:
    if body.auto_approve and body.scope != "security":
        raise ApiError(422, "AUTO_APPROVE_SECURITY_ONLY", "A policy can only approve by itself when it covers security updates only")
    found = (
        await conn.execute(text("SELECT count(*) FROM machine_groups WHERE org_id = :o AND id = ANY(:g)"), {"o": org_id, "g": body.rings})
    ).scalar_one()
    if found != len(body.rings):
        raise ApiError(404, "GROUP_NOT_FOUND", "One of the groups was not found")


async def _write_rings(conn: AsyncConnection, org_id: UUID, policy_id: UUID, groups: list[UUID]) -> None:
    await conn.execute(text("DELETE FROM update_policy_rings WHERE policy_id = :p"), {"p": policy_id})
    for pos, g in enumerate(groups, start=1):
        await conn.execute(
            text("INSERT INTO update_policy_rings (policy_id, org_id, position, group_id) VALUES (:p, :o, :n, :g)"),
            {"p": policy_id, "o": org_id, "n": pos, "g": g},
        )


def _confirmed_by(body: PolicyIn, admins: int, email: str | None) -> str | None:
    """With one admin, asking for automatic approval is the confirmation. With two or more, another admin must confirm."""
    return email if body.auto_approve and admins < 2 else None


def _exists() -> ApiError:
    return ApiError(409, "POLICY_EXISTS", "A policy with that name already exists")


@router.get("", response_model=list[PolicyOut])
async def list_policies(
    org: OrgCtx = Depends(current_org), conn: AsyncConnection = Depends(get_conn, scope="function")
) -> list[PolicyOut]:
    return await _load(conn, org)


@router.post("", response_model=PolicyOut, status_code=201)
async def create_policy(
    body: PolicyIn,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> PolicyOut:
    await _check(conn, org.org_id, body)
    count = (await conn.execute(text("SELECT count(*) FROM update_policies WHERE org_id = :o"), {"o": org.org_id})).scalar_one()
    if count >= policies.MAX_POLICIES:
        raise ApiError(409, "POLICY_LIMIT", f"An organization can have at most {policies.MAX_POLICIES} update policies")
    admins = await _admins(conn, org.org_id)
    try:
        new_id = (
            await conn.execute(
                text(
                    """INSERT INTO update_policies (org_id, name, is_active, scope, auto_approve, auto_approve_confirmed_by,
                              reboot, max_attempts, exclude, soak_days, min_success_pct, created_by_email, updated_by,
                              updated_by_email)
                       VALUES (:o, :n, :a, :s, :aa, :cb, :rb, :ma, :ex, :sd, :mp, :e, :u, :e) RETURNING id"""
                ),
                {
                    "o": org.org_id, "n": body.name, "a": body.is_active, "s": body.scope, "aa": body.auto_approve,
                    "cb": _confirmed_by(body, admins, org.email), "rb": body.reboot, "ma": body.max_attempts,
                    "ex": body.exclude, "sd": body.soak_days, "mp": body.min_success_pct, "e": org.email, "u": org.user_id,
                },
            )
        ).scalar_one()  # fmt: skip
    except IntegrityError as e:
        raise _exists() from e
    await _write_rings(conn, org.org_id, new_id, body.rings)
    await audit.record(
        conn, org.org_id, org.user_id, org.email, "policy.create", str(new_id),
        {"name": body.name, "scope": body.scope, "auto_approve": body.auto_approve, "rings": len(body.rings)},
    )  # fmt: skip
    return (await _load(conn, org, new_id))[0]


@router.put("/{policy_id}", response_model=PolicyOut)
async def update_policy(
    policy_id: UUID,
    body: PolicyIn,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> PolicyOut:
    """Any change to a policy that approves by itself needs confirming again (by another admin when there are two)."""
    await _check(conn, org.org_id, body)
    admins = await _admins(conn, org.org_id)
    try:
        done = await conn.execute(
            text(
                """UPDATE update_policies SET name = :n, is_active = :a, scope = :s, auto_approve = :aa,
                          auto_approve_confirmed_by = :cb, reboot = :rb, max_attempts = :ma, exclude = :ex,
                          soak_days = :sd, min_success_pct = :mp, updated_by = :u, updated_by_email = :e, updated_at = now()
                   WHERE id = :i AND org_id = :o"""
            ),
            {
                "n": body.name, "a": body.is_active, "s": body.scope, "aa": body.auto_approve,
                "cb": _confirmed_by(body, admins, org.email), "rb": body.reboot, "ma": body.max_attempts,
                "ex": body.exclude, "sd": body.soak_days, "mp": body.min_success_pct, "u": org.user_id, "e": org.email,
                "i": policy_id, "o": org.org_id,
            },
        )  # fmt: skip
    except IntegrityError as e:
        raise _exists() from e
    if not done.rowcount:
        raise ApiError(404, "POLICY_NOT_FOUND", "Policy not found")
    await _write_rings(conn, org.org_id, policy_id, body.rings)
    await audit.record(
        conn, org.org_id, org.user_id, org.email, "policy.update", str(policy_id),
        {"name": body.name, "scope": body.scope, "auto_approve": body.auto_approve, "is_active": body.is_active},
    )  # fmt: skip
    return (await _load(conn, org, policy_id))[0]


@router.post("/{policy_id}/confirm", response_model=PolicyOut)
async def confirm_policy(
    policy_id: UUID,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> PolicyOut:
    """A second admin agrees that this policy may approve its own requests."""
    row = (
        await conn.execute(
            text("SELECT name, auto_approve, auto_approve_confirmed_by, updated_by FROM update_policies WHERE id = :i AND org_id = :o FOR UPDATE"),
            {"i": policy_id, "o": org.org_id},
        )
    ).first()
    if row is None:
        raise ApiError(404, "POLICY_NOT_FOUND", "Policy not found")
    if not row.auto_approve or row.auto_approve_confirmed_by:
        raise ApiError(409, "NOTHING_TO_CONFIRM", "This policy is not waiting for a confirmation")
    if await _admins(conn, org.org_id) >= 2 and row.updated_by == org.user_id:
        raise ApiError(403, "SECOND_ADMIN_REQUIRED", "Another admin has to confirm this: the person who set it up cannot.")
    await conn.execute(
        text("UPDATE update_policies SET auto_approve_confirmed_by = :e WHERE id = :i"), {"e": org.email, "i": policy_id}
    )
    await audit.record(conn, org.org_id, org.user_id, org.email, "policy.confirm", str(policy_id), {"name": row.name})
    return (await _load(conn, org, policy_id))[0]


@router.delete("/{policy_id}", status_code=204)
async def delete_policy(
    policy_id: UUID,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> None:
    row = (
        await conn.execute(text("DELETE FROM update_policies WHERE id = :i AND org_id = :o RETURNING name"), {"i": policy_id, "o": org.org_id})
    ).first()
    if row is None:
        raise ApiError(404, "POLICY_NOT_FOUND", "Policy not found")
    await audit.record(conn, org.org_id, org.user_id, org.email, "policy.delete", str(policy_id), {"name": row.name})


@router.get("/{policy_id}/status", response_model=PolicyStatus)
async def policy_status(
    policy_id: UUID, org: OrgCtx = Depends(current_org), conn: AsyncConnection = Depends(get_conn, scope="function")
) -> PolicyStatus:
    """Where a roll-out stands: per ring, what is open, what is held back and why, and how the requests went."""
    row = (
        await conn.execute(text(f"SELECT {_COLS} FROM update_policies p WHERE p.id = :i AND p.org_id = :o"), {"i": policy_id, "o": org.org_id})
    ).first()
    if row is None:
        raise ApiError(404, "POLICY_NOT_FOUND", "Policy not found")
    return PolicyStatus(**await policies.status(conn, org.org_id, row))
