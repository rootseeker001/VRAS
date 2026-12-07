"""Maintenance windows: when machines may be changed by update-now jobs. Everyone can read them; admins manage them."""

from datetime import UTC, datetime, time
from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.db import get_conn
from app.deps import OrgCtx, current_org, require_role
from app.errors import ApiError
from app.schemas.api import MaintenanceMachineOut, MaintenanceWindowIn, MaintenanceWindowOut
from app.services import audit, maintenance

router = APIRouter(prefix="/maintenance", tags=["Maintenance"])

_SELECT = """SELECT w.id, w.name, w.group_id, g.name AS group_name, w.days, w.start_time, w.duration_minutes,
                    w.timezone, w.is_active,
                    CASE WHEN w.group_id IS NULL
                         THEN (SELECT count(*) FROM agents a WHERE a.org_id = w.org_id AND a.is_active)
                         ELSE (SELECT count(*) FROM machine_group_members m JOIN agents a ON a.id = m.agent_id
                               WHERE m.group_id = w.group_id AND a.is_active) END AS machine_count
             FROM maintenance_windows w LEFT JOIN machine_groups g ON g.id = w.group_id AND g.org_id = w.org_id
             WHERE w.org_id = :o {extra} ORDER BY lower(w.name), w.id"""


def _out(r) -> MaintenanceWindowOut:
    w = maintenance.row_to_window(r)
    nxt = maintenance.occurrences(w, datetime.now(UTC))[:1] if r.is_active else []
    return MaintenanceWindowOut(
        id=r.id, name=r.name, group_id=r.group_id, group_name=r.group_name, days=list(w.days),
        start_time=r.start_time.strftime("%H:%M"), duration_minutes=r.duration_minutes, timezone=r.timezone,
        is_active=r.is_active, summary=maintenance.describe(w), machine_count=r.machine_count,
        next_start=nxt[0][0] if nxt else None,
    )  # fmt: skip


async def _load(conn: AsyncConnection, org_id: UUID, window_id: UUID | None = None) -> list:
    sql = _SELECT.format(extra="AND w.id = :w" if window_id else "")
    params = {"o": org_id, **({"w": window_id} if window_id else {})}
    return (await conn.execute(text(sql), params)).all()


def _parse_time(value: str) -> time:
    hh, mm = value.split(":")
    return time(int(hh), int(mm))


async def _check(conn: AsyncConnection, org_id: UUID, body: MaintenanceWindowIn) -> None:
    if not maintenance.valid_zone(body.timezone):
        raise ApiError(422, "BAD_TIMEZONE", "That time zone is not known. Use a name such as Asia/Karachi or Europe/Berlin.")
    if body.group_id is not None:
        found = (
            await conn.execute(text("SELECT 1 FROM machine_groups WHERE id = :g AND org_id = :o"), {"g": body.group_id, "o": org_id})
        ).first()
        if found is None:
            raise ApiError(404, "GROUP_NOT_FOUND", "Group not found")


@router.get("/windows", response_model=list[MaintenanceWindowOut])
async def list_windows(
    org: OrgCtx = Depends(current_org), conn: AsyncConnection = Depends(get_conn, scope="function")
) -> list[MaintenanceWindowOut]:
    return [_out(r) for r in await _load(conn, org.org_id)]


@router.post("/windows", response_model=MaintenanceWindowOut, status_code=201)
async def create_window(
    body: MaintenanceWindowIn,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> MaintenanceWindowOut:
    await _check(conn, org.org_id, body)
    count = (await conn.execute(text("SELECT count(*) FROM maintenance_windows WHERE org_id = :o"), {"o": org.org_id})).scalar_one()
    if count >= maintenance.MAX_WINDOWS:
        raise ApiError(409, "WINDOW_LIMIT", f"An organization can have at most {maintenance.MAX_WINDOWS} maintenance windows")
    new_id = (
        await conn.execute(
            text(
                """INSERT INTO maintenance_windows (org_id, group_id, name, days, start_time, duration_minutes, timezone,
                                                    is_active, created_by_email)
                   VALUES (:o, :g, :n, :d, :s, :m, :z, :a, :e) RETURNING id"""
            ),
            {
                "o": org.org_id, "g": body.group_id, "n": body.name, "d": body.days, "s": _parse_time(body.start_time),
                "m": body.duration_minutes, "z": body.timezone, "a": body.is_active, "e": org.email,
            },
        )
    ).scalar_one()  # fmt: skip
    await audit.record(conn, org.org_id, org.user_id, org.email, "maintenance.create", str(new_id), {"name": body.name})
    return _out((await _load(conn, org.org_id, new_id))[0])


@router.put("/windows/{window_id}", response_model=MaintenanceWindowOut)
async def update_window(
    window_id: UUID,
    body: MaintenanceWindowIn,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> MaintenanceWindowOut:
    await _check(conn, org.org_id, body)
    done = await conn.execute(
        text(
            """UPDATE maintenance_windows SET group_id = :g, name = :n, days = :d, start_time = :s,
                      duration_minutes = :m, timezone = :z, is_active = :a WHERE id = :i AND org_id = :o"""
        ),
        {
            "g": body.group_id, "n": body.name, "d": body.days, "s": _parse_time(body.start_time),
            "m": body.duration_minutes, "z": body.timezone, "a": body.is_active, "i": window_id, "o": org.org_id,
        },
    )  # fmt: skip
    if not done.rowcount:
        raise ApiError(404, "WINDOW_NOT_FOUND", "Maintenance window not found")
    await audit.record(conn, org.org_id, org.user_id, org.email, "maintenance.update", str(window_id), {"name": body.name})
    return _out((await _load(conn, org.org_id, window_id))[0])


@router.delete("/windows/{window_id}", status_code=204)
async def delete_window(
    window_id: UUID,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> None:
    row = (
        await conn.execute(
            text("DELETE FROM maintenance_windows WHERE id = :i AND org_id = :o RETURNING name"), {"i": window_id, "o": org.org_id}
        )
    ).first()
    if row is None:
        raise ApiError(404, "WINDOW_NOT_FOUND", "Maintenance window not found")
    await audit.record(conn, org.org_id, org.user_id, org.email, "maintenance.delete", str(window_id), {"name": row.name})


@router.get("/machines/{agent_id}", response_model=MaintenanceMachineOut)
async def machine_windows(
    agent_id: UUID, org: OrgCtx = Depends(current_org), conn: AsyncConnection = Depends(get_conn, scope="function")
) -> MaintenanceMachineOut:
    """What the windows mean for one machine right now (is it restricted, is a window open, when is the next one)."""
    found = (await conn.execute(text("SELECT 1 FROM agents WHERE id = :a AND org_id = :o"), {"a": agent_id, "o": org.org_id})).first()
    if found is None:
        raise ApiError(404, "MACHINE_NOT_FOUND", "Machine not found")
    windows = (await maintenance.for_machines(conn, org.org_id, [agent_id])).get(agent_id, [])
    st = maintenance.state(windows, datetime.now(UTC))
    return MaintenanceMachineOut(
        restricted=st.restricted, open_now=st.open_now, opens_at=st.opens_at, closes_at=st.closes_at,
        windows=[maintenance.describe(w) for w in windows],
    )  # fmt: skip
