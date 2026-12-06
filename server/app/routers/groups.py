"""Machine groups: create, rename, delete and choose which machines are in them."""

from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncConnection

from app.db import get_conn
from app.deps import OrgCtx, current_org, require_role
from app.errors import ApiError
from app.schemas.api import GroupCreate, GroupMembers, GroupOut
from app.services import audit
from app.services.groups import MAX_GROUPS, require_group

router = APIRouter(tags=["Groups"])

_LIST = text(
    """SELECT g.id, g.name, count(m.agent_id) AS machine_count
       FROM machine_groups g LEFT JOIN machine_group_members m ON m.group_id = g.id
       WHERE g.org_id = :o {extra}
       GROUP BY g.id ORDER BY lower(g.name), g.id"""
)


async def _groups(conn: AsyncConnection, org_id: UUID, group_id: UUID | None = None) -> list[GroupOut]:
    sql = _LIST.text.format(extra="AND g.id = :g" if group_id else "")
    rows = await conn.execute(text(sql), {"o": org_id, **({"g": group_id} if group_id else {})})
    return [GroupOut(id=r.id, name=r.name, machine_count=r.machine_count) for r in rows]


def _exists() -> ApiError:
    return ApiError(409, "GROUP_EXISTS", "A group with that name already exists")


@router.get("/groups", response_model=list[GroupOut])
async def list_groups(
    org: OrgCtx = Depends(current_org), conn: AsyncConnection = Depends(get_conn, scope="function")
) -> list[GroupOut]:
    return await _groups(conn, org.org_id)


@router.post("/groups", response_model=GroupOut, status_code=201)
async def create_group(
    body: GroupCreate,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> GroupOut:
    count = (
        await conn.execute(text("SELECT count(*) FROM machine_groups WHERE org_id = :o"), {"o": org.org_id})
    ).scalar_one()
    if count >= MAX_GROUPS:
        raise ApiError(409, "GROUP_LIMIT", f"An organization can have at most {MAX_GROUPS} groups")
    try:
        async with conn.begin_nested():
            row = (
                await conn.execute(
                    text("INSERT INTO machine_groups (org_id, name) VALUES (:o, :n) RETURNING id"),
                    {"o": org.org_id, "n": body.name},
                )
            ).one()
    except IntegrityError:
        raise _exists() from None
    await audit.record(conn, org.org_id, org.user_id, org.email, "group.create", str(row.id), {"name": body.name})
    return (await _groups(conn, org.org_id, row.id))[0]


@router.patch("/groups/{group_id}", response_model=GroupOut)
async def rename_group(
    group_id: UUID,
    body: GroupCreate,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> GroupOut:
    await require_group(conn, org.org_id, group_id)
    try:
        async with conn.begin_nested():
            await conn.execute(
                text("UPDATE machine_groups SET name = :n WHERE id = :g AND org_id = :o"),
                {"n": body.name, "g": group_id, "o": org.org_id},
            )
    except IntegrityError:
        raise _exists() from None
    await audit.record(conn, org.org_id, org.user_id, org.email, "group.rename", str(group_id), {"name": body.name})
    return (await _groups(conn, org.org_id, group_id))[0]


@router.delete("/groups/{group_id}", status_code=204)
async def delete_group(
    group_id: UUID,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> None:
    """Deletes the group only; the machines and their findings are untouched."""
    gone = await conn.execute(
        text("DELETE FROM machine_groups WHERE id = :g AND org_id = :o RETURNING name"),
        {"g": group_id, "o": org.org_id},
    )
    row = gone.first()
    if row is None:
        raise ApiError(404, "GROUP_NOT_FOUND", "Group not found")
    await audit.record(conn, org.org_id, org.user_id, org.email, "group.delete", str(group_id), {"name": row.name})


@router.put("/groups/{group_id}/machines", response_model=GroupOut)
async def set_group_machines(
    group_id: UUID,
    body: GroupMembers,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> GroupOut:
    """Replace the group's machines with exactly this list."""
    await require_group(conn, org.org_id, group_id)
    wanted = list(dict.fromkeys(body.agent_ids))
    if wanted:
        known = (
            await conn.execute(
                text("SELECT count(*) FROM agents WHERE org_id = :o AND id = ANY(CAST(:ids AS uuid[]))"),
                {"o": org.org_id, "ids": wanted},
            )
        ).scalar_one()
        if known != len(wanted):
            raise ApiError(404, "MACHINE_NOT_FOUND", "One or more machines were not found")
    await conn.execute(text("DELETE FROM machine_group_members WHERE group_id = :g"), {"g": group_id})
    if wanted:
        await conn.execute(
            text(
                """INSERT INTO machine_group_members (group_id, agent_id, org_id)
                   SELECT :g, a, :o FROM unnest(CAST(:ids AS uuid[])) AS a"""
            ),
            {"g": group_id, "o": org.org_id, "ids": wanted},
        )
    await audit.record(
        conn, org.org_id, org.user_id, org.email, "group.members", str(group_id), {"machines": len(wanted)}
    )
    return (await _groups(conn, org.org_id, group_id))[0]
