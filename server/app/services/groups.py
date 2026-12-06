"""Machine groups: the shared filter and the limits."""

from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.errors import ApiError

MAX_GROUPS = 50

# Add to a WHERE clause: keep only machines in the group named by :grp.
# Callers must first prove the group belongs to the caller's organization (require_group).
IN_GROUP = "{col} IN (SELECT m.agent_id FROM machine_group_members m WHERE m.group_id = :grp)"


async def require_group(conn: AsyncConnection, org_id: UUID, group_id: UUID) -> None:
    found = await conn.execute(
        text("SELECT 1 FROM machine_groups WHERE id = :g AND org_id = :o"), {"g": group_id, "o": org_id}
    )
    if found.first() is None:
        raise ApiError(404, "GROUP_NOT_FOUND", "Group not found")


def add_group_filter(where: list[str], params: dict, col: str, group_id: UUID | None) -> None:
    """Narrow a query to one group (no-op when group_id is None). `col` is the machine id column."""
    if group_id is not None:
        where.append(IN_GROUP.format(col=col))
        params["grp"] = group_id
