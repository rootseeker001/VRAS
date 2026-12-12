"""System and hardware details reported by the agent."""

import json
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.schemas.api import SystemInfoIn

def display_os(os_version: str | None, os_name: str | None) -> str | None:
    """The operating system as a person reads it. The sign-up string can be wrong (Python reports a Windows 11 PC as
    "Windows 10"), while os_name is read from the machine on every report, so it wins once there is one."""
    name = (os_name or "").strip()
    if name.lower().startswith("microsoft "):
        name = name[len("microsoft "):]
    return name or os_version


FIELDS = (
    "os_name", "os_build", "os_edition", "manufacturer", "model", "serial_number", "cpu_model", "cpu_cores",
    "ram_mb", "mac_addresses", "uptime_seconds", "reboot_required",
)  # fmt: skip


async def save(conn: AsyncConnection, agent_id: UUID, org_id: UUID, info: SystemInfoIn) -> None:
    """Replace what the agent sent; a field it could not read this time keeps its last value."""
    data = info.model_dump()
    params = {f: data[f] for f in FIELDS}
    params["disks"] = json.dumps(data["disks"]) if data["disks"] is not None else None
    cols = list(FIELDS) + ["disks"]
    await conn.execute(
        text(
            f"""INSERT INTO machine_hardware (agent_id, org_id, {', '.join(cols)})
                VALUES (:agent, :org, {', '.join(':' + f if f != 'disks' else 'CAST(:disks AS jsonb)' for f in cols)})
                ON CONFLICT (agent_id) DO UPDATE SET updated_at = now(),
                    {', '.join(f'{f} = COALESCE(EXCLUDED.{f}, machine_hardware.{f})' for f in cols)}"""
        ),
        {"agent": agent_id, "org": org_id, **params},
    )
