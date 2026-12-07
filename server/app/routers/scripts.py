"""Saved scripts: only admins can see, write, approve or run them (a script's text is sensitive)."""

from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncConnection

from app.db import get_conn
from app.deps import OrgCtx, require_role
from app.schemas.api import DeployOut, ScriptIn, ScriptOut, ScriptRunIn
from app.services import scripts

router = APIRouter(prefix="/scripts", tags=["Scripts"])


@router.get("", response_model=list[ScriptOut])
async def list_scripts(
    org: OrgCtx = Depends(require_role("admin")), conn: AsyncConnection = Depends(get_conn, scope="function")
) -> list[ScriptOut]:
    return await scripts.list_scripts(conn, org)


@router.post("", response_model=ScriptOut, status_code=201)
async def create_script(
    body: ScriptIn,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> ScriptOut:
    return await scripts.create(conn, org, body)


@router.put("/{script_id}", response_model=ScriptOut)
async def update_script(
    script_id: UUID,
    body: ScriptIn,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> ScriptOut:
    """Changing the text or the shell makes a new version that has to be approved again."""
    return await scripts.update(conn, org, script_id, body)


@router.delete("/{script_id}", status_code=204)
async def delete_script(
    script_id: UUID,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> None:
    await scripts.delete(conn, org, script_id)


@router.post("/{script_id}/approve", response_model=ScriptOut)
async def approve_script(
    script_id: UUID,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> ScriptOut:
    return await scripts.approve(conn, org, script_id)


@router.post("/{script_id}/run", response_model=DeployOut, status_code=201)
async def run_script(
    script_id: UUID,
    body: ScriptRunIn,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> DeployOut:
    """Ask machines to run an approved script (or, with dry_run, to only check its syntax)."""
    return await scripts.run(conn, org, script_id, body)
