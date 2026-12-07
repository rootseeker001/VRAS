"""Remote script run (item 18): a library of saved scripts and the requests to run them.

Rules, stated plainly:
  * Only a saved script can be run. Nothing typed on the spot reaches a machine.
  * A script has a version. Changing its text or shell makes a new version that nobody has approved yet; a real run
    needs the CURRENT version to be approved. With two or more admins the approver is not the person who last
    edited it. With one admin, that admin approves their own change.
  * Each run is a job like any other: the machine must have opted in (separately, `allow-jobs --allow-scripts`),
    the run is approved on the Jobs page (a second admin again when there are two or more), the exact text is signed
    with its SHA-256, and nothing is retried automatically.
  * A preview (dry_run) only checks the syntax on the machine and runs nothing; it is allowed for scripts that are
    not approved yet, so a mistake is caught before anyone is asked to approve it.
  * Scripts take no arguments. The output is masked for things that look like secrets, and only its tail is kept.
"""

import hashlib
from uuid import UUID, uuid4

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.deps import OrgCtx
from app.errors import ApiError
from app.schemas.api import MAX_SCRIPTS, DeployOut, DeploySkipped, JobOut, ScriptIn, ScriptOut, ScriptRunIn
from app.services import agent_jobs, audit
from app.services import software as software_service

SHELL_OS = {"bash": "linux", "powershell": "windows"}
COLS = """id, name, shell, description, body, sha256, version, author_id, author_email, approved_version,
          approved_by_email, approved_at, created_at, updated_at"""


def digest(body: str) -> str:
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def can_approve(row, viewer: UUID | None, admins: int) -> bool:
    """May this person approve the current version? Not already approved, and not its last editor when there are two admins."""
    if viewer is None or row.approved_version == row.version:
        return False
    return admins < 2 or row.author_id != viewer


def to_out(row, viewer: UUID | None, admins: int) -> ScriptOut:
    return ScriptOut(
        id=row.id, name=row.name, shell=row.shell, description=row.description, body=row.body, sha256=row.sha256,
        version=row.version, author_email=row.author_email, approved=row.approved_version == row.version,
        approved_version=row.approved_version, approved_by_email=row.approved_by_email, approved_at=row.approved_at,
        can_approve=can_approve(row, viewer, admins), created_at=row.created_at, updated_at=row.updated_at,
    )  # fmt: skip


async def _admins(conn: AsyncConnection, org_id: UUID) -> int:
    return (await conn.execute(text("SELECT count(*) FROM org_members WHERE org_id = :o AND role = 'admin'"), {"o": org_id})).scalar_one()


async def load(conn: AsyncConnection, org_id: UUID, script_id: UUID, for_update: bool = False):
    row = (
        await conn.execute(
            text(f"SELECT {COLS} FROM scripts WHERE id = :i AND org_id = :o" + (" FOR UPDATE" if for_update else "")),
            {"i": script_id, "o": org_id},
        )
    ).first()
    if row is None:
        raise ApiError(404, "SCRIPT_NOT_FOUND", "Script not found")
    return row


async def list_scripts(conn: AsyncConnection, org: OrgCtx) -> list[ScriptOut]:
    admins = await _admins(conn, org.org_id)
    rows = await conn.execute(text(f"SELECT {COLS} FROM scripts WHERE org_id = :o ORDER BY lower(name), id"), {"o": org.org_id})
    return [to_out(r, org.user_id, admins) for r in rows]


async def create(conn: AsyncConnection, org: OrgCtx, body: ScriptIn) -> ScriptOut:
    await conn.execute(text("SELECT 1 FROM organizations WHERE id = :o FOR UPDATE"), {"o": org.org_id})
    count = (await conn.execute(text("SELECT count(*) FROM scripts WHERE org_id = :o"), {"o": org.org_id})).scalar_one()
    if count >= MAX_SCRIPTS:
        raise ApiError(409, "SCRIPT_LIMIT", f"An organization can keep at most {MAX_SCRIPTS} scripts")
    clash = (await conn.execute(text("SELECT 1 FROM scripts WHERE org_id = :o AND lower(name) = lower(:n)"), {"o": org.org_id, "n": body.name})).first()
    if clash:
        raise ApiError(409, "SCRIPT_EXISTS", "A script with that name already exists")
    row = (
        await conn.execute(
            text(
                f"""INSERT INTO scripts (org_id, name, shell, description, body, sha256, author_id, author_email)
                    VALUES (:o, :n, :s, :d, :b, :h, :u, :e) RETURNING {COLS}"""
            ),
            {"o": org.org_id, "n": body.name, "s": body.shell, "d": body.description, "b": body.body, "h": digest(body.body), "u": org.user_id, "e": org.email},
        )
    ).one()
    await audit.record(conn, org.org_id, org.user_id, org.email, "script.create", str(row.id), {"name": body.name, "shell": body.shell, "sha256": row.sha256[:12]})
    return to_out(row, org.user_id, await _admins(conn, org.org_id))


async def update(conn: AsyncConnection, org: OrgCtx, script_id: UUID, body: ScriptIn) -> ScriptOut:
    old = await load(conn, org.org_id, script_id, for_update=True)
    clash = (
        await conn.execute(
            text("SELECT 1 FROM scripts WHERE org_id = :o AND lower(name) = lower(:n) AND id <> :i"),
            {"o": org.org_id, "n": body.name, "i": script_id},
        )
    ).first()
    if clash:
        raise ApiError(409, "SCRIPT_EXISTS", "A script with that name already exists")
    changed = body.body != old.body or body.shell != old.shell
    row = (
        await conn.execute(
            text(
                f"""UPDATE scripts SET name = :n, shell = :s, description = :d, body = :b, sha256 = :h,
                           version = version + :v, author_id = CASE WHEN :c THEN :u ELSE author_id END,
                           author_email = CASE WHEN :c THEN :e ELSE author_email END, updated_at = now()
                    WHERE id = :i AND org_id = :o RETURNING {COLS}"""
            ),
            {
                "n": body.name, "s": body.shell, "d": body.description, "b": body.body, "h": digest(body.body),
                "v": 1 if changed else 0, "c": changed, "u": org.user_id, "e": org.email, "i": script_id, "o": org.org_id,
            },
        )
    ).one()  # fmt: skip
    await audit.record(
        conn, org.org_id, org.user_id, org.email, "script.update", str(script_id),
        {"name": body.name, "version": row.version, "text_changed": changed, "sha256": row.sha256[:12]},
    )  # fmt: skip
    return to_out(row, org.user_id, await _admins(conn, org.org_id))


async def delete(conn: AsyncConnection, org: OrgCtx, script_id: UUID) -> None:
    row = (await conn.execute(text("DELETE FROM scripts WHERE id = :i AND org_id = :o RETURNING name"), {"i": script_id, "o": org.org_id})).first()
    if row is None:
        raise ApiError(404, "SCRIPT_NOT_FOUND", "Script not found")
    await audit.record(conn, org.org_id, org.user_id, org.email, "script.delete", str(script_id), {"name": row.name})


async def approve(conn: AsyncConnection, org: OrgCtx, script_id: UUID) -> ScriptOut:
    row = await load(conn, org.org_id, script_id, for_update=True)
    if row.approved_version == row.version:
        raise ApiError(409, "SCRIPT_ALREADY_APPROVED", "This version of the script is already approved")
    admins = await _admins(conn, org.org_id)
    if not can_approve(row, org.user_id, admins):
        raise ApiError(
            403, "SECOND_ADMIN_REQUIRED",
            "Another admin has to approve this script: the person who last changed it cannot approve it.",
        )  # fmt: skip
    row = (
        await conn.execute(
            text(
                f"""UPDATE scripts SET approved_version = version, approved_by_email = :e, approved_at = now()
                    WHERE id = :i AND org_id = :o RETURNING {COLS}"""
            ),
            {"e": org.email, "i": script_id, "o": org.org_id},
        )
    ).one()
    await audit.record(
        conn, org.org_id, org.user_id, org.email, "script.approve", str(script_id),
        {"name": row.name, "version": row.version, "sha256": row.sha256[:12]},
    )  # fmt: skip
    return to_out(row, org.user_id, admins)


async def run(conn: AsyncConnection, org: OrgCtx, script_id: UUID, body: ScriptRunIn) -> DeployOut:
    script = await load(conn, org.org_id, script_id)
    if not body.dry_run and script.approved_version != script.version:
        raise ApiError(
            409, "SCRIPT_NOT_APPROVED",
            "This version of the script has not been approved yet. Approve it first (a preview is allowed).",
        )  # fmt: skip
    chosen = await software_service.targets(conn, org, body.agent_ids, body.group_id)
    batch_id = uuid4() if len(chosen) > 1 else None
    params = {
        "shell": script.shell, "script": script.body, "sha256": script.sha256, "dry_run": body.dry_run,
        "timeout": body.timeout_seconds,
    }  # fmt: skip
    created: list[JobOut] = []
    skipped: list[DeploySkipped] = []
    for t in chosen:
        if t.os_type != SHELL_OS[script.shell]:
            skipped.append(
                DeploySkipped(
                    agent_id=t.id, hostname=t.hostname, code="WRONG_SHELL",
                    reason=f"This is a {script.shell} script; it only runs on {SHELL_OS[script.shell].title()} machines.",
                )
            )
            continue
        try:
            async with conn.begin_nested():
                created.append(
                    await agent_jobs.create_job(
                        conn, org, agent_id=t.id, kind=agent_jobs.SCRIPT_KIND, packages=[], dry_run=body.dry_run,
                        ignore_window=body.ignore_window, batch_id=batch_id, params=params, script_name=script.name,
                    )
                )
        except ApiError as exc:
            if exc.code == "JOBS_NOT_CONFIGURED":
                raise
            skipped.append(DeploySkipped(agent_id=t.id, hostname=t.hostname, code=exc.code, reason=exc.detail))
    return DeployOut(batch_id=batch_id if created else None, created=created, skipped=skipped)
