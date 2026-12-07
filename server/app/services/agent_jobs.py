"""Update-now jobs: request, approve, hand to the agent, record what happened.

Rules, stated plainly:
  * Only an admin asks, approves, rejects or cancels. A job can only name items that are on the machine's waiting
    list (packages, KB numbers or winget ids), at most MAX_JOB_PACKAGES of them, and only for a Linux or Windows
    machine whose owner opted in, with a kind that fits the machine's operating system.
  * A real (not preview) job waits for approval. When the organization has two or more admins, someone other than the
    requester must approve it; with a single admin that admin approves their own request (the dashboard asks twice).
  * A preview (dry_run) changes nothing on the machine, so it is approved at once. It is still signed and audited.
  * The signature is made at approval, over the exact stored text, and the agent re-checks everything it can.
  * One live job per machine (also enforced by a unique index), and no more than MAX_PENDING_PER_ORG waiting.
"""

import json
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.config import get_settings
from app.deps import OrgCtx
from app.errors import ApiError
from app.schemas.api import JobCreate, JobOut, JobResultIn
from app.services import audit, signing

MAX_PENDING_PER_ORG = 50
# Which operating system each kind of job is for.
KIND_OS = {"upgrade_packages": "linux", "install_windows_updates": "windows", "winget_upgrade": "windows"}
OUTPUT_TAIL = 4000
STUCK_RUNNING_HOURS = 3  # the agent's own limit is 30 minutes; beyond this it has surely died
MACHINE_FRESH_HOURS = 48

_COLUMNS = """j.id, j.agent_id, a.hostname, j.kind, j.params, j.status, j.requested_by, j.requested_by_email,
              j.approved_by_email, j.created_at, j.approved_at, j.started_at, j.finished_at, j.expires_at, j.result"""
_FROM = "FROM jobs j JOIN agents a ON a.id = j.agent_id"


async def expire_stale(conn: AsyncConnection, org_id: UUID | None = None) -> None:
    """Move jobs nobody picked up in time to 'expired', and ones the agent never finished to 'failed'."""
    s = get_settings()
    scope = "" if org_id is None else " AND org_id = :o"
    p: dict = {} if org_id is None else {"o": org_id}
    await conn.execute(
        text(
            f"""UPDATE jobs SET status = 'expired', finished_at = now()
                WHERE ((status = 'pending_approval' AND created_at < now() - make_interval(hours => :ah))
                    OR (status = 'approved' AND expires_at < now())){scope}"""
        ),
        {**p, "ah": s.job_approval_hours},
    )
    await conn.execute(
        text(
            f"""UPDATE jobs SET status = 'failed', finished_at = now(),
                       result = CAST('{{"summary": "The machine never reported back."}}' AS jsonb)
                WHERE status = 'running' AND started_at < now() - make_interval(hours => :rh){scope}"""
        ),
        {**p, "rh": STUCK_RUNNING_HOURS},
    )


async def _admin_count(conn: AsyncConnection, org_id: UUID) -> int:
    return (
        await conn.execute(text("SELECT count(*) FROM org_members WHERE org_id = :o AND role = 'admin'"), {"o": org_id})
    ).scalar_one()


def _can_approve(status: str, requested_by: UUID | None, viewer: UUID | None, admins: int) -> bool:
    if status != "pending_approval" or viewer is None:
        return False
    return admins < 2 or requested_by != viewer


def to_out(r, viewer: UUID | None, admins: int) -> JobOut:
    params = r.params if isinstance(r.params, dict) else json.loads(r.params)
    result = r.result if r.result is None or isinstance(r.result, dict) else json.loads(r.result)
    return JobOut(
        id=r.id, agent_id=r.agent_id, hostname=r.hostname, kind=r.kind, packages=params.get("packages", []),
        dry_run=bool(params.get("dry_run")), status=r.status, requested_by_email=r.requested_by_email,
        approved_by_email=r.approved_by_email, created_at=r.created_at, approved_at=r.approved_at,
        started_at=r.started_at, finished_at=r.finished_at, expires_at=r.expires_at,
        can_approve=_can_approve(r.status, r.requested_by, viewer, admins), result=result,
    )  # fmt: skip


async def list_jobs(conn: AsyncConnection, org: OrgCtx, agent_id: UUID | None, limit: int = 100) -> list[JobOut]:
    await expire_stale(conn, org.org_id)
    admins = await _admin_count(conn, org.org_id)
    where, params = "j.org_id = :o", {"o": org.org_id, "n": limit}
    if agent_id is not None:
        where += " AND j.agent_id = :a"
        params["a"] = agent_id
    rows = await conn.execute(
        text(f"SELECT {_COLUMNS} {_FROM} WHERE {where} ORDER BY j.created_at DESC LIMIT :n"), params
    )
    return [to_out(r, org.user_id, admins) for r in rows]


async def get_job(conn: AsyncConnection, org_id: UUID, job_id: UUID, for_update: bool = False):
    row = (
        await conn.execute(
            text(f"SELECT {_COLUMNS} {_FROM} WHERE j.id = :i AND j.org_id = :o" + (" FOR UPDATE OF j" if for_update else "")),
            {"i": job_id, "o": org_id},
        )
    ).first()
    if row is None:
        raise ApiError(404, "JOB_NOT_FOUND", "Job not found")
    return row


async def create(conn: AsyncConnection, org: OrgCtx, body: JobCreate) -> JobOut:
    if not signing.configured():
        raise ApiError(503, "JOBS_NOT_CONFIGURED", "Update-now jobs are not switched on for this VRAS server")
    # Serialise requests of one organization so the limits below cannot be raced past.
    await conn.execute(text("SELECT 1 FROM organizations WHERE id = :o FOR UPDATE"), {"o": org.org_id})
    await expire_stale(conn, org.org_id)
    m = (
        await conn.execute(
            text(
                """SELECT id, hostname, os_type, is_active, jobs_enabled,
                          (last_seen_at IS NOT NULL AND last_seen_at > now() - make_interval(hours => :h)) AS fresh
                   FROM agents WHERE id = :a AND org_id = :o"""
            ),
            {"a": body.agent_id, "o": org.org_id, "h": MACHINE_FRESH_HOURS},
        )
    ).first()
    if m is None:
        raise ApiError(404, "MACHINE_NOT_FOUND", "Machine not found")
    if not m.is_active:
        raise ApiError(409, "MACHINE_INACTIVE", "This machine is no longer active")
    if m.os_type not in ("linux", "windows"):
        raise ApiError(409, "JOBS_UNSUPPORTED_OS", "Update now is available for Linux and Windows machines in this version")
    if KIND_OS[body.kind] != m.os_type:
        raise ApiError(409, "JOBS_WRONG_KIND", f"That kind of request is for {KIND_OS[body.kind].title()} machines, not this one")
    if not m.jobs_enabled:
        how = "Run 'vras-agent.exe allow-jobs' (or install.ps1 -AllowJobs) as administrator" if m.os_type == "windows" else "Run 'sudo vras-agent allow-jobs'"
        raise ApiError(409, "JOBS_NOT_ENABLED", f"This machine's owner has not allowed remote updates. {how} on it.")
    if not m.fresh:
        raise ApiError(409, "MACHINE_STALE", "This machine has not reported for two days; it may be off")
    waiting = (
        await conn.execute(
            text("SELECT count(*) FROM jobs WHERE org_id = :o AND status = 'pending_approval'"), {"o": org.org_id}
        )
    ).scalar_one()
    if waiting >= MAX_PENDING_PER_ORG:
        raise ApiError(409, "TOO_MANY_PENDING", f"{MAX_PENDING_PER_ORG} requests are already waiting for approval")
    active = (
        await conn.execute(
            text("SELECT status FROM jobs WHERE agent_id = :a AND status IN ('pending_approval','approved','running')"),
            {"a": body.agent_id},
        )
    ).first()
    if active is not None:
        raise ApiError(409, "JOB_ACTIVE", "This machine already has a request in progress. Wait for it or cancel it.")
    # Windows reports two kinds of waiting items in one list: Windows Update entries and winget apps (repo = 'winget').
    pending = {
        r.name
        for r in await conn.execute(
            text(
                """SELECT name FROM pending_updates WHERE agent_id = :a
                   AND (:k = 'upgrade_packages' OR (COALESCE(repo, '') = 'winget') = (:k = 'winget_upgrade'))"""
            ),
            {"a": body.agent_id, "k": body.kind},
        )
    }
    unknown = [p for p in body.packages if p not in pending]
    if unknown:
        raise ApiError(
            422, "PACKAGE_NOT_PENDING",
            "These packages have no waiting update on this machine: " + ", ".join(unknown[:10]),
        )  # fmt: skip
    params = {"packages": body.packages, "dry_run": body.dry_run}
    job_id = (
        await conn.execute(
            text(
                """INSERT INTO jobs (org_id, agent_id, kind, params, requested_by, requested_by_email)
                   VALUES (:o, :a, :kind, CAST(:p AS jsonb), :u, :e) RETURNING id"""
            ),
            {"o": org.org_id, "a": body.agent_id, "kind": body.kind, "p": json.dumps(params), "u": org.user_id, "e": org.email},
        )
    ).scalar_one()
    await audit.record(
        conn, org.org_id, org.user_id, org.email, "job.request", str(job_id),
        {"hostname": m.hostname, "kind": body.kind, "packages": body.packages, "dry_run": body.dry_run},
    )  # fmt: skip
    if body.dry_run:
        await _approve(conn, org, job_id, auto=True)
    admins = await _admin_count(conn, org.org_id)
    return to_out(await get_job(conn, org.org_id, job_id), org.user_id, admins)


async def _approve(conn: AsyncConnection, org: OrgCtx, job_id: UUID, auto: bool = False) -> None:
    row = await get_job(conn, org.org_id, job_id, for_update=True)
    params = row.params if isinstance(row.params, dict) else json.loads(row.params)
    now = datetime.now(UTC)
    expires = now + timedelta(hours=get_settings().job_valid_hours)
    payload = signing.build_payload(row.id, row.agent_id, org.org_id, row.kind, params, now, expires)
    await conn.execute(
        text(
            """UPDATE jobs SET status = 'approved', approved_by = :u, approved_by_email = :e, approved_at = :t,
                      expires_at = :x, payload = :p, signature = :s WHERE id = :i"""
        ),
        {"u": org.user_id, "e": org.email, "t": now, "x": expires, "p": payload, "s": signing.sign(payload), "i": job_id},
    )
    if not auto:
        await audit.record(
            conn, org.org_id, org.user_id, org.email, "job.approve", str(job_id),
            {"hostname": row.hostname, "packages": params["packages"], "requested_by": row.requested_by_email},
        )  # fmt: skip


async def approve(conn: AsyncConnection, org: OrgCtx, job_id: UUID) -> JobOut:
    if not signing.configured():
        raise ApiError(503, "JOBS_NOT_CONFIGURED", "Update-now jobs are not switched on for this VRAS server")
    await expire_stale(conn, org.org_id)
    row = await get_job(conn, org.org_id, job_id, for_update=True)
    if row.status != "pending_approval":
        raise ApiError(409, "JOB_NOT_PENDING", f"This request is {row.status.replace('_', ' ')}, not waiting for approval")
    admins = await _admin_count(conn, org.org_id)
    if not _can_approve(row.status, row.requested_by, org.user_id, admins):
        raise ApiError(
            403, "SECOND_ADMIN_REQUIRED",
            "Another admin has to approve this request: the person who asked cannot approve their own.",
        )  # fmt: skip
    await _approve(conn, org, job_id)
    return to_out(await get_job(conn, org.org_id, job_id), org.user_id, admins)


async def reject(conn: AsyncConnection, org: OrgCtx, job_id: UUID) -> JobOut:
    await expire_stale(conn, org.org_id)
    row = await get_job(conn, org.org_id, job_id, for_update=True)
    if row.status != "pending_approval":
        raise ApiError(409, "JOB_NOT_PENDING", f"This request is {row.status.replace('_', ' ')}, not waiting for approval")
    await conn.execute(text("UPDATE jobs SET status = 'rejected', finished_at = now() WHERE id = :i"), {"i": job_id})
    await audit.record(conn, org.org_id, org.user_id, org.email, "job.reject", str(job_id), {"hostname": row.hostname})
    return to_out(await get_job(conn, org.org_id, job_id), org.user_id, await _admin_count(conn, org.org_id))


async def cancel(conn: AsyncConnection, org: OrgCtx, job_id: UUID) -> JobOut:
    await expire_stale(conn, org.org_id)
    row = await get_job(conn, org.org_id, job_id, for_update=True)
    if row.status not in ("pending_approval", "approved"):
        raise ApiError(
            409, "JOB_NOT_CANCELLABLE",
            "Only a request that has not started can be cancelled. A running update cannot be stopped from here.",
        )  # fmt: skip
    await conn.execute(text("UPDATE jobs SET status = 'cancelled', finished_at = now() WHERE id = :i"), {"i": job_id})
    await audit.record(conn, org.org_id, org.user_id, org.email, "job.cancel", str(job_id), {"hostname": row.hostname})
    return to_out(await get_job(conn, org.org_id, job_id), org.user_id, await _admin_count(conn, org.org_id))


# ---- the agent's side ----


async def claim(conn: AsyncConnection, agent_id: UUID, org_id: UUID, enabled: bool) -> dict | None:
    """Hand the agent its oldest approved, unexpired job and mark it running, in one atomic statement."""
    await conn.execute(text("UPDATE agents SET jobs_enabled = :e WHERE id = :a"), {"e": enabled, "a": agent_id})
    if not enabled:
        return None
    await expire_stale(conn, org_id)
    row = (
        await conn.execute(
            text(
                """UPDATE jobs SET status = 'running', started_at = now()
                   WHERE id = (SELECT id FROM jobs WHERE agent_id = :a AND status = 'approved' AND expires_at > now()
                               ORDER BY approved_at LIMIT 1 FOR UPDATE SKIP LOCKED)
                   RETURNING id, payload, signature"""
            ),
            {"a": agent_id},
        )
    ).first()
    return None if row is None else {"id": row.id, "payload": row.payload, "signature": row.signature}


async def record_result(conn: AsyncConnection, agent_id: UUID, org_id: UUID, job_id: UUID, body: JobResultIn) -> None:
    row = (
        await conn.execute(
            text("SELECT id, status, params FROM jobs WHERE id = :i AND agent_id = :a FOR UPDATE"),
            {"i": job_id, "a": agent_id},
        )
    ).first()
    if row is None:
        raise ApiError(404, "JOB_NOT_FOUND", "Job not found")
    if row.status != "running":
        raise ApiError(409, "JOB_NOT_RUNNING", "This job is not running, so a result cannot be recorded")
    result = {
        "summary": body.summary,
        "packages": [p.model_dump() for p in body.packages],
        "output": body.output[-OUTPUT_TAIL:],
        "reboot_required": body.reboot_required,
    }
    await conn.execute(
        text("UPDATE jobs SET status = :s, finished_at = now(), result = CAST(:r AS jsonb) WHERE id = :i"),
        {"s": body.status, "r": json.dumps(result), "i": job_id},
    )
    await audit.record(
        conn, org_id, None, "agent", "job.result", str(job_id), {"status": body.status, "summary": body.summary[:200]}
    )


async def prune(conn: AsyncConnection, keep_days: int) -> int:
    if keep_days <= 0:
        return 0
    r = await conn.execute(
        text("DELETE FROM jobs WHERE finished_at IS NOT NULL AND finished_at < now() - make_interval(days => :d)"),
        {"d": keep_days},
    )
    return r.rowcount or 0
