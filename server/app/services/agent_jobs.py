"""Update-now jobs: request, approve, hand to the agent, record what happened.

Rules, stated plainly:
  * Only an admin asks, approves, rejects or cancels. A job can only name items that are on the machine's waiting
    list (packages, KB numbers or winget ids), at most MAX_JOB_PACKAGES of them, and only for a Linux or Windows
    machine whose owner opted in, with a kind that fits the machine's operating system.
  * A real (not preview) job waits for approval. When the organization has two or more admins, someone other than the
    requester must approve it; with a single admin that admin approves their own request (the dashboard asks twice).
  * A preview (dry_run) changes nothing on the machine, so it is approved at once. It is still signed and audited.
  * The signature is made at approval, over the exact stored text, and the agent re-checks everything it can. (It is
    deliberately not made when the machine collects the job: then anyone able to write to the database could get a
    job signed without an approval.)
  * Maintenance windows (item 15): a machine with an applicable window only receives a real job while a window is open.
    The signed job stays valid until the end of the next window, so the machine can be told about it any time before.
    A preview never waits, and an admin may choose "run now" for one request (recorded in the audit log).
  * A job may ask for a restart afterwards (only if the machine's owner allowed restarts), and may be retried
    automatically, up to max_attempts, when the machine says the failure looks temporary.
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
from app.services import audit, maintenance, masking, signing

MAX_PENDING_PER_ORG = 50
# Which operating system each kind of job is for.
KIND_OS = {
    "upgrade_packages": "linux", "install_windows_updates": "windows", "winget_upgrade": "windows",
    "brew_upgrade": "macos", "install_apple_updates": "macos",
}  # fmt: skip
# Which entries of a machine's waiting-updates list each kind may name (the repo column the agent reported).
MAC_REPO = {"brew_upgrade": "brew", "install_apple_updates": "softwareupdate"}
SCRIPT_KIND = "run_script"  # item 18
SOFTWARE_KINDS = ("install_software", "remove_software")  # item 17: any supported OS; the catalog decides the package name
OUTPUT_TAIL = 4000
STUCK_RUNNING_HOURS = 3  # the agent's own limit is 30 minutes; beyond this it has surely died
STOP_WAITING_MINUTES = 45  # after this long 'running' an admin may stop waiting (the agent's own limit per item is 30 minutes)
STOP_WAITING_MINUTES_WINDOWS_UPDATES = 75  # agent 0.14.6 allows a Windows update 55 minutes
MACHINE_FRESH_HOURS = 48
RETRY_DELAY_MINUTES = 30
LEVEL_WINDOWS = 2  # agent 0.8.0: understands long-lived signed jobs, restarts and retries
LEVEL_SOFTWARE = 3  # agent 0.9.0: installs and removes catalog software
LEVEL_SCRIPTS = 4  # agent 0.10.0: runs saved scripts
LEVEL_MAC = 5  # agent 0.12.0: Mac update-now (Homebrew and Apple Software Update)

_COLUMNS = """j.id, j.agent_id, a.hostname, j.kind, j.params, j.status, j.requested_by, j.requested_by_email,
              j.approved_by_email, j.created_at, j.approved_at, j.started_at, j.finished_at, j.expires_at, j.result,
              j.reboot, j.ignore_window, j.attempt, j.max_attempts, j.not_before, j.org_id, j.ring,
              j.batch_id, j.catalog_item, j.script_name, up.name AS policy_name"""
_FROM = "FROM jobs j JOIN agents a ON a.id = j.agent_id LEFT JOIN update_policies up ON up.id = j.policy_id"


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


def _stop_waiting_minutes(kind: str) -> int:
    return STOP_WAITING_MINUTES_WINDOWS_UPDATES if kind == "install_windows_updates" else STOP_WAITING_MINUTES


def _can_stop_waiting(r) -> bool:
    return r.status == "running" and r.started_at is not None and datetime.now(UTC) - r.started_at > timedelta(minutes=_stop_waiting_minutes(r.kind))


def to_out(r, viewer: UUID | None, admins: int, window: "maintenance.State | None" = None) -> JobOut:
    params = r.params if isinstance(r.params, dict) else json.loads(r.params)
    result = r.result if r.result is None or isinstance(r.result, dict) else json.loads(r.result)
    if result is not None:
        # The server writes summary-only results itself (a stuck job, Stop waiting); the page expects every part to be there.
        result = {"summary": "", "packages": [], "output": "", "reboot_required": None, **result}
    waiting = bool(window and window.restricted and not window.open_now and r.status == "approved")
    return JobOut(
        id=r.id, agent_id=r.agent_id, hostname=r.hostname, kind=r.kind, packages=params.get("packages", []),
        dry_run=bool(params.get("dry_run")), status=r.status, requested_by_email=r.requested_by_email,
        approved_by_email=r.approved_by_email, created_at=r.created_at, approved_at=r.approved_at,
        started_at=r.started_at, finished_at=r.finished_at, expires_at=r.expires_at,
        can_approve=_can_approve(r.status, r.requested_by, viewer, admins), result=result,
        reboot=r.reboot, ignore_window=r.ignore_window, attempt=r.attempt, max_attempts=r.max_attempts,
        not_before=r.not_before, waiting_for_window=waiting, window_opens_at=window.opens_at if waiting else None,
        policy_name=r.policy_name, ring=r.ring, batch_id=r.batch_id, catalog_item=r.catalog_item,
        script_name=r.script_name, can_stop_waiting=_can_stop_waiting(r),
    )  # fmt: skip


def _bound_by_window(r) -> bool:
    """Does this job wait for a maintenance window at all? Previews and 'run now' requests never do."""
    params = r.params if isinstance(r.params, dict) else json.loads(r.params)
    return not r.ignore_window and not params.get("dry_run")


async def _with_windows(conn: AsyncConnection, org_id: UUID, rows: list) -> dict[UUID, "maintenance.State"]:
    waiting = [r for r in rows if r.status == "approved" and _bound_by_window(r)]
    if not waiting:
        return {}
    by_machine = await maintenance.for_machines(conn, org_id, list({r.agent_id for r in waiting}))
    now = datetime.now(UTC)
    return {a: maintenance.state(ws, now) for a, ws in by_machine.items()}


async def list_jobs(conn: AsyncConnection, org: OrgCtx, agent_id: UUID | None, limit: int = 100) -> list[JobOut]:
    await expire_stale(conn, org.org_id)
    admins = await _admin_count(conn, org.org_id)
    where, params = "j.org_id = :o", {"o": org.org_id, "n": limit}
    if agent_id is not None:
        where += " AND j.agent_id = :a"
        params["a"] = agent_id
    rows = (
        await conn.execute(text(f"SELECT {_COLUMNS} {_FROM} WHERE {where} ORDER BY j.created_at DESC LIMIT :n"), params)
    ).all()
    states = await _with_windows(conn, org.org_id, rows)
    return [to_out(r, org.user_id, admins, states.get(r.agent_id) if _bound_by_window(r) else None) for r in rows]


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
    """One update-now request for one machine (the waiting items are checked against the machine's own list)."""
    return await create_job(
        conn, org, agent_id=body.agent_id, kind=body.kind, packages=body.packages, dry_run=body.dry_run,
        reboot=body.reboot, ignore_window=body.ignore_window, max_attempts=body.max_attempts,
    )  # fmt: skip


async def create_job(
    conn: AsyncConnection, org: OrgCtx, *, agent_id: UUID, kind: str, packages: list[str], dry_run: bool,
    reboot: str = "never", ignore_window: bool = False, max_attempts: int = 1, batch_id: UUID | None = None,
    catalog_item: str | None = None, params: dict | None = None, script_name: str | None = None,
) -> JobOut:
    """The one place a job is made. Software kinds (item 17) take their package names from the catalog, which the
    caller has already resolved, so they skip the "must be on the waiting list" check."""
    software = kind in SOFTWARE_KINDS
    script = kind == SCRIPT_KIND
    if not signing.configured():
        raise ApiError(503, "JOBS_NOT_CONFIGURED", "Update-now jobs are not switched on for this VRAS server")
    # Serialise requests of one organization so the limits below cannot be raced past.
    await conn.execute(text("SELECT 1 FROM organizations WHERE id = :o FOR UPDATE"), {"o": org.org_id})
    await expire_stale(conn, org.org_id)
    m = (
        await conn.execute(
            text(
                """SELECT id, hostname, os_type, is_active, jobs_enabled, job_level, reboot_enabled, scripts_enabled,
                          (last_seen_at IS NOT NULL AND last_seen_at > now() - make_interval(hours => :h)) AS fresh
                   FROM agents WHERE id = :a AND org_id = :o"""
            ),
            {"a": agent_id, "o": org.org_id, "h": MACHINE_FRESH_HOURS},
        )
    ).first()
    if m is None:
        raise ApiError(404, "MACHINE_NOT_FOUND", "Machine not found")
    if not m.is_active:
        raise ApiError(409, "MACHINE_INACTIVE", "This machine is no longer active")
    if m.os_type not in ("linux", "windows", "macos"):
        raise ApiError(409, "JOBS_UNSUPPORTED_OS", "Update now is available for Linux, Windows and Mac machines")
    if m.os_type == "macos" and (software or script):
        raise ApiError(409, "JOBS_UNSUPPORTED_OS", "Installing software and running scripts are not available for Macs yet")
    if not (software or script) and KIND_OS[kind] != m.os_type:
        raise ApiError(409, "JOBS_WRONG_KIND", f"That kind of request is for {KIND_OS[kind].title()} machines, not this one")
    if m.os_type == "macos" and m.job_level < LEVEL_MAC:
        raise ApiError(
            409, "AGENT_TOO_OLD",
            "Updating a Mac needs agent 0.12.0 or newer on this machine. Update the agent first.",
        )  # fmt: skip
    if script and m.job_level < LEVEL_SCRIPTS:
        raise ApiError(
            409, "AGENT_TOO_OLD",
            "Running scripts needs agent 0.10.0 or newer on this machine. Update the agent first.",
        )  # fmt: skip
    if script and not m.scripts_enabled:
        how = "Run 'vras-agent.exe allow-jobs --allow-scripts' (or install.ps1 -AllowJobs -AllowScripts)" if m.os_type == "windows" else "Run 'sudo vras-agent allow-jobs --allow-scripts'"
        raise ApiError(409, "SCRIPTS_NOT_ENABLED", f"This machine's owner has not allowed script runs. {how} on it.")
    if software and m.job_level < LEVEL_SOFTWARE:
        raise ApiError(
            409, "AGENT_TOO_OLD",
            "Installing and removing software needs agent 0.9.0 or newer on this machine. Update the agent first.",
        )  # fmt: skip
    if not m.jobs_enabled:
        how = "Run 'vras-agent.exe allow-jobs' (or install.ps1 -AllowJobs) as administrator" if m.os_type == "windows" else "Run 'sudo vras-agent allow-jobs' (on a Mac: 'sudo /usr/local/bin/vras-agent allow-jobs')"
        raise ApiError(409, "JOBS_NOT_ENABLED", f"This machine's owner has not allowed remote updates. {how} on it.")
    if not m.fresh:
        raise ApiError(409, "MACHINE_STALE", "This machine has not reported for two days; it may be off")
    reboot = "never" if (dry_run or script) else reboot  # a script never restarts the machine through VRAS  # a preview never restarts anything
    if reboot == "if_needed" and not m.reboot_enabled:
        how = "'vras-agent.exe allow-jobs --allow-reboot' (or install.ps1 -AllowJobs -AllowReboot)" if m.os_type == "windows" else "'sudo vras-agent allow-jobs --allow-reboot' (on a Mac: 'sudo /usr/local/bin/vras-agent allow-jobs --allow-reboot')"
        raise ApiError(409, "REBOOT_NOT_ENABLED", f"This machine's owner has not allowed restarts. Run {how} on it (agent 0.8.0 or newer).")
    ignore_window = ignore_window and not dry_run
    attempts = 1 if (dry_run or script) else max_attempts  # a script is never run twice by itself
    now = datetime.now(UTC)
    windows = (await maintenance.for_machines(conn, org.org_id, [agent_id])).get(agent_id, [])
    if windows and not dry_run and not ignore_window and m.job_level < LEVEL_WINDOWS:
        raise ApiError(
            409, "AGENT_TOO_OLD",
            "A maintenance window applies to this machine, but its agent is older than 0.8.0 and cannot wait for one. "
            "Update the agent, or choose to run now outside the window.",
        )  # fmt: skip
    waiting = (
        await conn.execute(
            text("SELECT count(*) FROM jobs WHERE org_id = :o AND status = 'pending_approval'"), {"o": org.org_id}
        )
    ).scalar_one()
    if waiting >= MAX_PENDING_PER_ORG:
        raise ApiError(409, "TOO_MANY_PENDING", f"{MAX_PENDING_PER_ORG} requests are already waiting for approval")
    # A preview changes nothing, so it never blocks a real request, and a real request never blocks a preview. Only a
    # real request blocks the next real one, and a preview blocks only another preview.
    active = (
        await conn.execute(
            text(
                """SELECT status FROM jobs WHERE agent_id = :a AND status IN ('pending_approval','approved','running')
                   AND (COALESCE(params->>'dry_run', 'false') = 'true') = :p LIMIT 1"""
            ),
            {"a": agent_id, "p": dry_run},
        )
    ).first()
    if active is not None:
        raise ApiError(409, "JOB_ACTIVE", "This machine already has a request in progress. Wait for it or cancel it.")
    if not (software or script):
        # Windows reports two kinds of waiting items in one list (Windows Update entries and winget apps), and a Mac
        # two as well (Apple Software Update labels and Homebrew packages); each kind may only name its own.
        pending = {
            r.name
            for r in await conn.execute(
                text(
                    """SELECT name FROM pending_updates WHERE agent_id = :a
                       AND CASE WHEN :k = 'upgrade_packages' THEN TRUE
                                WHEN :mac <> '' THEN COALESCE(repo, '') = :mac
                                ELSE (COALESCE(repo, '') = 'winget') = (:k = 'winget_upgrade') END"""
                ),
                {"a": agent_id, "k": kind, "mac": MAC_REPO.get(kind, "")},
            )
        }
        unknown = [p for p in packages if p not in pending]
        if unknown:
            raise ApiError(
                422, "PACKAGE_NOT_PENDING",
                "These packages have no waiting update on this machine: " + ", ".join(unknown[:10]),
            )  # fmt: skip
    params: dict = dict(params) if params is not None else {"packages": packages, "dry_run": dry_run}
    if reboot == "if_needed":
        params["reboot"] = "if_needed"  # only present when asked for, so agents before 0.8.0 refuse it instead of ignoring it
    job_id = (
        await conn.execute(
            text(
                """INSERT INTO jobs (org_id, agent_id, kind, params, requested_by, requested_by_email, reboot,
                                     ignore_window, max_attempts, batch_id, catalog_item, script_name)
                   VALUES (:o, :a, :kind, CAST(:p AS jsonb), :u, :e, :rb, :iw, :ma, :b, :ci, :sn) RETURNING id"""
            ),
            {
                "o": org.org_id, "a": agent_id, "kind": kind, "p": json.dumps(params), "u": org.user_id,
                "e": org.email, "rb": reboot, "iw": ignore_window, "ma": attempts, "b": batch_id, "ci": catalog_item, "sn": script_name,
            },
        )
    ).scalar_one()  # fmt: skip
    await audit.record(
        conn, org.org_id, org.user_id, org.email, "job.request", str(job_id),
        {
            "hostname": m.hostname, "kind": kind, "packages": packages, "dry_run": dry_run,
            **({"catalog_item": catalog_item, "batch_id": str(batch_id) if batch_id else None} if software else {}),
            **(
                {
                    "script": script_name, "sha256": params.get("sha256") if params else None,
                    "batch_id": str(batch_id) if batch_id else None,
                }
                if script else {}
            ),
            "reboot": reboot, "run_outside_window": ignore_window and bool(windows), "max_attempts": attempts,
        },
    )  # fmt: skip
    if dry_run:
        await _issue(conn, org.org_id, job_id, org.user_id, org.email)
    admins = await _admin_count(conn, org.org_id)
    bound = not dry_run and not ignore_window
    return to_out(await get_job(conn, org.org_id, job_id), org.user_id, admins, maintenance.state(windows, now) if bound else None)


async def _issue(
    conn: AsyncConnection, org_id: UUID, job_id: UUID, approver: UUID | None, approver_email: str | None,
    not_before: datetime | None = None,
) -> None:
    """Approve and sign. The signed job is valid until the end of the next maintenance window that applies to the
    machine (so it can be picked up at any time before it), or for job_valid_hours when no window applies."""
    row = await get_job(conn, org_id, job_id, for_update=True)
    params = row.params if isinstance(row.params, dict) else json.loads(row.params)
    now = datetime.now(UTC)
    expires = now + timedelta(hours=get_settings().job_valid_hours)
    if _bound_by_window(row):
        windows = (await maintenance.for_machines(conn, org_id, [row.agent_id])).get(row.agent_id, [])
        slot = maintenance.next_slot(windows, max(now, not_before or now)) if windows else None
        if slot is not None:
            expires = slot[1]
    payload = signing.build_payload(row.id, row.agent_id, org_id, row.kind, params, now, expires)
    await conn.execute(
        text(
            """UPDATE jobs SET status = 'approved', approved_by = :u, approved_by_email = :e, approved_at = :t,
                      expires_at = :x, payload = :p, signature = :s, not_before = :nb WHERE id = :i"""
        ),
        {"u": approver, "e": approver_email, "t": now, "x": expires, "p": payload, "s": signing.sign(payload), "nb": not_before, "i": job_id},
    )


async def _approve(conn: AsyncConnection, org: OrgCtx, job_id: UUID) -> None:
    await _issue(conn, org.org_id, job_id, org.user_id, org.email)
    row = await get_job(conn, org.org_id, job_id)
    params = row.params if isinstance(row.params, dict) else json.loads(row.params)
    await audit.record(
        conn, org.org_id, org.user_id, org.email, "job.approve", str(job_id),
        {
            "hostname": row.hostname, "packages": params.get("packages", []), "requested_by": row.requested_by_email,
            **({"script": row.script_name, "sha256": params.get("sha256")} if row.kind == SCRIPT_KIND else {}),
        },
    )  # fmt: skip


async def _one(conn: AsyncConnection, org: OrgCtx, job_id: UUID, admins: int) -> JobOut:
    row = await get_job(conn, org.org_id, job_id)
    states = await _with_windows(conn, org.org_id, [row])
    return to_out(row, org.user_id, admins, states.get(row.agent_id) if _bound_by_window(row) else None)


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
    return await _one(conn, org, job_id, admins)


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
    if _can_stop_waiting(row):
        # The machine took longer than its own limit and has not reported: stop waiting so it is free for a new request.
        # If it is somehow still working, its late report is refused (JOB_NOT_RUNNING) and nothing else changes.
        summary = (
            f"{org.email} stopped waiting after {_stop_waiting_minutes(row.kind)} minutes: the machine did not report back. "
            "It may have stopped or lost its connection; check the machine before trying again."
        )
        await conn.execute(
            text("UPDATE jobs SET status = 'failed', finished_at = now(), result = CAST(:r AS jsonb) WHERE id = :i"),
            {"i": job_id, "r": json.dumps({"summary": summary})},
        )
        await audit.record(conn, org.org_id, org.user_id, org.email, "job.stop_waiting", str(job_id), {"hostname": row.hostname})
        return to_out(await get_job(conn, org.org_id, job_id), org.user_id, await _admin_count(conn, org.org_id))
    if row.status not in ("pending_approval", "approved"):
        raise ApiError(
            409, "JOB_NOT_CANCELLABLE",
            f"Only a request that has not started can be cancelled. A running update cannot be stopped from here; "
            f"if the machine has not reported after {_stop_waiting_minutes(row.kind)} minutes you can stop waiting for it.",
        )  # fmt: skip
    await conn.execute(text("UPDATE jobs SET status = 'cancelled', finished_at = now() WHERE id = :i"), {"i": job_id})
    await audit.record(conn, org.org_id, org.user_id, org.email, "job.cancel", str(job_id), {"hostname": row.hostname})
    return to_out(await get_job(conn, org.org_id, job_id), org.user_id, await _admin_count(conn, org.org_id))


# ---- the agent's side ----


async def claim(
    conn: AsyncConnection, agent_id: UUID, org_id: UUID, enabled: bool, job_level: int = 1, reboot_enabled: bool = False,
    scripts_enabled: bool = False,
) -> dict | None:
    """Hand the agent its oldest approved, unexpired job and mark it running. A job that is bound by a maintenance
    window is only handed over while one is open; the machine simply asks again in five minutes."""
    await conn.execute(
        text("UPDATE agents SET jobs_enabled = :e, job_level = :l, reboot_enabled = :r, scripts_enabled = :s WHERE id = :a"),
        {"e": enabled, "l": job_level, "r": reboot_enabled and enabled, "s": scripts_enabled and enabled, "a": agent_id},
    )
    if not enabled:
        return None
    await expire_stale(conn, org_id)
    from app.services import policies  # imported here: policies uses this module too

    await policies.run_for_machine(conn, org_id, agent_id)  # item 16: an update policy may ask for something now
    candidates = (
        await conn.execute(
            text(
                """SELECT id, payload, signature, params, ignore_window FROM jobs
                   WHERE agent_id = :a AND status = 'approved' AND expires_at > now()
                     AND (not_before IS NULL OR not_before <= now())
                   ORDER BY approved_at LIMIT 10 FOR UPDATE SKIP LOCKED"""
            ),
            {"a": agent_id},
        )
    ).all()
    if not candidates:
        return None
    windows = (await maintenance.for_machines(conn, org_id, [agent_id])).get(agent_id, [])
    window_open = maintenance.state(windows, datetime.now(UTC)).open_now
    # The oldest job the machine may take now: one held by a closed window is passed over (a preview waiting behind
    # it is not stuck), and is handed over once the window opens.
    row = next((c for c in candidates if window_open or not _bound_by_window(c)), None)
    if row is None:
        return None
    await conn.execute(text("UPDATE jobs SET status = 'running', started_at = now() WHERE id = :i"), {"i": row.id})
    return {"id": row.id, "payload": row.payload, "signature": row.signature}


async def record_result(conn: AsyncConnection, agent_id: UUID, org_id: UUID, job_id: UUID, body: JobResultIn) -> None:
    row = (
        await conn.execute(
            text(
                """SELECT id, status, params, kind, attempt, max_attempts, reboot, ignore_window,
                          requested_by, requested_by_email, approved_by, approved_by_email
                   FROM jobs WHERE id = :i AND agent_id = :a FOR UPDATE"""
            ),
            {"i": job_id, "a": agent_id},
        )
    ).first()
    if row is None:
        raise ApiError(404, "JOB_NOT_FOUND", "Job not found")
    if row.status != "running":
        raise ApiError(409, "JOB_NOT_RUNNING", "This job is not running, so a result cannot be recorded")
    params = row.params if isinstance(row.params, dict) else json.loads(row.params)
    retry = (
        body.status == "failed" and body.retryable and row.attempt < row.max_attempts
        and not params.get("dry_run") and row.kind != SCRIPT_KIND
    )  # fmt: skip
    summary = masking.mask_secrets(body.summary) if row.kind == SCRIPT_KIND else body.summary
    retry_at = datetime.now(UTC) + timedelta(minutes=RETRY_DELAY_MINUTES)
    if retry:
        summary = (summary + f" Trying again automatically (attempt {row.attempt + 1} of {row.max_attempts}).")[:500]
    result = {
        "summary": summary,
        "packages": [p.model_dump() for p in body.packages],
        "output": (masking.mask_secrets(body.output) if row.kind == SCRIPT_KIND else body.output)[-OUTPUT_TAIL:],
        "reboot_required": body.reboot_required,
    }
    await conn.execute(
        text("UPDATE jobs SET status = :s, finished_at = now(), result = CAST(:r AS jsonb) WHERE id = :i"),
        {"s": body.status, "r": json.dumps(result), "i": job_id},
    )
    await audit.record(
        conn, org_id, None, "agent", "job.result", str(job_id), {"status": body.status, "summary": summary[:200]}
    )
    if retry:
        await _schedule_retry(conn, org_id, row, params, retry_at)


async def _schedule_retry(conn: AsyncConnection, org_id: UUID, row, params: dict, not_before: datetime) -> None:
    """A temporary failure is tried again later, as a new job that carries the original approval. It is signed and
    bound by the maintenance window like any other, and the machine is free again because the old job has finished."""
    new_id = (
        await conn.execute(
            text(
                """INSERT INTO jobs (org_id, agent_id, kind, params, status, requested_by, requested_by_email, reboot,
                                     ignore_window, max_attempts, attempt, retry_of, approved_at, policy_id, ring, items,
                                     batch_id, catalog_item)
                   SELECT org_id, agent_id, kind, params, 'approved', requested_by, requested_by_email, reboot,
                          ignore_window, max_attempts, attempt + 1, id, now(), policy_id, ring, items, batch_id, catalog_item
                   FROM jobs WHERE id = :i RETURNING id"""
            ),
            {"i": row.id},
        )
    ).scalar_one()
    await _issue(conn, org_id, new_id, row.approved_by, row.approved_by_email, not_before)
    await audit.record(
        conn, org_id, None, "agent", "job.retry", str(new_id),
        {"retry_of": str(row.id), "attempt": row.attempt + 1, "of": row.max_attempts, "packages": params.get("packages", [])},
    )  # fmt: skip


async def prune(conn: AsyncConnection, keep_days: int) -> int:
    if keep_days <= 0:
        return 0
    r = await conn.execute(
        text("DELETE FROM jobs WHERE finished_at IS NOT NULL AND finished_at < now() - make_interval(days => :d)"),
        {"d": keep_days},
    )
    return r.rowcount or 0
