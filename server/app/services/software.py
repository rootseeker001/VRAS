"""Software deployment (item 17): install and remove programs from a catalog the admins keep.

Rules, stated plainly:
  * Only a program in the organization's catalog can be installed or removed. The catalog holds the exact package name
    for each package manager, so a request never carries a name somebody typed on the spot.
  * One request is one program on one machine, or on every active machine of a group. Each machine gets its own job
    (its own preview, approval, signature, maintenance window and result). Machines that cannot take the request are
    reported back with the reason and the others go ahead.
  * Everything the existing job channel already guarantees applies: opt-in per machine, two-admin approval, signing,
    expiry, one live job per machine, audit.
  * The agent does the safety checks that need the machine itself (is it already installed, would the removal take
    anything else with it); this side only chooses the right package name for the machine.
"""

from uuid import UUID, uuid4

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.deps import OrgCtx
from app.errors import ApiError
from app.schemas.api import DeployIn, DeployOut, DeploySkipped, JobOut, MAX_CATALOG_ITEMS, MAX_DEPLOY_MACHINES
from app.services import agent_jobs, osfamily

__all__ = ["MAX_CATALOG_ITEMS", "MAX_DEPLOY_MACHINES", "choose_package", "deploy", "approve_batch", "targets"]


def choose_package(os_type: str, manager: str | None, os_version: str | None, item) -> tuple[str | None, str | None]:
    """The package name to use on this machine, or (None, reason) when the catalog has none for it."""
    if os_type == "windows":
        if item.winget_id:
            return item.winget_id, None
        return None, "This program has no winget id in the catalog, so it cannot go to Windows machines."
    if os_type != "linux":
        return None, "Only Linux and Windows machines are supported in this version."
    if manager is None:
        fams = osfamily.families(os_type, os_version)
        manager = "apt" if "debian_based" in fams else "dnf" if "redhat" in fams else None
    if manager == "apt":
        if item.apt_name:
            return item.apt_name, None
        return None, "This program has no apt package name in the catalog, so it cannot go to Debian-type machines."
    if manager in ("dnf", "yum"):
        if item.dnf_name:
            return item.dnf_name, None
        return None, "This program has no dnf package name in the catalog, so it cannot go to Red Hat-type machines."
    return None, "VRAS does not know which package manager this machine uses yet (it has not reported updates)."


async def targets(conn: AsyncConnection, org: OrgCtx, agent_ids: list[UUID], group_id: UUID | None) -> list:
    """The machines a request is about: the ones chosen, or every active machine of a group."""
    if group_id is not None:
        found = (await conn.execute(text("SELECT 1 FROM machine_groups WHERE id = :g AND org_id = :o"), {"g": group_id, "o": org.org_id})).first()
        if found is None:
            raise ApiError(404, "GROUP_NOT_FOUND", "Group not found")
        rows = await conn.execute(
            text(
                """SELECT a.id, a.hostname, a.os_type, a.os_version, u.manager
                   FROM machine_group_members m JOIN agents a ON a.id = m.agent_id
                   LEFT JOIN machine_update_checks u ON u.agent_id = a.id
                   WHERE m.group_id = :g AND a.org_id = :o AND a.is_active ORDER BY lower(a.hostname), a.id"""
            ),
            {"g": group_id, "o": org.org_id},
        )
        out = rows.all()
        if not out:
            raise ApiError(409, "GROUP_EMPTY", "That group has no active machines")
        if len(out) > MAX_DEPLOY_MACHINES:
            raise ApiError(409, "GROUP_TOO_BIG", f"A request can cover at most {MAX_DEPLOY_MACHINES} machines; split the group")
        return out
    rows = await conn.execute(
        text(
            """SELECT a.id, a.hostname, a.os_type, a.os_version, u.manager
               FROM agents a LEFT JOIN machine_update_checks u ON u.agent_id = a.id
               WHERE a.org_id = :o AND a.id = ANY(CAST(:ids AS uuid[]))"""
        ),
        {"o": org.org_id, "ids": [str(i) for i in agent_ids]},
    )
    found = {r.id: r for r in rows}
    if any(i not in found for i in agent_ids):
        raise ApiError(404, "MACHINE_NOT_FOUND", "One of the machines was not found")
    return [found[i] for i in agent_ids]


async def deploy(conn: AsyncConnection, org: OrgCtx, body: DeployIn) -> DeployOut:
    item = (
        await conn.execute(
            text("SELECT id, name, apt_name, dnf_name, winget_id FROM software_catalog WHERE id = :i AND org_id = :o"),
            {"i": body.catalog_id, "o": org.org_id},
        )
    ).first()
    if item is None:
        raise ApiError(404, "CATALOG_ITEM_NOT_FOUND", "That program is not in the catalog")
    chosen = await targets(conn, org, body.agent_ids, body.group_id)
    kind = "install_software" if body.action == "install" else "remove_software"
    batch_id = uuid4() if len(chosen) > 1 else None
    created: list[JobOut] = []
    skipped: list[DeploySkipped] = []
    for t in chosen:
        package, why = choose_package(t.os_type, t.manager, t.os_version, item)
        if package is None:
            skipped.append(DeploySkipped(agent_id=t.id, hostname=t.hostname, code="NO_PACKAGE_FOR_MACHINE", reason=why or ""))
            continue
        try:
            async with conn.begin_nested():
                created.append(
                    await agent_jobs.create_job(
                        conn, org, agent_id=t.id, kind=kind, packages=[package], dry_run=body.dry_run, reboot=body.reboot,
                        ignore_window=body.ignore_window, max_attempts=body.max_attempts, batch_id=batch_id, catalog_item=item.name,
                    )
                )
        except ApiError as exc:
            if exc.code in ("JOBS_NOT_CONFIGURED",):
                raise
            skipped.append(DeploySkipped(agent_id=t.id, hostname=t.hostname, code=exc.code, reason=exc.detail))
    if not created:
        batch_id = None
    return DeployOut(batch_id=batch_id if created else None, created=created, skipped=skipped)


async def approve_batch(conn: AsyncConnection, org: OrgCtx, batch_id: UUID) -> tuple[int, int]:
    """Approve every request of a batch that this admin may approve. Returns (approved, left alone)."""
    await agent_jobs.expire_stale(conn, org.org_id)
    rows = (
        await conn.execute(
            text("SELECT id FROM jobs WHERE org_id = :o AND batch_id = :b ORDER BY created_at, id"),
            {"o": org.org_id, "b": batch_id},
        )
    ).all()
    if not rows:
        raise ApiError(404, "BATCH_NOT_FOUND", "No requests were found for that batch")
    approved = skipped = 0
    for r in rows:
        try:
            async with conn.begin_nested():
                await agent_jobs.approve(conn, org, r.id)
            approved += 1
        except ApiError as exc:
            if exc.code == "JOBS_NOT_CONFIGURED":
                raise
            skipped += 1
    return approved, skipped
