"""Update policies and rings (roadmap item 16): VRAS asks for updates on its own, ring by ring.

A policy says: for the machines in these groups (the rings, in order), ask for the waiting updates that match
(security only, or all), except these packages. Ring 1 is asked first. A machine in a later ring is only asked for a
given update once the previous ring has installed that exact version successfully, for long enough ("soak days") and
on enough of its machines ("success percentage"). Every request is an ordinary job (same signing, maintenance windows,
restart and retry rules); the policy only decides what to ask for and when. A policy that approves by itself only does
so for security updates, and when the organization has two or more admins a second admin has to confirm that.

Policies are evaluated when a machine asks for work (about every 5 minutes), at most once per EVALUATE_EVERY_MINUTES
per machine, so nothing extra has to run on the server's free plan.

Safety rules worth knowing:
  * An update version is offered to a machine by a policy at most once. A failed, refused or cancelled attempt is
    never repeated by the policy (a person can ask again), so a policy cannot loop on a broken update. An unapproved
    request that expired may be offered again after EXPIRED_COOLDOWN_DAYS.
  * A ring is only compared with the previous ring's machines that are active, opted in and recently seen.
  * If nobody in the previous ring has the update, there is nothing to learn from, so it is released.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.schemas.api import KB_NAME_RE, MAX_JOB_PACKAGES, PACKAGE_NAME_RE
from app.services import agent_jobs, audit, maintenance, signing

log = logging.getLogger("vras.policies")

EVALUATE_EVERY_MINUTES = 15
EXPIRED_COOLDOWN_DAYS = 7
EVIDENCE_DAYS = 60
MAX_POLICIES = 20
MAX_RINGS = 5
EXCLUDE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._\-]{0,99}\*?$")
INFLIGHT = ("pending_approval", "approved", "running")
DECLINED = ("rejected", "cancelled", "expired")


def policy_label(name: str) -> str:
    return f"policy: {name}"


# ---- pure decisions (unit tested without a database) ----


def excluded(name: str, patterns: list[str] | tuple[str, ...]) -> bool:
    """Exact names, or a prefix when the pattern ends in *. Case-insensitive; package names are case-sensitive on
    Linux but a policy that is too cautious is the safe mistake."""
    n = name.lower()
    for p in patterns:
        p = p.lower()
        if (p.endswith("*") and n.startswith(p[:-1])) or n == p:
            return True
    return False


def item_key(name: str, version: str) -> str:
    return f"{name}|{version}"


@dataclass
class Evidence:
    """What the previous ring did with one update version."""

    succeeded: int = 0
    failed: int = 0
    inflight: int = 0  # asked for, not finished
    unattempted: int = 0  # has the update waiting, nobody has asked for it yet
    last_success: datetime | None = None


@dataclass
class Gate:
    released: bool
    state: str  # released | waiting | soaking | paused
    detail: str = ""


def decide(ev: Evidence, soak_days: int, min_success_pct: int, now: datetime) -> Gate:
    if ev.inflight or ev.unattempted:
        return Gate(False, "waiting", "the previous ring has not finished with it yet")
    tried = ev.succeeded + ev.failed
    if tried == 0:
        return Gate(True, "released", "nobody in the previous ring has it")
    pct = 100 * ev.succeeded / tried
    if ev.succeeded == 0 or pct < min_success_pct:
        return Gate(False, "paused", f"{ev.succeeded} of {tried} succeeded in the previous ring (needs {min_success_pct}%)")
    if ev.last_success is not None and now < ev.last_success + timedelta(days=soak_days):
        return Gate(False, "soaking", f"waiting out {soak_days} day(s) after the last success")
    return Gate(True, "released", f"{ev.succeeded} of {tried} succeeded in the previous ring")


# ---- loading ----


@dataclass
class Ring:
    position: int
    group_id: UUID
    name: str
    agent_ids: list[UUID] = field(default_factory=list)  # machines in the group
    ready_ids: list[UUID] = field(default_factory=list)  # active, opted in and recently seen


async def load_rings(conn: AsyncConnection, org_id: UUID, policy_id: UUID) -> list[Ring]:
    rows = (
        await conn.execute(
            text(
                """SELECT r.position, r.group_id, g.name FROM update_policy_rings r
                   JOIN machine_groups g ON g.id = r.group_id AND g.org_id = r.org_id
                   WHERE r.policy_id = :p ORDER BY r.position"""
            ),
            {"p": policy_id},
        )
    ).all()
    rings = [Ring(r.position, r.group_id, r.name) for r in rows]
    if not rings:
        return rings
    members = (
        await conn.execute(
            text(
                """SELECT m.group_id, a.id, a.is_active, a.jobs_enabled,
                          (a.last_seen_at IS NOT NULL AND a.last_seen_at > now() - make_interval(hours => :h)) AS fresh
                   FROM machine_group_members m JOIN agents a ON a.id = m.agent_id AND a.org_id = m.org_id
                   WHERE m.group_id = ANY(:g) AND a.is_active"""
            ),
            {"g": [r.group_id for r in rings], "h": agent_jobs.MACHINE_FRESH_HOURS},
        )
    ).all()
    for ring in rings:
        for m in members:
            if m.group_id == ring.group_id:
                ring.agent_ids.append(m.id)
                if m.jobs_enabled and m.fresh:
                    ring.ready_ids.append(m.id)
    return rings


async def candidates(conn: AsyncConnection, agent_id: UUID, os_type: str, policy) -> list:
    """The waiting updates this policy covers on one machine: right kind for the OS, right scope, not excluded."""
    rows = (
        await conn.execute(
            text(
                """SELECT name, available_version, is_security FROM pending_updates
                   WHERE agent_id = :a AND (:sec = FALSE OR is_security)
                     AND (:os = 'linux' OR COALESCE(repo, '') <> 'winget')
                   ORDER BY is_security DESC, name"""
            ),
            {"a": agent_id, "sec": policy.scope == "security", "os": os_type},
        )
    ).all()
    pattern = KB_NAME_RE if os_type == "windows" else PACKAGE_NAME_RE
    return [r for r in rows if re.match(pattern, r.name) and not excluded(r.name, policy.exclude or [])]


async def evidence(conn: AsyncConnection, policy_id: UUID, ring: Ring, keys: set[str], os_type: str) -> dict[str, Evidence]:
    """What the machines of `ring` did with each update version in `keys` (all keys of one operating system)."""
    out = {k: Evidence() for k in keys}
    if not keys or not ring.ready_ids:
        return out
    pend = (
        await conn.execute(
            text(
                """SELECT agent_id, name, available_version FROM pending_updates
                   WHERE agent_id = ANY(:ids) AND (:os = 'linux' OR COALESCE(repo, '') <> 'winget')"""
            ),
            {"ids": ring.ready_ids, "os": os_type},
        )
    ).all()
    jobs = (
        await conn.execute(
            text(
                """SELECT j.agent_id, j.status, j.finished_at, j.items FROM jobs j
                   WHERE j.policy_id = :p AND j.agent_id = ANY(:ids)
                     AND j.created_at > now() - make_interval(days => :d)
                     AND NOT EXISTS (SELECT 1 FROM jobs c WHERE c.retry_of = j.id)"""
            ),
            {"p": policy_id, "ids": ring.ready_ids, "d": EVIDENCE_DAYS},
        )
    ).all()
    covered: dict[tuple[UUID, str], object] = {}
    for j in jobs:
        for k in j.items or []:
            if k in keys:
                prev = covered.get((j.agent_id, k))
                # the newest outcome matters; inflight beats finished (a retry or a second attempt is on its way)
                if prev is None or j.status in INFLIGHT or (prev.status not in INFLIGHT and (j.finished_at or datetime.min.replace(tzinfo=UTC)) > (prev.finished_at or datetime.min.replace(tzinfo=UTC))):
                    covered[(j.agent_id, k)] = j
    for (_agent, k), j in covered.items():
        ev = out[k]
        if j.status == "succeeded":
            ev.succeeded += 1
            if ev.last_success is None or (j.finished_at and j.finished_at > ev.last_success):
                ev.last_success = j.finished_at
        elif j.status == "failed":
            ev.failed += 1
        elif j.status in INFLIGHT:
            ev.inflight += 1
    for p in pend:
        k = item_key(p.name, p.available_version)
        if k in keys and (p.agent_id, k) not in covered:
            out[k].unattempted += 1
    return out


async def _offered(conn: AsyncConnection, agent_id: UUID, policy_id: UUID) -> set[str]:
    """Update versions this policy has already asked this machine for (so it never asks twice)."""
    rows = (
        await conn.execute(
            text(
                """SELECT items FROM jobs WHERE agent_id = :a AND policy_id = :p
                   AND NOT (status = 'expired' AND finished_at < now() - make_interval(days => :c))"""
            ),
            {"a": agent_id, "p": policy_id, "c": EXPIRED_COOLDOWN_DAYS},
        )
    ).all()
    return {k for r in rows for k in (r.items or [])}


# ---- evaluation ----


async def applicable(conn: AsyncConnection, org_id: UUID, agent_id: UUID) -> list:
    """Active policies that have this machine in one of their rings, with the machine's (earliest) ring position."""
    return (
        await conn.execute(
            text(
                """SELECT p.id, p.name, p.scope, p.auto_approve, p.auto_approve_confirmed_by, p.reboot, p.max_attempts,
                          p.exclude, p.soak_days, p.min_success_pct, min(r.position) AS position
                   FROM update_policies p
                   JOIN update_policy_rings r ON r.policy_id = p.id
                   JOIN machine_group_members m ON m.group_id = r.group_id AND m.agent_id = :a
                   WHERE p.org_id = :o AND p.is_active
                   GROUP BY p.id ORDER BY p.created_at, p.id"""
            ),
            {"o": org_id, "a": agent_id},
        )
    ).all()


async def evaluate_machine(conn: AsyncConnection, org_id: UUID, agent_id: UUID, force: bool = False) -> UUID | None:
    """Create (and, for an auto-approving policy, approve) at most one job for this machine. Returns its id."""
    if not signing.configured():
        return None
    m = (
        await conn.execute(
            text(
                """UPDATE agents SET policy_checked_at = now()
                   WHERE id = :a AND org_id = :o AND is_active AND jobs_enabled
                     AND (CAST(:f AS boolean) OR policy_checked_at IS NULL
                          OR policy_checked_at < now() - make_interval(mins => :m))
                   RETURNING id, hostname, os_type, job_level, reboot_enabled"""
            ),
            {"a": agent_id, "o": org_id, "f": force, "m": EVALUATE_EVERY_MINUTES},
        )
    ).first()
    if m is None or m.os_type not in ("linux", "windows"):
        return None
    policies = await applicable(conn, org_id, agent_id)
    if not policies:
        return None
    await conn.execute(text("SELECT 1 FROM organizations WHERE id = :o FOR UPDATE"), {"o": org_id})
    await agent_jobs.expire_stale(conn, org_id)
    busy = (
        await conn.execute(
            text(
                """SELECT 1 FROM jobs WHERE agent_id = :a AND status IN ('pending_approval','approved','running')
                   AND COALESCE(params->>'dry_run', 'false') <> 'true'"""
            ),
            {"a": agent_id},
        )
    ).first()
    if busy is not None:
        return None
    waiting = (
        await conn.execute(text("SELECT count(*) FROM jobs WHERE org_id = :o AND status = 'pending_approval'"), {"o": org_id})
    ).scalar_one()
    if waiting >= agent_jobs.MAX_PENDING_PER_ORG:
        return None
    windows = (await maintenance.for_machines(conn, org_id, [agent_id])).get(agent_id, [])
    if windows and m.job_level < agent_jobs.LEVEL_WINDOWS:
        return None  # an older agent cannot wait for a window; a person can still choose to run it now
    now = datetime.now(UTC)
    for p in policies:
        cands = await candidates(conn, agent_id, m.os_type, p)
        if not cands:
            continue
        already = await _offered(conn, agent_id, p.id)
        cands = [c for c in cands if item_key(c.name, c.available_version) not in already]
        if not cands:
            continue
        rings = await load_rings(conn, org_id, p.id)
        idx = next((i for i, r in enumerate(rings) if r.position == p.position), 0)
        if idx > 0:
            keys = {item_key(c.name, c.available_version) for c in cands}
            ev = await evidence(conn, p.id, rings[idx - 1], keys, m.os_type)
            cands = [c for c in cands if decide(ev[item_key(c.name, c.available_version)], p.soak_days, p.min_success_pct, now).released]
        if not cands:
            continue
        cands = cands[:MAX_JOB_PACKAGES]
        return await _create(conn, org_id, m, p, rings[idx].position if rings else None, cands)
    return None


async def _create(conn: AsyncConnection, org_id: UUID, m, p, ring: int | None, cands: list) -> UUID:
    kind = "upgrade_packages" if m.os_type == "linux" else "install_windows_updates"
    names = [c.name for c in cands]
    reboot = "if_needed" if p.reboot and m.reboot_enabled else "never"
    params: dict = {"packages": names, "dry_run": False}
    if reboot == "if_needed":
        params["reboot"] = "if_needed"
    import json

    job_id = (
        await conn.execute(
            text(
                """INSERT INTO jobs (org_id, agent_id, kind, params, requested_by, requested_by_email, reboot,
                                     max_attempts, policy_id, ring, items)
                   VALUES (:o, :a, :kind, CAST(:p AS jsonb), NULL, :e, :rb, :ma, :pid, :ring, :items) RETURNING id"""
            ),
            {
                "o": org_id, "a": m.id, "kind": kind, "p": json.dumps(params), "e": policy_label(p.name), "rb": reboot,
                "ma": p.max_attempts, "pid": p.id, "ring": ring,
                "items": [item_key(c.name, c.available_version) for c in cands],
            },
        )
    ).scalar_one()  # fmt: skip
    auto = bool(p.auto_approve and p.auto_approve_confirmed_by and p.scope == "security")
    await audit.record(
        conn, org_id, None, policy_label(p.name), "job.request", str(job_id),
        {"hostname": m.hostname, "kind": kind, "packages": names, "dry_run": False, "reboot": reboot,
         "max_attempts": p.max_attempts, "policy": p.name, "ring": ring, "auto_approve": auto},
    )  # fmt: skip
    if auto:
        await agent_jobs._issue(conn, org_id, job_id, None, policy_label(p.name))
        await audit.record(
            conn, org_id, None, policy_label(p.name), "job.approve", str(job_id),
            {"hostname": m.hostname, "packages": names, "requested_by": policy_label(p.name),
             "auto_approved_by_policy": p.name, "policy_confirmed_by": p.auto_approve_confirmed_by},
        )  # fmt: skip
    return job_id


async def run_for_machine(conn: AsyncConnection, org_id: UUID, agent_id: UUID) -> None:
    """Called when a machine asks for work. A problem here must never stop the machine from getting its job."""
    try:
        async with conn.begin_nested():
            await evaluate_machine(conn, org_id, agent_id)
    except Exception:  # noqa: BLE001
        log.exception("policy evaluation failed for machine %s", agent_id)


# ---- status for the dashboard ----


async def status(conn: AsyncConnection, org_id: UUID, policy) -> dict:
    """Per ring: machines, updates still to ask for, how many are open or held, and what the policy's requests did."""
    rings = await load_rings(conn, org_id, policy.id)
    now = datetime.now(UTC)
    out_rings: list[dict] = []
    held: list[dict] = []
    counts = {
        (r.position, r.status_group): r.n
        for r in await conn.execute(
            text(
                """SELECT j.ring AS position,
                          CASE WHEN j.status = 'succeeded' THEN 'ok' WHEN j.status = 'failed' THEN 'bad'
                               WHEN j.status IN ('pending_approval','approved','running') THEN 'live' ELSE 'other' END AS status_group,
                          count(*) AS n
                   FROM jobs j WHERE j.policy_id = :p AND j.created_at > now() - interval '30 days'
                     AND NOT EXISTS (SELECT 1 FROM jobs c WHERE c.retry_of = j.id)
                   GROUP BY 1, 2"""
            ),
            {"p": policy.id},
        )
    }
    for i, ring in enumerate(rings):
        machines = (
            await conn.execute(
                text("SELECT id, os_type FROM agents WHERE id = ANY(:ids)"), {"ids": ring.ready_ids or [UUID(int=0)]}
            )
        ).all()
        per_key: dict[str, tuple[str, str, str]] = {}  # key -> (os, name, version)
        for m in machines:
            already = await _offered(conn, m.id, policy.id)
            for c in await candidates(conn, m.id, m.os_type, policy):
                k = item_key(c.name, c.available_version)
                if k not in already:
                    per_key[k] = (m.os_type, c.name, c.available_version)
        gates: dict[str, Gate] = {}
        if i == 0:
            gates = {k: Gate(True, "released") for k in per_key}
        else:
            for os_type in {v[0] for v in per_key.values()}:
                keys = {k for k, v in per_key.items() if v[0] == os_type}
                ev = await evidence(conn, policy.id, rings[i - 1], keys, os_type)
                for k in keys:
                    gates[k] = decide(ev[k], policy.soak_days, policy.min_success_pct, now)
        opened = sum(1 for g in gates.values() if g.released)
        for k, g in gates.items():
            if not g.released and len(held) < 15:
                _os, name, version = per_key[k]
                held.append({"ring": ring.position, "name": name, "version": version, "state": g.state, "detail": g.detail})
        out_rings.append(
            {
                "position": ring.position, "group_name": ring.name, "machines": len(ring.agent_ids),
                "ready": len(ring.ready_ids), "updates_waiting": len(gates), "open": opened,
                "held": len(gates) - opened, "succeeded": counts.get((ring.position, "ok"), 0),
                "failed": counts.get((ring.position, "bad"), 0), "in_progress": counts.get((ring.position, "live"), 0),
            }
        )  # fmt: skip
    return {"rings": out_rings, "held": held, "jobs_configured": signing.configured()}
