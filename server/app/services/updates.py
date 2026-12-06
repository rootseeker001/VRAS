"""Updates a machine's package manager says are waiting, and which open findings they would clear.

The agent only reads (`apt list --upgradable`, `dnf check-update`); this module stores what it saw and
joins it to the findings we already have. Rules, stated plainly:

  * "Clears" is claimed only when we KNOW: the finding has a distro fixed version (Debian/Ubuntu tracker
    data) and the version the update would install is at or above it. Anything weaker is "related":
    the update touches the same package, but we cannot prove it fixes that CVE (NVD's upstream version
    numbers and a vendor's package versions are different schemes and are never compared).
  * Whether a machine was checked at all is its own fact (machine_update_checks). No row means "this
    agent does not report updates", which is different from "nothing is pending".
"""

import hashlib
from collections import defaultdict
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.schemas.api import MachineUpdatesOut, PendingFinding, PendingUpdateOut, UpdatesIn
from app.services.groups import add_group_filter
from app.services.versions import dpkg_compare

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
MAX_CLEARS_SHOWN = 20  # CVE ids listed per update; the count is always exact


def digest(info: UpdatesIn) -> str:
    """Same list in, same digest out, so an unchanged list is not rewritten every hour."""
    rows = sorted(
        (u.name, u.arch or "", u.installed_version or "", u.available_version, u.security, u.repo or "") for u in info.items
    )
    h = hashlib.sha256(f"{info.manager}|{info.total}|{info.security_total}|{info.security_known}|{rows!r}".encode())
    return h.hexdigest()[:32]


async def save(conn: AsyncConnection, agent_id: UUID, org_id: UUID, info: UpdatesIn) -> None:
    # The same package can appear twice (two architectures with no arch given): keep the first.
    unique = {}
    for u in info.items:
        unique.setdefault((u.name, u.arch or ""), u)
    items = list(unique.values())
    total = max(info.total or 0, len(items))
    security_total = max(info.security_total or 0, sum(1 for u in items if u.security))
    new_digest = digest(info)
    old = (
        await conn.execute(text("SELECT digest FROM machine_update_checks WHERE agent_id = :a"), {"a": agent_id})
    ).scalar_one_or_none()
    await conn.execute(
        text(
            """INSERT INTO machine_update_checks (agent_id, org_id, manager, total, security_total, security_known, digest)
               VALUES (:a, :o, :m, :t, :s, :k, :d)
               ON CONFLICT (agent_id) DO UPDATE SET checked_at = now(), manager = EXCLUDED.manager,
                   total = EXCLUDED.total, security_total = EXCLUDED.security_total,
                   security_known = EXCLUDED.security_known, digest = EXCLUDED.digest"""
        ),
        {"a": agent_id, "o": org_id, "m": info.manager, "t": total, "s": security_total, "k": info.security_known, "d": new_digest},
    )
    if old == new_digest:
        return  # nothing changed since the last report: only checked_at moved
    await conn.execute(text("DELETE FROM pending_updates WHERE agent_id = :a"), {"a": agent_id})
    if items:
        await conn.execute(
            text(
                """INSERT INTO pending_updates (agent_id, org_id, name, arch, installed_version, available_version,
                                                is_security, repo)
                   VALUES (:a, :o, :n, :arch, :iv, :av, :sec, :repo)"""
            ),
            [
                {"a": agent_id, "o": org_id, "n": u.name, "arch": u.arch or "", "iv": u.installed_version,
                 "av": u.available_version, "sec": u.security, "repo": u.repo}
                for u in items
            ],
        )  # fmt: skip


async def findings_by_package(conn: AsyncConnection, org_id: UUID, agent_id: UUID | None = None, group_id: UUID | None = None) -> dict:
    """Open findings on packages that have an update waiting: {(agent_id, package name): [row, ...]}."""
    where, params = ["r.org_id = :org", "r.status = 'open'"], {"org": org_id}
    if agent_id is not None:
        where.append("r.agent_id = :agent")
        params["agent"] = agent_id
    add_group_filter(where, params, "r.agent_id", group_id)
    rows = await conn.execute(
        text(
            """SELECT r.agent_id, p.name, r.cve_id, r.severity_label, r.final_score, r.fixed_version, r.fix_source
               FROM risk_scores r
               JOIN installed_packages p ON p.id = r.package_id
               JOIN pending_updates u ON u.agent_id = r.agent_id AND u.name = p.name
               WHERE """
            + " AND ".join(where)
            + " ORDER BY r.final_score DESC, r.cve_id"
        ),
        params,
    )
    out: dict = defaultdict(list)
    for r in rows:
        out[(r.agent_id, r.name)].append(r)
    return out


def link(available_version: str, rows: list) -> tuple[list, int]:
    """(findings the update is known to clear, number of other open findings on the same package)."""
    clears, related = [], 0
    for r in rows:
        if r.fix_source == "distro" and r.fixed_version and dpkg_compare(available_version, r.fixed_version) >= 0:
            clears.append(r)
        else:
            related += 1
    return clears, related


def _out(u, rows: list) -> PendingUpdateOut:
    clears, related = link(u.available_version, rows)
    return PendingUpdateOut(
        name=u.name,
        arch=u.arch or None,
        installed_version=u.installed_version,
        available_version=u.available_version,
        security=u.is_security,
        repo=u.repo,
        clears=[PendingFinding(cve_id=c.cve_id, severity=c.severity_label, score=float(c.final_score)) for c in clears[:MAX_CLEARS_SHOWN]],
        related=related,
    )


def _sort_key(item: PendingUpdateOut):
    worst = max((SEVERITY_RANK.get(c.severity, 0) for c in item.clears), default=0)
    return (not item.security, -len(item.clears), -worst, item.name)


async def for_machine(conn: AsyncConnection, org_id: UUID, agent_id: UUID) -> MachineUpdatesOut | None:
    check = (
        await conn.execute(
            text("SELECT manager, checked_at, total, security_total, security_known FROM machine_update_checks WHERE agent_id = :a AND org_id = :o"),
            {"a": agent_id, "o": org_id},
        )
    ).first()
    if check is None:
        return None
    updates = (
        await conn.execute(
            text(
                """SELECT u.name, u.arch, u.available_version, u.is_security, u.repo,
                          COALESCE(u.installed_version, (SELECT p.version FROM installed_packages p
                                                         WHERE p.agent_id = u.agent_id AND p.name = u.name
                                                         ORDER BY p.id LIMIT 1)) AS installed_version
                   FROM pending_updates u WHERE u.agent_id = :a AND u.org_id = :o"""
            ),
            {"a": agent_id, "o": org_id},
        )
    ).all()
    linked = await findings_by_package(conn, org_id, agent_id)
    items = sorted((_out(u, linked.get((agent_id, u.name), [])) for u in updates), key=_sort_key)
    return MachineUpdatesOut(
        agent_id=agent_id,
        manager=check.manager,
        checked_at=check.checked_at,
        total=check.total,
        security_total=check.security_total,
        security_known=check.security_known,
        truncated=check.total > len(items),
        items=items,
    )
