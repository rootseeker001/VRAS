"""Turn a pile of findings into a short list of updates ("the Actions page").

One action = one package, in one installed version, on every machine that has it. Updating it
clears every finding in the group that has a known fixed version. The target is the HIGHEST fixed
version among those findings: updating only to the lowest would leave the others open.

Rules, stated plainly:
  * Distro fixed versions (Debian/Ubuntu tracker) and upstream fixed versions are different number
    schemes and are never compared with each other. If any finding in a group has a distro fix, the
    target is the highest distro fix; findings with only an upstream fix are counted as "remaining".
  * Findings with no known fixed version are never counted as cleared. A group where nothing has a
    fix goes in a separate "no fix released yet" list, because there is nothing to update to.
  * "Risk removed" is the share of the organization's total open score that the action clears.
    The score saturates at 100, so treat the percentage as a ranking aid, not a measurement.
"""

import hashlib
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date

from app.services.remediation import fix_command
from app.services.versions import compare_versions, distro_compare

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
TOP_N = 5  # "doing the first 5 actions removes X% of open risk"
MAX_MACHINES = 25  # machine names listed per action (the count is always exact)


@dataclass(frozen=True)
class FindingRow:
    agent_id: object
    hostname: str
    cve_id: str
    score: float
    severity: str
    fixed_version: str | None
    fix_source: str | None  # 'distro' | 'upstream' | None
    name: str  # binary package name
    source_package: str | None
    version: str
    source_version: str | None
    install_source: str
    os_type: str | None
    in_kev: bool
    kev_due: date | None
    ransomware: bool


def _newer(source: str, a: str, b: str, install_source: str = "dpkg") -> bool:
    """Is version a newer than b? (distro versions follow the package format: dpkg or rpm; upstream ones neither)."""
    return (distro_compare(install_source)(a, b) if source == "distro" else compare_versions(a, b)) > 0


def _group_key(r: FindingRow) -> tuple:
    return (
        r.install_source,
        (r.os_type or "").lower(),
        (r.source_package or r.name).lower(),
        r.source_version or r.version,
    )


def _binary_name(rows: list[FindingRow]) -> str:
    """The package to name in a command: the one called like the source, else the first by name."""
    source = (rows[0].source_package or rows[0].name).lower()
    names = sorted({r.name for r in rows})
    return next((n for n in names if n.lower() == source), names[0])


def _action(key: tuple, rows: list[FindingRow], total_score: float) -> dict:
    install_source, os_type, _, installed = key
    package = rows[0].source_package or rows[0].name

    distro_fixes = [r for r in rows if r.fix_source == "distro" and r.fixed_version]
    upstream_fixes = [r for r in rows if r.fix_source == "upstream" and r.fixed_version]
    fix_source = "distro" if distro_fixes else "upstream" if upstream_fixes else None
    pool = distro_fixes or upstream_fixes
    target = None
    for r in pool:
        if target is None or _newer(fix_source, r.fixed_version, target, install_source):
            target = r.fixed_version
    cleared = pool  # every finding whose fix is at or below the target
    cleared_ids = {id(r) for r in cleared}

    kev_rows = [r for r in (cleared if cleared else rows) if r.in_kev]
    dues = [r.kev_due for r in kev_rows if r.kev_due]
    machines = {}
    for r in rows:
        machines.setdefault(r.agent_id, r.hostname)
    machine_list = sorted(machines.items(), key=lambda kv: kv[1].lower())

    scored = sorted(
        {(r.cve_id, r.score) for r in (cleared or rows)}, key=lambda t: -t[1]
    )
    cleared_score = sum(r.score for r in cleared)
    worst = max(
        rows, key=lambda r: (SEVERITY_RANK.get(r.severity, 0), r.score)
    ).severity
    top = max((r.score for r in (cleared or rows)), default=0.0)
    return {
        "key": hashlib.sha1("|".join(map(str, key)).encode()).hexdigest()[:12],
        "package_name": package,
        "binary_name": _binary_name(rows),
        "installed_version": installed,
        "install_source": install_source,
        "os_type": os_type or None,
        "target_version": target,
        "fix_source": fix_source,
        "fix_command": fix_command(
            install_source,
            _binary_name(rows),
            target if fix_source == "upstream" else None,
            os_type,
        ),
        "machine_count": len(machines),
        "machines": [
            {"agent_id": a, "hostname": h} for a, h in machine_list[:MAX_MACHINES]
        ],
        "findings_cleared": len(cleared),
        "findings_remaining": len(rows) - len(cleared_ids),
        "worst_severity": worst,
        "top_score": round(top, 2),
        "kev_count": len({r.cve_id for r in kev_rows}),
        "kev_due": min(dues) if dues else None,
        "ransomware": any(r.ransomware for r in kev_rows),
        "risk_removed_pct": round(100 * cleared_score / total_score, 1)
        if total_score
        else 0.0,
        "cve_ids": [c for c, _ in scored[:5]],
        "_cleared_score": cleared_score,
    }


def _order(a: dict):
    # CISA deadlines first (earliest due), then the highest score, then the most machines
    return (
        a["kev_count"] == 0,
        a["kev_due"] or date.max,
        -a["top_score"],
        -a["machine_count"],
        a["package_name"].lower(),
    )


def build_actions(rows: Iterable[FindingRow], limit: int = 50) -> dict:
    rows = list(rows)
    total_score = sum(r.score for r in rows)
    groups: dict[tuple, list[FindingRow]] = defaultdict(list)
    for r in rows:
        groups[_group_key(r)].append(r)

    actions, no_fix = [], []
    for key, members in groups.items():
        a = _action(key, members, total_score)
        (actions if a["target_version"] else no_fix).append(a)
    actions.sort(key=_order)
    no_fix.sort(key=_order)

    top_pct = (
        round(100 * sum(a["_cleared_score"] for a in actions[:TOP_N]) / total_score, 1)
        if total_score
        else 0.0
    )
    for a in actions + no_fix:
        a.pop("_cleared_score")
    return {
        "actions": actions[:limit],
        "no_fix": no_fix[:limit],
        "open_findings": len(rows),
        "top_actions_pct": top_pct,
        "top_actions_count": min(TOP_N, len(actions)),
    }
