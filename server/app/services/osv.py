"""Language-package scanning with OSV.dev (free, no key).

The agent already reports Python packages (pip). OSV.dev lists, for each advisory, exactly which versions of a package are
affected, so asking it "is requests 2.19.0 affected?" is far more precise than guessing from NVD product names.

How it works, in plain words:
  * Every (ecosystem, package, version) that some machine has is asked about ONCE and the answer is kept in osv_checks
    (a version with a row and no hits is "checked, clean"). Names are normalised (PyPI: lower case, runs of - _ . become -).
  * One request to OSV's batch endpoint answers up to BATCH_SIZE versions. For each advisory id that is new to us, one more
    request fetches the details (summary, severity, CVE aliases, fixed versions).
  * A request that fails is simply left for the next run: nothing is recorded, so nothing is wrongly shown as clean.
  * The daily job (python -m app.cli osv-sync) re-asks about every version, drops answers for versions no machine has any
    more, and re-fetches advisories not refreshed for VULN_REFRESH_DAYS days. An admin can also press "Check now" on the
    Packages page; that only asks about versions in the caller's own organization that were never checked.
  * Only public package names and versions leave the server, and only to the fixed host api.osv.dev, through the same
    protected sender the webhooks use (https only, public addresses only, pinned DNS, no redirects, short timeout).
"""

import asyncio
import json
import logging
import math
import re
from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.services import webhooks
from app.services.versions import compare_versions

log = logging.getLogger(__name__)

OSV_HOST = "https://api.osv.dev"
BATCH_SIZE = 500
MAX_PAGES = 5  # follow-up pages for one package that has an enormous number of advisories
MAX_FETCH_PER_RUN = 300  # advisory detail requests in one run
FETCH_PARALLEL = 5
VULN_REFRESH_DAYS = 14
MAX_CHECK_NOW = 300  # versions one "Check now" press may ask about
ECOSYSTEMS = ("PyPI", "npm", "Go", "Maven", "crates.io")  # PyPI and npm come from installed software, all five from project files
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")

_PYPI_SEP = re.compile(r"[-_.]+")


def normalize_name(ecosystem: str, name: str) -> str:
    """The form OSV and our tables use: PyPI names compare without case and with -, _ and . treated alike."""
    name = name.strip()
    return _PYPI_SEP.sub("-", name).lower() if ecosystem == "PyPI" else name


# ------------------------------------------------------------------ reading an advisory

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup(x: float) -> float:
    n = round(x * 100000)
    return n / 100000 if n % 10000 == 0 else (math.floor(n / 10000) + 1) / 10


def cvss3_score(vector: str) -> float | None:
    """Base score of a CVSS 3.0 / 3.1 vector, or None when it is not one (CVSS 4 and others are not handled)."""
    if not isinstance(vector, str) or not vector.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return None
    try:
        m = dict(part.split(":", 1) for part in vector.split("/")[1:])
        changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[m["PR"]]
        iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
        expl = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    return _roundup(min((1.08 if changed else 1.0) * (impact + expl), 10))


def label_for_score(score: float) -> str:
    return "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW" if score > 0 else "UNKNOWN"


def _severity_of(doc: dict) -> str:
    """GitHub advisories carry a label; others carry a CVSS vector. UNKNOWN when neither."""
    label = str((doc.get("database_specific") or {}).get("severity") or "").upper()
    label = {"MODERATE": "MEDIUM"}.get(label, label)
    if label in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        return label
    for entry in doc.get("severity") or []:
        if isinstance(entry, dict):
            score = cvss3_score(entry.get("score"))
            if score:
                return label_for_score(score)
    return "UNKNOWN"


def _ts(value) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def parse_vuln(doc: dict) -> dict | None:
    """The part of an OSV record VRAS keeps, or None when the record is withdrawn or unusable."""
    osv_id = doc.get("id")
    if not isinstance(osv_id, str) or not 3 <= len(osv_id) <= 80 or doc.get("withdrawn"):
        return None
    summary = doc.get("summary") or str(doc.get("details") or "").strip().split("\n", 1)[0]
    fixed: dict[str, list[str]] = {}
    for aff in doc.get("affected") or []:
        pkg = aff.get("package") or {}
        eco, name = pkg.get("ecosystem"), pkg.get("name")
        if eco not in ECOSYSTEMS or not isinstance(name, str):
            continue
        for rng in aff.get("ranges") or []:
            for event in rng.get("events") or []:
                version = event.get("fixed")
                if isinstance(version, str) and version and len(version) <= 128:
                    bucket = fixed.setdefault(normalize_name(eco, name), [])
                    if version not in bucket:
                        bucket.append(version)
    aliases = [a for a in (doc.get("aliases") or []) if isinstance(a, str) and len(a) <= 80][:20]
    return {
        "osv_id": osv_id,
        "summary": " ".join(str(summary).split())[:500],
        "severity": _severity_of(doc),
        "aliases": aliases,
        "fixed": fixed,
        "published_at": _ts(doc.get("published")),
        "modified_at": _ts(doc.get("modified")),
    }


def pick_fix(fixed_versions: list[str] | None, installed: str) -> str | None:
    """The lowest fixed version that is newer than the installed one (the smallest upgrade that clears the advisory)."""
    newer = [v for v in fixed_versions or [] if compare_versions(v, installed) > 0]
    if not newer:
        return None
    best = newer[0]
    for v in newer[1:]:
        if compare_versions(v, best) < 0:
            best = v
    return best


# ------------------------------------------------------------------ talking to OSV


async def _post(path: str, payload: dict, *, transport=None, resolver=None) -> dict | None:
    result = await webhooks.request_json(
        "POST", f"{OSV_HOST}{path}", payload, max_body=4_000_000, resolver=resolver, transport=transport
    )
    return _json(result, path)


async def _get(path: str, *, transport=None, resolver=None) -> dict | None:
    result = await webhooks.request_json("GET", f"{OSV_HOST}{path}", max_body=2_000_000, resolver=resolver, transport=transport)
    return _json(result, path)


def _json(result, path: str) -> dict | None:
    if result.error or result.status != 200:
        log.warning("OSV %s failed: %s", path.split("?")[0], result.error or f"HTTP {result.status}")
        return None
    try:
        data = json.loads(result.body)
    except ValueError:
        log.warning("OSV %s returned something that is not JSON", path.split("?")[0])
        return None
    return data if isinstance(data, dict) else None


async def query_batch(targets: list[tuple[str, str, str]], *, transport=None, resolver=None) -> list[list[str] | None]:
    """For each (ecosystem, name, version): the ids of advisories that affect it, or None when OSV could not answer."""
    answers: list[list[str] | None] = [None] * len(targets)
    for start in range(0, len(targets), BATCH_SIZE):
        chunk = targets[start : start + BATCH_SIZE]
        queries = [{"package": {"name": n, "ecosystem": e}, "version": v} for e, n, v in chunk]
        data = await _post("/v1/querybatch", {"queries": queries}, transport=transport, resolver=resolver)
        results = data.get("results") if data else None
        if not isinstance(results, list) or len(results) != len(chunk):
            continue
        for i, res in enumerate(results):
            res = res if isinstance(res, dict) else {}
            ids = [v["id"] for v in res.get("vulns") or [] if isinstance(v, dict) and isinstance(v.get("id"), str)]
            token, ok = res.get("next_page_token"), True
            pages = 1
            while token and pages < MAX_PAGES:  # a package with very many advisories comes in pages
                more = await _post(
                    "/v1/query",
                    {"package": queries[i]["package"], "version": queries[i]["version"], "page_token": token},
                    transport=transport,
                    resolver=resolver,
                )
                if more is None:
                    ok = False
                    break
                ids += [v["id"] for v in more.get("vulns") or [] if isinstance(v, dict) and isinstance(v.get("id"), str)]
                token, pages = more.get("next_page_token"), pages + 1
            if ok and not token:
                answers[start + i] = list(dict.fromkeys(ids))
    return answers


async def fetch_vulns(ids: list[str], *, transport=None, resolver=None) -> dict[str, dict]:
    """Details of advisories, by id. An id that could not be fetched or read is left out."""
    found: dict[str, dict] = {}
    gate = asyncio.Semaphore(FETCH_PARALLEL)

    async def one(osv_id: str) -> None:
        if not re.fullmatch(r"[A-Za-z0-9._:-]{3,80}", osv_id):
            return
        async with gate:
            doc = await _get(f"/v1/vulns/{osv_id}", transport=transport, resolver=resolver)
        parsed = parse_vuln(doc) if doc else None
        if parsed:
            found[osv_id] = parsed

    await asyncio.gather(*(one(i) for i in ids))
    return found


# ------------------------------------------------------------------ which versions to ask about

_IN_USE = """
    SELECT DISTINCT u.ecosystem, u.name, u.version FROM (
        SELECT CASE p.install_source WHEN 'pip' THEN 'PyPI' ELSE 'npm' END AS ecosystem,
               CASE WHEN p.install_source = 'pip' THEN lower(regexp_replace(btrim(p.name), '[-_.]+', '-', 'g'))
                    ELSE btrim(p.name) END AS name,
               p.version
        FROM installed_packages p JOIN agents a ON a.id = p.agent_id
        WHERE p.install_source IN ('pip', 'npm') AND a.is_active {org}
        UNION
        SELECT j.ecosystem, j.name, j.version
        FROM project_packages j JOIN agents a ON a.id = j.agent_id
        WHERE a.is_active {org}
    ) u
"""


def _clean_targets(rows) -> list[tuple[str, str, str]]:
    return [(r.ecosystem, r.name, r.version) for r in rows if 0 < len(r.name) <= 214 and 0 < len(r.version) <= 128]


async def unchecked_versions(conn: AsyncConnection, org_id: UUID | None, limit: int) -> list[tuple[str, str, str]]:
    """Versions that machines have and nobody has asked OSV about yet (of one organization, or of all)."""
    sql = f"""
        WITH used AS ({_IN_USE.format(org="AND a.org_id = :org" if org_id else "")})
        SELECT u.ecosystem, u.name, u.version FROM used u
        LEFT JOIN osv_checks c ON (c.ecosystem, c.name, c.version) = (u.ecosystem, u.name, u.version)
        WHERE c.checked_at IS NULL ORDER BY u.name, u.version LIMIT :lim"""
    params: dict = {"lim": limit}
    if org_id:
        params["org"] = org_id
    return _clean_targets((await conn.execute(text(sql), params)).fetchall())


async def versions_in_use(conn: AsyncConnection) -> list[tuple[str, str, str]]:
    return _clean_targets((await conn.execute(text(_IN_USE.format(org="") + " ORDER BY 1, 2, 3"))).fetchall())


# ------------------------------------------------------------------ doing the check


@dataclass
class CheckResult:
    asked: int = 0
    recorded: int = 0  # versions whose answer was stored
    skipped: int = 0  # versions left for the next run (OSV did not answer, or an advisory could not be read)
    with_advisories: int = 0
    advisories_fetched: int = 0
    notes: list[str] = field(default_factory=list)


async def _severity_from_aliases(conn: AsyncConnection, aliases: list[str]) -> str:
    cves = [a for a in aliases if a.startswith("CVE-")]
    if not cves:
        return "UNKNOWN"
    row = (
        await conn.execute(
            text(
                """SELECT severity FROM cves WHERE cve_id = ANY(:ids) AND severity IN ('LOW','MEDIUM','HIGH','CRITICAL')
                   ORDER BY cvss_v3_score DESC NULLS LAST LIMIT 1"""
            ),
            {"ids": cves},
        )
    ).first()
    return row.severity if row else "UNKNOWN"


async def _store_vuln(conn: AsyncConnection, v: dict) -> None:
    severity = v["severity"] if v["severity"] != "UNKNOWN" else await _severity_from_aliases(conn, v["aliases"])
    await conn.execute(
        text(
            """INSERT INTO osv_vulns (osv_id, summary, severity, aliases, fixed, published_at, modified_at, fetched_at)
               VALUES (:id, :summary, :sev, :aliases, CAST(:fixed AS jsonb), :pub, :mod, now())
               ON CONFLICT (osv_id) DO UPDATE SET summary = EXCLUDED.summary, severity = EXCLUDED.severity,
                   aliases = EXCLUDED.aliases, fixed = EXCLUDED.fixed, published_at = EXCLUDED.published_at,
                   modified_at = EXCLUDED.modified_at, fetched_at = now()"""
        ),
        {
            "id": v["osv_id"],
            "summary": v["summary"],
            "sev": severity,
            "aliases": v["aliases"],
            "fixed": json.dumps(v["fixed"]),
            "pub": v["published_at"],
            "mod": v["modified_at"],
        },
    )


async def check_versions(
    conn: AsyncConnection, targets: list[tuple[str, str, str]], *, transport=None, resolver=None
) -> CheckResult:
    """Ask OSV about these versions and store the answers (see the module note for what a failure leaves behind)."""
    result = CheckResult(asked=len(targets))
    if not targets:
        return result
    answers = await query_batch(targets, transport=transport, resolver=resolver)
    wanted = {i for ids in answers if ids for i in ids}
    known = {
        r.osv_id for r in (await conn.execute(text("SELECT osv_id FROM osv_vulns WHERE osv_id = ANY(:ids)"), {"ids": list(wanted)})).fetchall()
    } if wanted else set()
    new_ids = sorted(wanted - known)[:MAX_FETCH_PER_RUN]
    fetched = await fetch_vulns(new_ids, transport=transport, resolver=resolver) if new_ids else {}
    for v in fetched.values():
        await _store_vuln(conn, v)
    result.advisories_fetched = len(fetched)
    available = known | set(fetched)
    for (eco, name, version), ids in zip(targets, answers, strict=True):
        if ids is None or not set(ids) <= available:
            result.skipped += 1
            continue
        await conn.execute(
            text(
                """INSERT INTO osv_checks (ecosystem, name, version, checked_at) VALUES (:e, :n, :v, now())
                   ON CONFLICT (ecosystem, name, version) DO UPDATE SET checked_at = now()"""
            ),
            {"e": eco, "n": name, "v": version},
        )
        await conn.execute(
            text("DELETE FROM osv_hits WHERE ecosystem = :e AND name = :n AND version = :v"), {"e": eco, "n": name, "v": version}
        )
        for osv_id in ids:
            await conn.execute(
                text("INSERT INTO osv_hits (ecosystem, name, version, osv_id) VALUES (:e, :n, :v, :i) ON CONFLICT DO NOTHING"),
                {"e": eco, "n": name, "v": version, "i": osv_id},
            )
        result.recorded += 1
        result.with_advisories += 1 if ids else 0
    if result.skipped:
        result.notes.append(f"{result.skipped} version(s) could not be checked just now and will be tried again.")
    return result


async def refresh_old_vulns(conn: AsyncConnection, *, transport=None, resolver=None) -> int:
    """Re-read advisories (still in use) that were last fetched long ago: their severity or fixed versions may have changed."""
    rows = await conn.execute(
        text(
            """SELECT v.osv_id FROM osv_vulns v WHERE v.fetched_at < now() - make_interval(days => :d)
               AND EXISTS (SELECT 1 FROM osv_hits h WHERE h.osv_id = v.osv_id)
               ORDER BY v.fetched_at LIMIT :lim"""
        ),
        {"d": VULN_REFRESH_DAYS, "lim": MAX_FETCH_PER_RUN},
    )
    ids = [r.osv_id for r in rows]
    fetched = await fetch_vulns(ids, transport=transport, resolver=resolver) if ids else {}
    for v in fetched.values():
        await _store_vuln(conn, v)
    return len(fetched)


async def prune(conn: AsyncConnection) -> int:
    """Forget answers for versions no machine has any more, and advisories nothing points to."""
    gone = await conn.execute(
        text(
            f"""DELETE FROM osv_checks c WHERE NOT EXISTS (
                    SELECT 1 FROM ({_IN_USE.format(org="")}) u
                    WHERE (u.ecosystem, u.name, u.version) = (c.ecosystem, c.name, c.version))"""
        )
    )
    orphans = await conn.execute(text("DELETE FROM osv_vulns v WHERE NOT EXISTS (SELECT 1 FROM osv_hits h WHERE h.osv_id = v.osv_id)"))
    return (gone.rowcount or 0) + (orphans.rowcount or 0)
