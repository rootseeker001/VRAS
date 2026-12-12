"""The Packages page (language packages checked against OSV.dev) and the CycloneDX software bill of materials (SBOM).

Packages page: pip and npm packages installed on the machines, plus (opt-in, agent 0.13.0) the libraries named in the
dependency files of project folders the machine owner chose (Python, npm, Go, Maven, Rust). Kept apart from Risks, Overview, alerts and
Actions on purpose, so that a long list of library advisories never drowns the operating-system updates that matter most.

SBOM: every package of the chosen machine, group or organization as a CycloneDX 1.5 document with package URLs (purls),
plus the known vulnerabilities as a VEX-style "vulnerabilities" list:
  * for pip / npm packages the advisories OSV.dev reported (the same ones the Packages page shows);
  * for everything else the findings VRAS has open (NVD / distro data), because that is what the Risks page shows.
SPDX is not offered: CycloneDX is accepted by the same tools (Dependency-Track, Grype, Trivy, most customer questionnaires).
"""

import re
import uuid
from datetime import UTC, datetime
from urllib.parse import quote
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.errors import ApiError
from app.services import osv
from app.services.groups import add_group_filter, require_group
from app.services.hardware import display_os

APP_VERSION = "1.0.0"  # the API's own version (also in main.py); named in the SBOM as the tool that made it
SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
MAX_MACHINES_LISTED = 10
MAX_FOLDERS_LISTED = 5
ORIGINS = ("all", "installed", "project")
MAX_PAGE = 200
STATUSES = ("vulnerable", "clean", "unchecked", "all")
OSV_URL = "https://osv.dev/vulnerability/"


# ------------------------------------------------------------------ scope


async def _scope(conn: AsyncConnection, org_id: UUID, agent_id: UUID | None, group_id: UUID | None) -> tuple[list[str], dict]:
    """WHERE parts (on alias a = agents) for one machine, one group or the whole organization."""
    where = ["a.org_id = :org", "a.is_active"]
    params: dict = {"org": org_id}
    if group_id is not None:
        await require_group(conn, org_id, group_id)
        add_group_filter(where, params, "a.id", group_id)
    if agent_id is not None:
        found = (await conn.execute(text("SELECT 1 FROM agents WHERE id = :a AND org_id = :o"), {"a": agent_id, "o": org_id})).first()
        if found is None:
            raise ApiError(404, "MACHINE_NOT_FOUND", "Machine not found")
        where.append("a.id = :agent")
        params["agent"] = agent_id
    return where, params


# ------------------------------------------------------------------ the Packages page


async def list_packages(
    conn: AsyncConnection,
    org_id: UUID,
    *,
    agent_id: UUID | None = None,
    group_id: UUID | None = None,
    status: str = "vulnerable",
    origin: str = "all",
    ecosystem: str | None = None,
    search: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict:
    where, params = await _scope(conn, org_id, agent_id, group_id)
    installed = []
    if origin in ("all", "installed"):
        installed = (
            await conn.execute(
                text(
                    """SELECT p.install_source, p.name, p.version, a.id AS agent_id, COALESCE(a.display_name, a.hostname) AS hostname
                       FROM installed_packages p JOIN agents a ON a.id = p.agent_id
                       WHERE p.install_source IN ('pip', 'npm') AND """
                    + " AND ".join(where)
                ),
                params,
            )
        ).all()
    from_projects = []
    if origin in ("all", "project"):
        from_projects = (
            await conn.execute(
                text(
                    """SELECT j.ecosystem, j.name, j.version, j.folders, a.id AS agent_id, COALESCE(a.display_name, a.hostname) AS hostname
                       FROM project_packages j JOIN agents a ON a.id = j.agent_id WHERE """
                    + " AND ".join(where)
                ),
                params,
            )
        ).all()
    scans = (
        await conn.execute(
            text(
                """SELECT count(*) AS machines, count(*) FILTER (WHERE s.truncated) AS cut
                   FROM project_scans s JOIN agents a ON a.id = s.agent_id WHERE """
                + " AND ".join(where)
            ),
            params,
        )
    ).one()
    groups: dict[tuple[str, str, str], dict] = {}
    for r in installed:
        eco = "PyPI" if r.install_source == "pip" else "npm"
        key = (eco, osv.normalize_name(eco, r.name), r.version)
        g = groups.setdefault(key, {"name": r.name.strip(), "machines": {}, "origins": set(), "projects": []})
        g["machines"][r.agent_id] = r.hostname
        g["origins"].add("installed")
    for r in from_projects:
        key = (r.ecosystem, osv.normalize_name(r.ecosystem, r.name), r.version)
        g = groups.setdefault(key, {"name": r.name.strip(), "machines": {}, "origins": set(), "projects": []})
        g["machines"][r.agent_id] = r.hostname
        g["origins"].add("project")
        for folder in r.folders or [""]:
            g["projects"].append({"agent_id": r.agent_id, "hostname": r.hostname, "folder": folder})

    advisories: dict[tuple[str, str, str], list[dict]] = {}
    checked: dict[tuple[str, str, str], datetime] = {}
    if groups:
        found = await conn.execute(
            text(
                """SELECT c.ecosystem, c.name, c.version, c.checked_at, v.osv_id, v.summary, v.severity, v.aliases, v.fixed
                   FROM osv_checks c
                   LEFT JOIN osv_hits h ON (h.ecosystem, h.name, h.version) = (c.ecosystem, c.name, c.version)
                   LEFT JOIN osv_vulns v ON v.osv_id = h.osv_id
                   WHERE (c.ecosystem, c.name, c.version) IN (
                       SELECT x.e, x.n, x.v FROM unnest(CAST(:e AS text[]), CAST(:n AS text[]), CAST(:v AS text[])) AS x(e, n, v))"""
            ),
            {"e": [k[0] for k in groups], "n": [k[1] for k in groups], "v": [k[2] for k in groups]},
        )
        all_aliases: set[str] = set()
        raw = found.all()
        for r in raw:
            all_aliases.update(a for a in (r.aliases or []) if a.startswith("CVE-"))
        exploited = await _exploited(conn, all_aliases)
        for r in raw:
            key = (r.ecosystem, r.name, r.version)
            checked[key] = r.checked_at
            if r.osv_id is None:
                continue
            fix = osv.pick_fix((r.fixed or {}).get(r.name), r.version)
            advisories.setdefault(key, []).append(
                {
                    "id": r.osv_id,
                    "summary": r.summary,
                    "severity": r.severity,
                    "aliases": [a for a in r.aliases if a != r.osv_id],
                    "fixed_version": fix,
                    "known_exploited": any(a in exploited for a in r.aliases),
                    "url": OSV_URL + r.osv_id,
                }
            )
        for key, listed in advisories.items():
            advisories[key] = [{**a, "aliases": a["aliases"][:8]} for a in _merge_duplicates(listed)]

    items = []
    for key, g in groups.items():
        advs = sorted(
            advisories.get(key, []), key=lambda a: (-SEV_RANK[a["severity"]], not a["known_exploited"], a["id"])
        )
        fixes = [a["fixed_version"] for a in advs]
        fix_all = None
        if advs and all(fixes):
            fix_all = fixes[0]
            for f in fixes[1:]:
                if osv.compare_versions(f, fix_all) > 0:
                    fix_all = f
        machines = sorted(g["machines"].items(), key=lambda m: m[1].lower())
        items.append(
            {
                "ecosystem": key[0],
                "origins": sorted(g["origins"]),
                "projects": sorted(g["projects"], key=lambda p: (p["hostname"].lower(), p["folder"]))[:MAX_FOLDERS_LISTED],
                "name": g["name"],
                "version": key[2],
                "checked": key in checked,
                "machine_count": len(machines),
                "machines": [{"agent_id": mid, "hostname": host} for mid, host in machines[:MAX_MACHINES_LISTED]],
                "advisories": advs,
                "top_severity": advs[0]["severity"] if advs else None,
                "known_exploited": any(a["known_exploited"] for a in advs),
                "fix_version": fix_all,
            }
        )

    summary = {
        "packages": len(items),
        "checked": sum(1 for i in items if i["checked"]),
        "unchecked": sum(1 for i in items if not i["checked"]),
        "vulnerable": sum(1 for i in items if i["advisories"]),
        "advisories": len({a["id"] for i in items for a in i["advisories"]}),
        "exploited": sum(1 for i in items if i["known_exploited"]),
        "machines_affected": len({mid for k, g in groups.items() if advisories.get(k) for mid in g["machines"]}),
        "by_severity": {s: sum(1 for i in items if i["top_severity"] == s) for s in SEV_RANK if s != "UNKNOWN"}
        | {"UNKNOWN": sum(1 for i in items if i["top_severity"] == "UNKNOWN")},
        "last_checked_at": max(checked.values(), default=None),
        "project_machines": scans.machines,
        "project_truncated": scans.cut,
    }

    if status == "vulnerable":
        items = [i for i in items if i["advisories"]]
    elif status == "clean":
        items = [i for i in items if i["checked"] and not i["advisories"]]
    elif status == "unchecked":
        items = [i for i in items if not i["checked"]]
    if ecosystem:
        items = [i for i in items if i["ecosystem"] == ecosystem]
    for term in (search or "").lower().split()[:5]:
        items = [i for i in items if term in i["name"].lower() or term in i["version"].lower() or any(term in p["folder"].lower() for p in i["projects"]) or any(term in a["id"].lower() or any(term in al.lower() for al in a["aliases"]) for a in i["advisories"])]
    items.sort(
        key=lambda i: (
            -SEV_RANK.get(i["top_severity"] or "", -1),
            not i["known_exploited"],
            -i["machine_count"],
            i["name"].lower(),
            i["version"],
        )
    )
    return {"summary": summary, "total": len(items), "items": items[offset : offset + limit]}


async def _exploited(conn: AsyncConnection, cves: set[str]) -> set[str]:
    if not cves:
        return set()
    rows = await conn.execute(text("SELECT cve_id FROM kev_catalog WHERE cve_id = ANY(:ids)"), {"ids": sorted(cves)})
    return {r.cve_id for r in rows}


def _merge_duplicates(advs: list[dict]) -> list[dict]:
    """The same vulnerability is often listed under several ids (a GitHub GHSA, a PYSEC and the CVE, each naming the others
    as aliases). Count and show it once: advisories that share an id or alias become one entry, led by the most severe."""
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for a in advs:
        for token in {a["id"], *a["aliases"]}:
            parent[find(token)] = find(a["id"])
    groups: dict[str, list[dict]] = {}
    for a in advs:
        groups.setdefault(find(a["id"]), []).append(a)
    merged = []
    for members in groups.values():
        members.sort(key=lambda a: (-SEV_RANK[a["severity"]], not a["known_exploited"], a["id"]))
        rep = dict(members[0])
        tokens = {t for m in members for t in (m["id"], *m["aliases"])} - {rep["id"]}
        rep["aliases"] = sorted(tokens, key=lambda t: (not t.startswith("CVE-"), t))
        best = None
        for m in members:
            f = m["fixed_version"]
            if f and (best is None or osv.compare_versions(f, best) > 0):
                best = f
        rep["fixed_version"] = best
        rep["known_exploited"] = any(m["known_exploited"] for m in members)
        merged.append(rep)
    return merged


async def check_now(conn: AsyncConnection, org_id: UUID, *, transport=None, resolver=None) -> dict:
    """Ask OSV about this organization's versions that were never checked (at most MAX_CHECK_NOW at a time)."""
    todo = await osv.unchecked_versions(conn, org_id, osv.MAX_CHECK_NOW + 1)
    more = len(todo) > osv.MAX_CHECK_NOW
    result = await osv.check_versions(conn, todo[: osv.MAX_CHECK_NOW], transport=transport, resolver=resolver)
    return {
        "asked": result.asked,
        "recorded": result.recorded,
        "skipped": result.skipped,
        "advisories_found": result.advisories_fetched,
        "more_to_check": more,
        "notes": result.notes,
    }


# ------------------------------------------------------------------ package URLs


def distro_namespace(install_source: str, os_version: str | None) -> str:
    v = (os_version or "").lower()
    if install_source == "dpkg":
        return next((n for n in ("ubuntu", "kali", "raspbian", "debian") if n in v), "debian")
    pairs = (("alma", "almalinux"), ("rocky", "rocky"), ("fedora", "fedora"), ("centos", "centos"), ("amazon", "amazon"), ("suse", "opensuse"))
    return next((n for k, n in pairs if k in v), "redhat")


def _enc(part: str) -> str:
    return quote(part, safe="")


def purl_for_ecosystem(ecosystem: str, name: str, version: str) -> str | None:
    """A package URL for a library of one of the OSV ecosystems (names as OSV spells them)."""
    name = name.strip()
    if ecosystem == "PyPI":
        return f"pkg:pypi/{_enc(osv.normalize_name('PyPI', name))}@{_enc(version)}"
    if ecosystem == "npm":
        if name.startswith("@") and "/" in name:
            scope, _, rest = name.partition("/")
            return f"pkg:npm/{_enc(scope)}/{_enc(rest)}@{_enc(version)}"
        return f"pkg:npm/{_enc(name)}@{_enc(version)}"
    if ecosystem == "Go":  # namespace is the path before the last slash; go.sum versions were stored without the v
        namespace, _, last = name.rpartition("/")
        v = version if version.startswith("v") else f"v{version}"
        path = "/".join(_enc(part) for part in namespace.split("/")) + "/" if namespace else ""
        return f"pkg:golang/{path}{_enc(last)}@{_enc(v)}"
    if ecosystem == "Maven" and ":" in name:
        group, _, artifact = name.partition(":")
        return f"pkg:maven/{_enc(group)}/{_enc(artifact)}@{_enc(version)}"
    if ecosystem == "crates.io":
        return f"pkg:cargo/{_enc(name)}@{_enc(version)}"
    return None


def purl_for(install_source: str, name: str, version: str, os_version: str | None = None) -> str | None:
    """A package URL (https://github.com/package-url/purl-spec) for packages that have one, else None."""
    if install_source == "pip":
        return purl_for_ecosystem("PyPI", name, version)
    if install_source == "npm":
        return purl_for_ecosystem("npm", name, version)
    if install_source in ("dpkg", "rpm"):
        kind = "deb" if install_source == "dpkg" else "rpm"
        return f"pkg:{kind}/{distro_namespace(install_source, os_version)}/{_enc(name.strip())}@{_enc(version)}"
    return None


# ------------------------------------------------------------------ SBOM

_LIBRARY_SOURCES = {"pip", "npm", "dpkg", "rpm"}


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")[:40] or "all"


def _os_version(label: str, build: str | None, signed_up_as: str | None) -> str | None:
    """A version for an operating-system entry: the build the machine reports, else the number in its name."""
    if build and build.strip():
        return build.strip()[:60]
    for text_ in (signed_up_as or "", label):
        m = re.search(r"\((\d+(?:\.\d+)+)\)\s*$", text_) or re.search(r"\b(\d+(?:\.\d+)+)\b", text_)
        if m:
            return m.group(1)
    return "rolling" if label.lower().endswith("rolling") else None


async def build_sbom(
    conn: AsyncConnection,
    org_id: UUID,
    org_name: str,
    *,
    agent_id: UUID | None = None,
    group_id: UUID | None = None,
    now: datetime | None = None,
) -> tuple[dict, str]:
    """(the CycloneDX document, a file name) for one machine, one group or the whole organization."""
    where, params = await _scope(conn, org_id, agent_id, group_id)
    machines = (
        await conn.execute(
            text(
                """SELECT a.id, COALESCE(a.display_name, a.hostname) AS hostname, a.os_type, a.os_version, h.os_name, h.os_build
                   FROM agents a LEFT JOIN machine_hardware h ON h.agent_id = a.id WHERE """
                + " AND ".join(where)
            ),
            params,
        )
    ).all()
    if not machines:
        raise ApiError(404, "SBOM_NO_MACHINES", "There are no machines to list")
    os_of = {m.id: m.os_version for m in machines}
    pkgs = (
        await conn.execute(
            text(
                """SELECT p.id, p.agent_id, p.name, p.version, p.vendor, p.install_source
                   FROM installed_packages p JOIN agents a ON a.id = p.agent_id WHERE """
                + " AND ".join(where)
                + " ORDER BY p.name, p.version, p.id"
            ),
            params,
        )
    ).all()

    project_rows = (
        await conn.execute(
            text(
                """SELECT j.ecosystem, j.name, j.version, j.folders, j.agent_id
                   FROM project_packages j JOIN agents a ON a.id = j.agent_id WHERE """
                + " AND ".join(where)
                + " ORDER BY j.name, j.version, j.ecosystem"
            ),
            params,
        )
    ).all()

    components: dict[str, dict] = {}
    ref_of_pkg: dict[UUID, str] = {}
    machines_of: dict[str, set] = {}
    keys_by_ref: dict[str, tuple[str, str, str]] = {}
    for p in pkgs:
        src = p.install_source or "manual"
        purl = purl_for(src, p.name, p.version, os_of.get(p.agent_id))
        ref = purl or f"{src}:{p.name.strip()}@{p.version}"
        ref_of_pkg[p.id] = ref
        machines_of.setdefault(ref, set()).add(p.agent_id)
        if ref not in components:
            comp: dict = {
                "type": "library" if src in _LIBRARY_SOURCES else "application",
                "bom-ref": ref,
                "name": p.name.strip(),
                "version": p.version,
                "properties": [{"name": "vras:source", "value": src}],
            }
            if p.vendor:
                comp["publisher"] = p.vendor[:200]
            if purl:
                comp["purl"] = purl
            components[ref] = comp
            if src in ("pip", "npm"):
                eco = "PyPI" if src == "pip" else "npm"
                keys_by_ref[ref] = (eco, osv.normalize_name(eco, p.name), p.version)

    for j in project_rows:
        purl = purl_for_ecosystem(j.ecosystem, j.name, j.version)
        ref = purl or f"{j.ecosystem}:{j.name}@{j.version}"
        machines_of.setdefault(ref, set()).add(j.agent_id)
        if ref not in components:
            comp = {
                "type": "library",
                "bom-ref": ref,
                "name": j.name,
                "version": j.version,
                "properties": [{"name": "vras:source", "value": "project"}],
            }
            if purl:
                comp["purl"] = purl
            components[ref] = comp
        elif not any(p["name"] == "vras:source" and p["value"] == "project" for p in components[ref]["properties"]):
            components[ref]["properties"].append({"name": "vras:source", "value": "project"})
        keys_by_ref[ref] = (j.ecosystem, osv.normalize_name(j.ecosystem, j.name), j.version)

    oses: dict[str, dict] = {}
    for m in machines:
        label = (display_os(m.os_version, m.os_name) or m.os_type).strip()
        ref = f"os:{m.os_type}:{label}"
        entry = oses.setdefault(
            ref, {"type": "operating-system", "bom-ref": ref, "name": label, "version": None, "properties": [], "_n": 0}
        )
        entry["_n"] += 1
        entry["version"] = entry["version"] or _os_version(label, m.os_build, m.os_version)
    for ref, entry in oses.items():
        entry["properties"] = [{"name": "vras:machines", "value": str(entry.pop("_n"))}]
        entry["version"] = entry["version"] or "unknown"
        components[ref] = entry
    for ref, who in machines_of.items():
        components[ref]["properties"].append({"name": "vras:machines", "value": str(len(who))})

    vulns: dict[str, dict] = {}

    def add_vuln(vid: str, base: dict, ref: str, version: str) -> None:
        entry = vulns.setdefault(vid, {**base, "id": vid, "affects": []})
        if not any(a["ref"] == ref for a in entry["affects"]):
            entry["affects"].append({"ref": ref, "versions": [{"version": version, "status": "affected"}]})

    # OSV advisories for the language packages
    if keys_by_ref:
        wanted = sorted(set(keys_by_ref.values()))
        hits = (
            await conn.execute(
                text(
                    """SELECT h.ecosystem, h.name, h.version, v.osv_id, v.summary, v.severity, v.aliases, v.fixed
                       FROM osv_hits h JOIN osv_vulns v ON v.osv_id = h.osv_id
                       WHERE (h.ecosystem, h.name, h.version) IN (
                           SELECT x.e, x.n, x.v FROM unnest(CAST(:e AS text[]), CAST(:n AS text[]), CAST(:v AS text[])) AS x(e, n, v))"""
                ),
                {"e": [k[0] for k in wanted], "n": [k[1] for k in wanted], "v": [k[2] for k in wanted]},
            )
        ).all()
        exploited = await _exploited(conn, {a for h in hits for a in h.aliases if a.startswith("CVE-")})
        refs_for = {}
        for ref, key in keys_by_ref.items():
            refs_for.setdefault(key, []).append(ref)
        by_key: dict[tuple[str, str, str], list[dict]] = {}
        for h in hits:
            by_key.setdefault((h.ecosystem, h.name, h.version), []).append(
                {
                    "id": h.osv_id,
                    "summary": h.summary,
                    "severity": h.severity,
                    "aliases": [a for a in h.aliases if a != h.osv_id],
                    "fixed_version": osv.pick_fix((h.fixed or {}).get(h.name), h.version),
                    "known_exploited": any(a in exploited for a in h.aliases),
                }
            )
        for key, listed in by_key.items():
            for adv in _merge_duplicates(listed):
                base = {
                    "source": {"name": "OSV", "url": OSV_URL + adv["id"]},
                    "description": adv["summary"] or adv["id"],
                    "ratings": [{"source": {"name": "OSV"}, "severity": adv["severity"].lower(), "method": "other"}],
                    "properties": [{"name": "vras:known-exploited", "value": "true" if adv["known_exploited"] else "false"}],
                }
                cves = [a for a in adv["aliases"] if a.startswith("CVE-")]
                if adv["id"].startswith("CVE-"):
                    cves.insert(0, adv["id"])
                if cves:
                    base["references"] = [{"id": c, "source": {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{c}"}} for c in cves[:8]]
                if adv["fixed_version"]:
                    base["recommendation"] = f"Upgrade to {adv['fixed_version']} or later."
                for ref in refs_for.get(key, []):
                    add_vuln(adv["id"], base, ref, key[2])

    # open VRAS findings for everything else
    findings = (
        await conn.execute(
            text(
                """SELECT r.package_id, r.cve_id, r.final_score, r.severity_label, r.fixed_version, c.description,
                          EXISTS (SELECT 1 FROM exploit_references x WHERE x.cve_id = r.cve_id AND x.source = 'cisa_kev') AS in_kev
                   FROM risk_scores r JOIN agents a ON a.id = r.agent_id JOIN cves c ON c.cve_id = r.cve_id
                   WHERE r.status = 'open' AND """
                + " AND ".join(where)
            ),
            params,
        )
    ).all()
    version_of_ref = {ref: components[ref]["version"] for ref in machines_of}
    for f in findings:
        ref = ref_of_pkg.get(f.package_id)
        if ref is None or ref in keys_by_ref:
            continue  # language packages are reported from OSV above
        base = {
            "source": {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{f.cve_id}"},
            "description": " ".join((f.description or "").split())[:500] or f.cve_id,
            "ratings": [
                {"source": {"name": "VRAS"}, "score": float(f.final_score), "severity": f.severity_label.lower(), "method": "other"}
            ],
            "properties": [{"name": "vras:known-exploited", "value": "true" if f.in_kev else "false"}],
        }
        if f.fixed_version:
            base["recommendation"] = f"Upgrade to {f.fixed_version} or later."
        add_vuln(f.cve_id, base, ref, version_of_ref[ref])

    stamp = (now or datetime.now(UTC)).replace(microsecond=0)
    if agent_id is not None:
        subject = {"type": "device", "name": machines[0].hostname}
        scope = machines[0].hostname
    elif group_id is not None:
        group_name = (await conn.execute(text("SELECT name FROM machine_groups WHERE id = :g"), {"g": group_id})).scalar_one()
        subject = {"type": "application", "name": f"{org_name} - group {group_name}"}
        scope = f"group-{group_name}"
    else:
        subject = {"type": "application", "name": org_name}
        scope = "all-machines"
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": stamp.isoformat().replace("+00:00", "Z"),
            "lifecycles": [{"phase": "operations"}],
            "authors": [{"name": org_name}],
            "tools": {"components": [{"type": "application", "name": "VRAS", "version": APP_VERSION, "publisher": "VRAS"}]},
            "component": {**subject, "version": stamp.date().isoformat(), "bom-ref": "vras:subject"},
            "properties": [{"name": "vras:machines", "value": str(len(machines))}],
        },
        "components": sorted(components.values(), key=lambda c: (c["name"].lower(), c.get("version", ""), c["bom-ref"])),
        "vulnerabilities": sorted(vulns.values(), key=lambda v: v["id"]),
    }
    return doc, f"vras-sbom-{_slug(scope)}-{stamp.date().isoformat()}.cdx.json"
