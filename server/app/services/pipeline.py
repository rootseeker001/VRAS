"""Inventory in, findings out.

    ingest_inventory()  - store what an agent reported (fast, runs inside the request)
    process_agent()     - match packages to CVEs, score them, update findings, raise alerts
    rescore_all()       - process_agent() for every machine (run after the feeds update)
"""

import json
import re
import logging
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from app.config import Settings, get_settings
from app.services import notifier, osv, webhooks
from app.services.cpe import parse_cpe23
from app.services.distro import drop_fixed, find_entry, fixed_version, lookup_names, parse_distro
from app.services.osv import normalize_name
from app.services.matcher import (
    CpeRow,
    PackageRef,
    candidate_products,
    group_by_source,
    match_all,
    upstream_fixes,
)
from app.services.scoring import compute_score, meets_threshold, severity_for

log = logging.getLogger(__name__)


# ------------------------------------------------------------------ ingest


@dataclass(frozen=True)
class IngestResult:
    snapshot_id: UUID
    packages_stored: int


def dedupe_packages(packages: list[dict]) -> list[dict]:
    """Same (name, version, source) twice would break the upsert, so keep one."""
    seen: dict[tuple[str, str, str], dict] = {}
    for p in packages:
        key = (p["name"], p["version"], p["install_source"])
        seen.setdefault(key, p)
    return list(seen.values())


async def ingest_inventory(
    conn: AsyncConnection, agent_id: UUID, packages: list[dict], collected_at: datetime | None
) -> IngestResult:
    """Record a snapshot and make the agent's package list match it exactly."""
    unique = dedupe_packages(packages)
    snapshot_id = (
        await conn.execute(
            text(
                """INSERT INTO inventory_snapshots (agent_id, submitted_at, package_count)
                   VALUES (:a, COALESCE(CAST(:ts AS timestamptz), NOW()), :n) RETURNING id"""
            ),
            {"a": agent_id, "ts": collected_at, "n": len(unique)},
        )
    ).scalar_one()

    await conn.execute(
        text(
            """INSERT INTO installed_packages
                   (agent_id, snapshot_id, name, version, vendor, source_package, source_version,
                    install_source)
               SELECT CAST(:a AS uuid), CAST(:s AS uuid), x.name, x.version, x.vendor,
                      x.source_package, x.source_version, x.install_source
               FROM jsonb_to_recordset(CAST(:payload AS jsonb)) AS x(
                   name text, version text, vendor text, source_package text,
                   source_version text, install_source text)
               ON CONFLICT (agent_id, name, version, install_source) DO UPDATE SET
                   snapshot_id = EXCLUDED.snapshot_id,
                   vendor = EXCLUDED.vendor,
                   source_package = EXCLUDED.source_package,
                   source_version = EXCLUDED.source_version"""
        ),
        {"a": agent_id, "s": snapshot_id, "payload": json.dumps(unique)},
    )
    # Packages not in this snapshot were removed/upgraded; their findings go with them.
    await conn.execute(
        text("DELETE FROM installed_packages WHERE agent_id = :a AND snapshot_id <> :s"),
        {"a": agent_id, "s": snapshot_id},
    )
    await conn.execute(text("UPDATE agents SET last_seen_at = NOW() WHERE id = :a"), {"a": agent_id})
    return IngestResult(snapshot_id=snapshot_id, packages_stored=len(unique))


MAX_FOLDERS_KEPT = 3


async def save_projects(conn: AsyncConnection, agent_id: UUID, projects) -> int:
    """Replace what this machine reported from its chosen project folders (agent 0.13.0). Returns libraries stored.

    Kept apart from installed_packages: these never become findings on the Risks page, they only feed the Packages page
    and the SBOM. A library found in several folders is one row listing up to MAX_FOLDERS_KEPT of them.
    """
    merged: dict[tuple[str, str, str], list[str]] = {}
    for item in projects.items:
        key = (item.ecosystem, normalize_name(item.ecosystem, item.name), item.version)
        folders = merged.setdefault(key, [])
        if item.folder and item.folder not in folders and len(folders) < MAX_FOLDERS_KEPT:
            folders.append(item.folder)
    await conn.execute(text("DELETE FROM project_packages WHERE agent_id = :a"), {"a": agent_id})
    if merged:
        rows = [{"e": k[0], "n": k[1], "v": k[2], "f": f} for k, f in merged.items()]
        await conn.execute(
            text(
                """INSERT INTO project_packages (agent_id, ecosystem, name, version, folders)
                   SELECT CAST(:a AS uuid), x.e, x.n, x.v, x.f
                   FROM jsonb_to_recordset(CAST(:rows AS jsonb)) AS x(e text, n text, v text, f text[])"""
            ),
            {"a": agent_id, "rows": json.dumps(rows)},
        )
    if merged or projects.files or projects.skipped or projects.truncated:
        await conn.execute(
            text(
                """INSERT INTO project_scans (agent_id, scanned_at, files, libraries, truncated, skipped)
                   VALUES (:a, now(), :f, :l, :t, :s)
                   ON CONFLICT (agent_id) DO UPDATE SET scanned_at = now(), files = EXCLUDED.files,
                       libraries = EXCLUDED.libraries, truncated = EXCLUDED.truncated, skipped = EXCLUDED.skipped"""
            ),
            {"a": agent_id, "f": projects.files, "l": len(merged), "t": projects.truncated, "s": projects.skipped},
        )
    else:  # nothing chosen, or nothing found: forget the machine
        await conn.execute(text("DELETE FROM project_scans WHERE agent_id = :a"), {"a": agent_id})
    return len(merged)


# ------------------------------------------------------------------ matching + scoring


@dataclass(frozen=True)
class ProcessResult:
    findings: int
    new_findings: int
    alerts: int
    suppressed: int = 0  # CVEs dropped because the machine's distro already fixed them


async def _load_cpe_rows(conn: AsyncConnection, products: set[str]) -> dict[str, list[CpeRow]]:
    result = await conn.execute(
        text(
            """SELECT cve_id, cpe23uri, cpe_vendor, cpe_product,
                      version_start_including, version_start_excluding,
                      version_end_including, version_end_excluding
               FROM cpe_matches WHERE cpe_product = ANY(CAST(:p AS text[]))"""
        ),
        {"p": sorted(products)},
    )
    by_product: dict[str, list[CpeRow]] = {}
    for r in result:
        cpe = parse_cpe23(r.cpe23uri)
        if cpe is None:
            continue
        by_product.setdefault(r.cpe_product, []).append(
            CpeRow(
                cve_id=r.cve_id,
                vendor=r.cpe_vendor,
                product=r.cpe_product,
                version=cpe.version,
                start_including=r.version_start_including,
                start_excluding=r.version_start_excluding,
                end_including=r.version_end_including,
                end_excluding=r.version_end_excluding,
            )
        )
    return by_product


async def _load_distro_fixes(
    conn: AsyncConnection, distro: str, sources: set[str]
) -> dict[tuple[str, str], str]:
    result = await conn.execute(
        text(
            """SELECT source_package, cve_id, fixes FROM distro_fixes
               WHERE distro = :d AND source_package = ANY(CAST(:s AS text[]))"""
        ),
        {"d": distro, "s": sorted(sources)},
    )
    return {(r.source_package, r.cve_id): r.fixes for r in result}


async def _load_cve_signals(conn: AsyncConnection, cve_ids: list[str]) -> dict[str, dict]:
    result = await conn.execute(
        text(
            """SELECT c.cve_id,
                      COALESCE(c.cvss_v3_score, c.cvss_v2_score) AS cvss,
                      (SELECT e.epss FROM epss_scores e WHERE e.cve_id = c.cve_id
                        ORDER BY e.score_date DESC LIMIT 1) AS epss,
                      EXISTS (SELECT 1 FROM exploit_references x WHERE x.cve_id = c.cve_id) AS has_exploit
               FROM cves c WHERE c.cve_id = ANY(CAST(:ids AS text[]))"""
        ),
        {"ids": cve_ids},
    )
    return {
        r.cve_id: {
            "cvss": float(r.cvss) if r.cvss is not None else None,
            "epss": float(r.epss) if r.epss is not None else None,
            "has_exploit": bool(r.has_exploit),
        }
        for r in result
    }


_UPSERT_RISKS = text(
    """
    INSERT INTO risk_scores (org_id, agent_id, package_id, cve_id, cvss_score, epss_score,
                             has_exploit, final_score, severity_label, fixed_version, fix_source,
                             computed_at)
    SELECT CAST(:org AS uuid), CAST(:agent AS uuid), x.package_id, x.cve_id, x.cvss, x.epss,
           x.has_exploit, x.final, x.sev, x.fixed_version, x.fix_source, NOW()
    FROM jsonb_to_recordset(CAST(:payload AS jsonb)) AS x(
        package_id uuid, cve_id text, cvss numeric, epss numeric,
        has_exploit boolean, final numeric, sev text, fixed_version text, fix_source text)
    ON CONFLICT (agent_id, package_id, cve_id) DO UPDATE SET
        cvss_score = EXCLUDED.cvss_score,
        epss_score = EXCLUDED.epss_score,
        has_exploit = EXCLUDED.has_exploit,
        final_score = EXCLUDED.final_score,
        severity_label = EXCLUDED.severity_label,
        fixed_version = EXCLUDED.fixed_version,
        fix_source = EXCLUDED.fix_source,
        computed_at = NOW()
    RETURNING id, package_id, cve_id, final_score, severity_label, (xmax = 0) AS inserted
    """
)


async def _apply_osv(
    conn: AsyncConnection, lang: dict[UUID, PackageRef], matches: dict[UUID, list[str]]
) -> tuple[dict[UUID, list[str]], dict[tuple[UUID, str], str]]:
    """Python and npm packages: NVD describes the upstream project, whose version numbers need not exist on PyPI or npm
    (NVD said Brotli was fixed in 1.2.7; the PyPI package stops at 1.2.1). OSV knows the ecosystem's own versions. Once OSV
    has answered for this exact version, keep only the CVEs it confirms and take the fix from it. Until it has, keep the
    finding (it may be real) but name no version, so the advice is to upgrade to the latest release.
    Returns (the matches to keep, {(package id, CVE): fixed version})."""
    keys = {}
    for pid, pkg in lang.items():
        eco = "PyPI" if pkg.install_source == "pip" else "npm"
        keys[pid] = (eco, osv.normalize_name(eco, pkg.name), pkg.version)
    wanted = sorted(set(keys.values()))
    rows = await conn.execute(
        text(
            """SELECT c.ecosystem, c.name, c.version, h.osv_id, v.aliases, v.fixed
               FROM osv_checks c
               LEFT JOIN osv_hits h ON (h.ecosystem, h.name, h.version) = (c.ecosystem, c.name, c.version)
               LEFT JOIN osv_vulns v ON v.osv_id = h.osv_id
               WHERE (c.ecosystem, c.name, c.version) IN (
                   SELECT x.e, x.n, x.v FROM unnest(CAST(:e AS text[]), CAST(:n AS text[]), CAST(:v AS text[])) AS x(e, n, v))"""
        ),
        {"e": [k[0] for k in wanted], "n": [k[1] for k in wanted], "v": [k[2] for k in wanted]},
    )
    answered: dict[tuple[str, str, str], dict[str, str | None]] = {}
    for r in rows:
        known = answered.setdefault((r.ecosystem, r.name, r.version), {})
        if r.osv_id is None:
            continue  # checked, and nothing found
        fix = osv.pick_fix((r.fixed or {}).get(r.name), r.version)
        for alias in (r.osv_id, *r.aliases):
            if alias.startswith("CVE-"):
                best = known.get(alias)
                known[alias] = fix if fix and (best is None or osv.compare_versions(fix, best) > 0) else best
    kept = dict(matches)
    fixes: dict[tuple[UUID, str], str] = {}
    for pid, key in keys.items():
        known = answered.get(key)
        if known is None:
            continue  # OSV has not looked at this version yet
        confirmed = [c for c in matches[pid] if c in known]
        if confirmed:
            kept[pid] = confirmed
        else:
            del kept[pid]
        for c in confirmed:
            if known[c]:
                fixes[(pid, c)] = known[c]
    return kept, fixes


def plausible_fix(installed: str | None, fixed: str | None) -> bool:
    """False when NVD's end-of-range version is in a different numbering scheme from the installed one (a date such as
    2024-08-27, a year such as 2020 against Edge 159, 2026.01 against 5.2.1). Comparing the two numbers means nothing
    then, so the finding is a name collision, not a vulnerability, and naming that "fix" would send people to a version
    that does not exist. A fix whose first number is far above the installed one is rejected: more than three times
    as high and more than 30 higher."""
    a = re.match(r"(?:\d+:)?(\d+)", installed or "")
    b = re.match(r"(?:\d+:)?(\d+)", fixed or "")
    if not a or not b:
        return True
    have, want = int(a.group(1)), int(b.group(1))
    return want <= max(have * 3, have + 30)


def _pick_fix(
    pkg: PackageRef,
    cve_id: str,
    distro,
    distro_fixes: dict[tuple[str, str], str],
    upstream: dict[str, str],
) -> tuple[str | None, str | None]:
    """(fixed version, where it came from). The distro's exact package version beats NVD's upstream one."""
    if distro and pkg.install_source == distro.family:
        entry = find_entry(pkg, cve_id, distro_fixes)
        version = fixed_version(entry, distro.releases, pkg.effective_version, distro.family) if entry else None
        if version:
            return version, "distro"
    if cve_id in upstream:
        return upstream[cve_id], "upstream"
    return None, None


async def refresh_daily_counts(conn: AsyncConnection, org_id: UUID) -> None:
    """Write today's row of open findings per severity (feeds the dashboard trend chart)."""
    await conn.execute(
        text(
            """INSERT INTO risk_daily_counts (org_id, day, critical, high, medium, low)
               SELECT CAST(:org AS uuid), CURRENT_DATE,
                      count(*) FILTER (WHERE severity_label = 'CRITICAL'),
                      count(*) FILTER (WHERE severity_label = 'HIGH'),
                      count(*) FILTER (WHERE severity_label = 'MEDIUM'),
                      count(*) FILTER (WHERE severity_label = 'LOW')
               FROM risk_scores WHERE org_id = :org AND status = 'open'
               ON CONFLICT (org_id, day) DO UPDATE SET
                   critical = EXCLUDED.critical, high = EXCLUDED.high,
                   medium = EXCLUDED.medium, low = EXCLUDED.low"""
        ),
        {"org": org_id},
    )


async def process_agent(
    engine: AsyncEngine, agent_id: UUID, settings: Settings | None = None
) -> ProcessResult:
    settings = settings or get_settings()
    pending_emails: list[tuple[str, list[str], list[dict], list[UUID]]] = []
    webhook_jobs: list[webhooks.Job] = []

    async with engine.begin() as conn:
        # Only one processing run per machine at a time.
        await conn.execute(
            text("SELECT pg_advisory_xact_lock(hashtext(CAST(:a AS text)))"), {"a": str(agent_id)}
        )
        agent = (
            await conn.execute(
                text("SELECT id, org_id, hostname, os_version FROM agents WHERE id = :a"), {"a": agent_id}
            )
        ).first()
        if agent is None:
            return ProcessResult(0, 0, 0)

        pkg_rows = (
            await conn.execute(
                text(
                    """SELECT id, name, version, vendor, source_package, source_version, install_source
                       FROM installed_packages WHERE agent_id = :a"""
                ),
                {"a": agent_id},
            )
        ).all()
        packages = [
            PackageRef(
                r.id, r.name, r.version, r.install_source, r.vendor, r.source_package, r.source_version
            )
            for r in pkg_rows
        ]
        # One representative per source package (12 ffmpeg libraries are one ffmpeg finding, not 12).
        reps = group_by_source(packages)
        by_id = {p.id: p for p in reps}
        names = {p.id: f"{p.source_package or p.name} {p.effective_version}" for p in reps}

        products = candidate_products(reps)
        by_product = await _load_cpe_rows(conn, products) if products else {}
        matches = match_all(reps, by_product)

        # Drop what the machine's own distro has already patched (NVD cannot see backports).
        suppressed = 0
        distro_fixes: dict[tuple[str, str], str] = {}
        distro = parse_distro(agent.os_version)
        if distro and matches:
            matched = {by_id[i] for i in matches}
            sources = {n for p in matched if p.install_source == distro.family for n in lookup_names(p)}
            if sources:
                distro_fixes = await _load_distro_fixes(conn, distro.id, sources)
                matches, suppressed = drop_fixed(by_id, matches, distro_fixes, distro)
                if suppressed:
                    log.info("%s: %d findings already fixed by %s", agent.hostname, suppressed, distro.id)

        language = {i: by_id[i] for i in matches if by_id[i].install_source in ("pip", "npm")}
        osv_fixes: dict[tuple[UUID, str], str] = {}
        if language:
            matches, osv_fixes = await _apply_osv(conn, language, matches)

        all_cves = sorted({c for cves in matches.values() for c in cves})
        signals = await _load_cve_signals(conn, all_cves) if all_cves else {}

        payload = []
        for pkg_id, cves in matches.items():
            pkg = by_id[pkg_id]
            upstream = upstream_fixes(pkg, by_product, cves)
            for cve_id in cves:
                sig = signals.get(cve_id)
                if sig is None:
                    continue
                if pkg.install_source in ("pip", "npm"):
                    fix_version = osv_fixes.get((pkg_id, cve_id))
                    fix_source = "upstream" if fix_version else None
                else:
                    fix_version, fix_source = _pick_fix(pkg, cve_id, distro, distro_fixes, upstream)
                    if fix_source == "upstream" and not plausible_fix(pkg.effective_version, fix_version):
                        continue  # NVD's numbers are in another scheme: a name collision, not a finding
                score = compute_score(sig["cvss"], sig["epss"], sig["has_exploit"], settings)
                payload.append(
                    {
                        "package_id": str(pkg_id),
                        "cve_id": cve_id,
                        "cvss": sig["cvss"],
                        "epss": sig["epss"],
                        "has_exploit": sig["has_exploit"],
                        "final": score,
                        "sev": severity_for(score, settings),
                        "fixed_version": fix_version,
                        "fix_source": fix_source,
                    }
                )

        upserted = []
        for i in range(0, len(payload), 5000):
            chunk = payload[i : i + 5000]
            rows = await conn.execute(
                _UPSERT_RISKS,
                {"org": agent.org_id, "agent": agent_id, "payload": json.dumps(chunk)},
            )
            upserted.extend(rows.all())

        # Findings that no longer match (CVE data changed) disappear, unless a human
        # already closed them (resolved / false_positive) - those are kept as history.
        # The history trigger reads this setting: such a finding was not fixed, the data changed.
        await conn.execute(text("SELECT set_config('vras.close_reason', 'no_longer_matches', true)"))
        await conn.execute(
            text(
                """DELETE FROM risk_scores
                   WHERE agent_id = :a AND status IN ('open', 'acknowledged')
                     AND id <> ALL(CAST(:keep AS uuid[]))"""
            ),
            {"a": agent_id, "keep": [str(r.id) for r in upserted]},
        )
        await conn.execute(text("SELECT set_config('vras.close_reason', '', true)"))

        await refresh_daily_counts(conn, agent.org_id)

        # Alerts: only for findings that are new this run.
        new = [r for r in upserted if r.inserted]
        alert_count = 0
        if new:
            rules = (
                await conn.execute(
                    text(
                        """SELECT id, name, severity_threshold, notify_email FROM alert_rules
                           WHERE org_id = :org AND is_active"""
                    ),
                    {"org": agent.org_id},
                )
            ).all()
            for rule in rules:
                hits = [r for r in new if meets_threshold(r.severity_label, rule.severity_threshold)]
                if not hits:
                    continue
                event_ids = []
                for r in hits:
                    ev = await conn.execute(
                        text(
                            """INSERT INTO alert_events (org_id, rule_id, risk_id, cve_id, agent_id, channels)
                               VALUES (:org, :rule, :risk, :cve, :agent, '{}')
                               ON CONFLICT (rule_id, risk_id) DO NOTHING RETURNING id"""
                        ),
                        {
                            "org": agent.org_id,
                            "rule": rule.id,
                            "risk": r.id,
                            "cve": r.cve_id,
                            "agent": agent_id,
                        },
                    )
                    event_id = ev.scalar()
                    if event_id:
                        event_ids.append(event_id)
                if event_ids and rule.notify_email:
                    findings = [
                        {
                            "severity": r.severity_label,
                            "cve_id": r.cve_id,
                            "hostname": agent.hostname,
                            "package": names.get(r.package_id, "?"),
                            "score": float(r.final_score),
                        }
                        for r in hits
                    ]
                    pending_emails.append((rule.name, list(rule.notify_email), findings, event_ids))
                alert_count += len(event_ids)
            webhook_jobs = await webhooks.prepare_new_findings(
                conn,
                settings,
                agent.org_id,
                agent.hostname,
                [
                    {
                        "severity": r.severity_label,
                        "cve_id": r.cve_id,
                        "package": names.get(r.package_id, "?"),
                        "score": float(r.final_score),
                    }
                    for r in new
                ],
            )

    # Webhooks and e-mails go out after the database work is committed.
    await webhooks.send_jobs(engine, webhook_jobs)
    for rule_name, recipients, findings, event_ids in pending_emails:
        subject, html = notifier.build_digest(rule_name, findings)
        if await notifier.send_email(settings, recipients, subject, html):
            async with engine.begin() as conn:
                await conn.execute(
                    text("UPDATE alert_events SET channels = ARRAY['email'] WHERE id = ANY(CAST(:ids AS uuid[]))"),
                    {"ids": [str(i) for i in event_ids]},
                )

    return ProcessResult(
        findings=len(upserted),
        new_findings=len([r for r in upserted if r.inserted]),
        alerts=alert_count,
        suppressed=suppressed,
    )


async def rescore_all(engine: AsyncEngine, settings: Settings | None = None) -> int:
    """Re-run matching for every active machine (after a feed update). Returns machines processed."""
    async with engine.begin() as conn:
        ids = [r.id for r in await conn.execute(text("SELECT id FROM agents WHERE is_active"))]
    for agent_id in ids:
        try:
            await process_agent(engine, agent_id, settings)
        except Exception:
            log.exception("Processing agent %s failed", agent_id)
    return len(ids)


async def rescore_language_machines(engine: AsyncEngine, settings: Settings | None = None) -> int:
    """After OSV has answered: re-run matching for machines that report Python or npm packages, so their fixes and
    findings follow what OSV says (the daily feed sync runs before OSV is asked). Returns machines processed."""
    async with engine.begin() as conn:
        ids = [
            r.id
            for r in await conn.execute(
                text(
                    """SELECT a.id FROM agents a WHERE a.is_active AND EXISTS (
                           SELECT 1 FROM installed_packages p WHERE p.agent_id = a.id AND p.install_source IN ('pip', 'npm'))"""
                )
            )
        ]
    for agent_id in ids:
        try:
            await process_agent(engine, agent_id, settings)
        except Exception:
            log.exception("Processing agent %s failed", agent_id)
    return len(ids)
