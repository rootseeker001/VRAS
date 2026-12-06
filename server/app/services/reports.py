"""Saved-report contents: each report type as a table of rows, and the CSV file made from it.

Every type is read-only and organization-scoped; `group_id` narrows it to one group's machines.
The same builders serve the dashboard's Download button, the "send now" button and the scheduled e-mails,
so a report never differs between them.
"""

import csv
import io
from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.services import lifecycle, sla, updates as updates_service
from app.services.groups import add_group_filter

TYPES = {
    "vulnerabilities": "Open vulnerabilities",
    "machines": "Machines and their open findings",
    "software": "Installed software",
    "remediation": "Remediation deadlines and time to fix",
    "hardware": "Hardware and operating system inventory",
    "updates": "Missing updates",
}
ROW_LIMIT = 20_000  # keeps an e-mail attachment to a few megabytes


@dataclass
class Report:
    report_type: str
    headers: list[str]
    rows: list[list]
    truncated: bool

    def csv_bytes(self) -> bytes:
        out = io.StringIO(newline="")
        writer = csv.writer(out)
        writer.writerow(self.headers)
        for row in self.rows:
            writer.writerow([_cell(v) for v in row])
        return ("﻿" + out.getvalue()).encode("utf-8")  # BOM so Excel reads accents correctly


def _cell(v) -> str:
    """Text for one CSV cell. A text cell that a spreadsheet could read as a formula gets a leading quote."""
    if v is None:
        return ""
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, float):
        return f"{v:.1f}"
    if hasattr(v, "isoformat"):
        return v.isoformat(timespec="seconds") if hasattr(v, "hour") else v.isoformat()
    s = str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


async def _vulnerabilities(conn: AsyncConnection, org_id: UUID, group_id: UUID | None) -> Report:
    where, params = ["r.org_id = :org", "r.status = 'open'"], {"org": org_id, "lim": ROW_LIMIT + 1}
    add_group_filter(where, params, "r.agent_id", group_id)
    rows = (
        await conn.execute(
            text(
                """SELECT COALESCE(a.display_name, a.hostname) AS machine, a.os_type, r.cve_id, r.severity_label,
                          r.final_score, p.name, p.version, r.fixed_version,
                          EXISTS (SELECT 1 FROM exploit_references x WHERE x.cve_id = r.cve_id AND x.source = 'cisa_kev') AS kev,
                          k.due_date
                   FROM risk_scores r JOIN agents a ON a.id = r.agent_id JOIN installed_packages p ON p.id = r.package_id
                   LEFT JOIN kev_catalog k ON k.cve_id = r.cve_id
                   WHERE """
                + " AND ".join(where)
                + " ORDER BY r.final_score DESC, r.cve_id, machine, r.id LIMIT :lim"
            ),
            params,
        )
    ).all()
    return Report(
        "vulnerabilities",
        ["machine", "os", "cve", "severity", "score", "software", "version", "fixed_in", "known_exploited", "cisa_due"],
        [
            [r.machine, r.os_type, r.cve_id, r.severity_label, float(r.final_score), r.name, r.version, r.fixed_version, r.kev, r.due_date]
            for r in rows[:ROW_LIMIT]
        ],
        len(rows) > ROW_LIMIT,
    )  # fmt: skip


async def _machines(conn: AsyncConnection, org_id: UUID, group_id: UUID | None) -> Report:
    where, params = ["a.org_id = :org", "a.is_active"], {"org": org_id, "lim": ROW_LIMIT + 1}
    add_group_filter(where, params, "a.id", group_id)
    rows = (
        await conn.execute(
            text(
                """SELECT COALESCE(a.display_name, a.hostname) AS machine, a.os_type, a.os_version, a.last_seen_at,
                          COALESCE(a.last_seen_at > now() - interval '48 hours', false) AS reporting,
                          count(r.id) FILTER (WHERE r.severity_label = 'CRITICAL') AS critical,
                          count(r.id) FILTER (WHERE r.severity_label = 'HIGH') AS high,
                          count(r.id) FILTER (WHERE r.severity_label = 'MEDIUM') AS medium,
                          count(r.id) FILTER (WHERE r.severity_label = 'LOW') AS low
                   FROM agents a LEFT JOIN risk_scores r ON r.agent_id = a.id AND r.status = 'open'
                   WHERE """
                + " AND ".join(where)
                + " GROUP BY a.id ORDER BY critical DESC, high DESC, medium DESC, machine, a.id LIMIT :lim"
            ),
            params,
        )
    ).all()
    return Report(
        "machines",
        ["machine", "os", "os_version", "last_report", "reporting", "critical", "high", "medium", "low"],
        [[r.machine, r.os_type, r.os_version, r.last_seen_at, r.reporting, r.critical, r.high, r.medium, r.low] for r in rows[:ROW_LIMIT]],
        len(rows) > ROW_LIMIT,
    )  # fmt: skip


async def _software(conn: AsyncConnection, org_id: UUID, group_id: UUID | None) -> Report:
    where, params = ["a.org_id = :org"], {"org": org_id, "lim": ROW_LIMIT + 1}
    add_group_filter(where, params, "p.agent_id", group_id)
    rows = (
        await conn.execute(
            text(
                """SELECT COALESCE(a.display_name, a.hostname) AS machine, a.os_type, p.name, p.version, p.vendor,
                          p.install_source, p.source_package
                   FROM installed_packages p JOIN agents a ON a.id = p.agent_id
                   WHERE """
                + " AND ".join(where)
                + " ORDER BY p.name, p.version, machine, p.id LIMIT :lim"
            ),
            params,
        )
    ).all()
    return Report(
        "software",
        ["machine", "os", "software", "version", "vendor", "source", "source_package"],
        [[r.machine, r.os_type, r.name, r.version, r.vendor, r.install_source, r.source_package] for r in rows[:ROW_LIMIT]],
        len(rows) > ROW_LIMIT,
    )  # fmt: skip


async def _remediation(conn: AsyncConnection, org_id: UUID, group_id: UUID | None, days: int) -> Report:
    items, truncated = await sla.export_rows(conn, org_id, days, group_id)
    return Report(
        "remediation",
        ["cve", "machine", "software", "version", "severity", "known_exploited", "first_seen", "first_seen_is_estimate",
         "closed", "closed_reason", "days_open", "deadline_days", "due", "verdict"],
        [
            [i["cve_id"], i["hostname"], i["package"], i["version"], i["severity"], i["kev"], i["first_seen_at"],
             i["first_seen_estimated"], i["closed_at"], i["closed_reason"], i["days_open"], i["deadline_days"],
             i["due_at"], i["verdict"]]
            for i in items[:ROW_LIMIT]
        ],
        truncated or len(items) > ROW_LIMIT,
    )  # fmt: skip


async def _hardware(conn: AsyncConnection, org_id: UUID, group_id: UUID | None) -> Report:
    where, params = ["a.org_id = :org", "a.is_active"], {"org": org_id, "lim": ROW_LIMIT + 1}
    add_group_filter(where, params, "a.id", group_id)
    rows = (
        await conn.execute(
            text(
                """SELECT COALESCE(a.display_name, a.hostname) AS machine, a.os_type, a.os_version, a.last_seen_at,
                          h.os_name, h.os_build, h.os_edition, h.manufacturer, h.model, h.serial_number, h.cpu_model,
                          h.cpu_cores, h.ram_mb, h.disks, h.mac_addresses, h.uptime_seconds, h.reboot_required
                   FROM agents a LEFT JOIN machine_hardware h ON h.agent_id = a.id
                   WHERE """
                + " AND ".join(where)
                + " ORDER BY lower(COALESCE(a.display_name, a.hostname)), a.id LIMIT :lim"
            ),
            params,
        )
    ).all()
    out = []
    for r in rows[:ROW_LIMIT]:
        life = lifecycle.check(r.os_type, r.os_version, os_name=r.os_name, os_build=r.os_build, os_edition=r.os_edition)
        disks = r.disks or []
        out.append([
            r.machine, r.os_type, r.os_name or r.os_version, r.os_build,
            life["name"] if life else None, life["ends_on"] if life else None, life["status"].replace("_", " ") if life else None,
            r.manufacturer, r.model, r.serial_number, r.cpu_model, r.cpu_cores,
            round(r.ram_mb / 1024, 1) if r.ram_mb else None,
            round(sum(d["total_gb"] for d in disks), 1) if disks else None,
            round(sum(d["free_gb"] for d in disks), 1) if disks else None,
            " ".join(r.mac_addresses) if r.mac_addresses else None,
            round(r.uptime_seconds / 86400, 1) if r.uptime_seconds is not None else None,
            r.reboot_required, r.last_seen_at,
        ])  # fmt: skip
    return Report(
        "hardware",
        ["machine", "os", "operating_system", "build", "support_release", "support_ends", "support_status", "manufacturer",
         "model", "serial_number", "cpu", "cpu_cores", "ram_gb", "disk_total_gb", "disk_free_gb", "mac_addresses",
         "uptime_days", "reboot_required", "last_report"],
        out,
        len(rows) > ROW_LIMIT,
    )  # fmt: skip


async def _updates(conn: AsyncConnection, org_id: UUID, group_id: UUID | None) -> Report:
    """One row per waiting update per machine, security updates first. Machines whose agent does not report
    updates are not listed (there is nothing to say about them); the machines report shows every machine."""
    where, params = ["u.org_id = :org", "a.is_active"], {"org": org_id, "lim": ROW_LIMIT + 1}
    add_group_filter(where, params, "u.agent_id", group_id)
    rows = (
        await conn.execute(
            text(
                """SELECT u.agent_id, COALESCE(a.display_name, a.hostname) AS machine, a.os_type, u.name, u.arch,
                          COALESCE(u.installed_version, (SELECT p.version FROM installed_packages p
                                                         WHERE p.agent_id = u.agent_id AND p.name = u.name
                                                         ORDER BY p.id LIMIT 1)) AS installed_version,
                          u.available_version, u.is_security, u.repo, u.title, u.severity, u.cve_ids, u.reboot_required,
                          c.checked_at, c.manager
                   FROM pending_updates u
                   JOIN agents a ON a.id = u.agent_id
                   JOIN machine_update_checks c ON c.agent_id = u.agent_id
                   WHERE """
                + " AND ".join(where)
                + " ORDER BY u.is_security DESC, lower(COALESCE(a.display_name, a.hostname)), u.name, u.agent_id LIMIT :lim"
            ),
            params,
        )
    ).all()
    linked = await updates_service.findings_by_package(conn, org_id, None, group_id)
    by_cve = await updates_service.findings_by_cve(conn, org_id, None, group_id)
    out = []
    for r in rows[:ROW_LIMIT]:
        if r.cve_ids:
            clears, related = updates_service.link_cves(list(r.cve_ids), r.agent_id, by_cve), 0
        else:
            clears, related = updates_service.link(r.available_version, linked.get((r.agent_id, r.name), []), r.manager)
        worst = max(clears, key=lambda c: updates_service.SEVERITY_RANK.get(c.severity_label, 0), default=None)
        out.append([
            r.machine, r.os_type, r.name, r.title, r.arch or None, r.installed_version, r.available_version, r.is_security,
            r.severity, "yes" if r.reboot_required else ("no" if r.reboot_required is False else None),
            len(clears), worst.severity_label if worst else None, " ".join(c.cve_id for c in clears[:10]) or None,
            related, r.repo, r.checked_at,
        ])  # fmt: skip
    return Report(
        "updates",
        ["machine", "os", "package", "title", "arch", "installed_version", "available_version", "security_update",
         "microsoft_severity", "restart_needed", "findings_cleared", "worst_cleared", "cves_cleared", "other_open_findings", "source", "checked"],
        out,
        len(rows) > ROW_LIMIT,
    )  # fmt: skip


async def build(
    conn: AsyncConnection, org_id: UUID, report_type: str, group_id: UUID | None = None, period_days: int = 90
) -> Report:
    if report_type == "vulnerabilities":
        return await _vulnerabilities(conn, org_id, group_id)
    if report_type == "machines":
        return await _machines(conn, org_id, group_id)
    if report_type == "software":
        return await _software(conn, org_id, group_id)
    if report_type == "hardware":
        return await _hardware(conn, org_id, group_id)
    if report_type == "updates":
        return await _updates(conn, org_id, group_id)
    if report_type == "remediation":
        return await _remediation(conn, org_id, group_id, period_days)
    raise ValueError(f"unknown report type {report_type!r}")
