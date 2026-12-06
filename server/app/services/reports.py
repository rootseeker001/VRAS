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

from app.services import sla
from app.services.groups import add_group_filter

TYPES = {
    "vulnerabilities": "Open vulnerabilities",
    "machines": "Machines and their open findings",
    "software": "Installed software",
    "remediation": "Remediation deadlines and time to fix",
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


async def build(
    conn: AsyncConnection, org_id: UUID, report_type: str, group_id: UUID | None = None, period_days: int = 90
) -> Report:
    if report_type == "vulnerabilities":
        return await _vulnerabilities(conn, org_id, group_id)
    if report_type == "machines":
        return await _machines(conn, org_id, group_id)
    if report_type == "software":
        return await _software(conn, org_id, group_id)
    if report_type == "remediation":
        return await _remediation(conn, org_id, group_id, period_days)
    raise ValueError(f"unknown report type {report_type!r}")
