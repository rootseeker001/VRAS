"""Remediation deadlines (SLAs) and the evidence report built from finding_history.

Rules, stated plainly:
  * A finding's deadline = first seen + the days for its severity, or the CISA-listed days when the
    finding is on CISA's known-exploited list and that is shorter.
  * "Time to fix" counts findings closed as `fixed` (the software was updated or removed) or
    `resolved` (a person marked it done). Findings closed as false positive, "no longer matches"
    (the vulnerability data changed) or "machine removed" were not remediated and are listed apart.
  * Findings that were already open when history tracking began have an ESTIMATED first-seen time
    (a lower bound). They are left out of time-to-fix and "within deadline" figures, because the
    true time is longer than recorded. For open findings the estimate can only understate the age,
    so an overdue verdict is still certain; they are counted and flagged.
  * Percentiles are exact (percentile_cont over the measured findings), in days.
"""

from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.services.groups import add_group_filter

DEFAULTS = {"critical_days": 7, "high_days": 30, "medium_days": 90, "low_days": 180, "kev_days": 14}
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
WORST_LIMIT = 25
EXPORT_LIMIT = 50_000


async def get_policy(conn: AsyncConnection, org_id: UUID) -> dict:
    row = (
        await conn.execute(
            text("SELECT critical_days, high_days, medium_days, low_days, kev_days FROM sla_policies WHERE org_id = :o"),
            {"o": org_id},
        )
    ).first()
    if row is None:
        return {**DEFAULTS, "is_default": True}
    return {**{k: getattr(row, k) for k in DEFAULTS}, "is_default": False}


def days_for(severity: str, kev: bool, policy: dict) -> int:
    base = policy[{"CRITICAL": "critical_days", "HIGH": "high_days", "MEDIUM": "medium_days"}.get(severity, "low_days")]
    return min(base, policy["kev_days"]) if kev else base


# Every query starts from the same view of the history: each finding with its deadline.
_PREFIX = """
WITH h AS (
    SELECT f.id, f.cve_id, f.hostname, f.package_name, f.package_version, f.severity_label, f.first_seen_at,
           f.first_seen_estimated, f.closed_at, f.closed_reason,
           CASE WHEN f.closed_at IS NULL
                THEN (f.was_kev OR EXISTS (SELECT 1 FROM exploit_references x WHERE x.cve_id = f.cve_id AND x.source = 'cisa_kev'))
                ELSE f.was_kev END AS kev
    FROM finding_history f
    WHERE f.org_id = :org {group}
), s AS (
    SELECT h.*, LEAST(
               CASE h.severity_label WHEN 'CRITICAL' THEN CAST(:dc AS integer) WHEN 'HIGH' THEN CAST(:dh AS integer)
                                     WHEN 'MEDIUM' THEN CAST(:dm AS integer) ELSE CAST(:dl AS integer) END,
               CASE WHEN h.kev THEN CAST(:dk AS integer) END) AS sla_days
    FROM h
), t AS (
    SELECT s.*, s.first_seen_at + make_interval(days => s.sla_days) AS due_at,
           extract(epoch FROM COALESCE(s.closed_at, now()) - s.first_seen_at) / 86400.0 AS days_open
    FROM s
)
"""


def _query(body: str, org_id: UUID, policy: dict, group_id: UUID | None, **extra) -> tuple:
    where: list[str] = []
    params: dict = {
        "org": org_id, "dc": policy["critical_days"], "dh": policy["high_days"], "dm": policy["medium_days"],
        "dl": policy["low_days"], "dk": policy["kev_days"], **extra,
    }  # fmt: skip
    add_group_filter(where, params, "f.agent_id", group_id)
    return text(_PREFIX.format(group=("AND " + where[0]) if where else "") + body), params


def _r1(x) -> float | None:
    return None if x is None else round(float(x), 1)


async def overdue_count(conn: AsyncConnection, org_id: UUID, group_id: UUID | None = None) -> int:
    policy = await get_policy(conn, org_id)
    sql, params = _query("SELECT count(*) FROM t WHERE closed_at IS NULL AND now() > due_at", org_id, policy, group_id)
    return (await conn.execute(sql, params)).scalar_one()


async def remediation_report(conn: AsyncConnection, org_id: UUID, days: int, group_id: UUID | None) -> dict:
    policy = await get_policy(conn, org_id)

    def q(body, **extra):
        return _query(body, org_id, policy, group_id, **extra)

    # ---- open now
    sql, params = q(
        """SELECT severity_label, count(*) AS open_count,
                  count(*) FILTER (WHERE now() > due_at) AS breached,
                  count(*) FILTER (WHERE first_seen_estimated) AS estimated,
                  max(days_open) AS oldest
           FROM t WHERE closed_at IS NULL GROUP BY severity_label"""
    )
    by_sev = {r.severity_label: r for r in await conn.execute(sql, params)}
    open_rows = [
        {
            "severity": sev,
            "open": by_sev[sev].open_count if sev in by_sev else 0,
            "breached": by_sev[sev].breached if sev in by_sev else 0,
            "oldest_days": _r1(by_sev[sev].oldest) if sev in by_sev else None,
            "deadline_days": policy[{"CRITICAL": "critical_days", "HIGH": "high_days", "MEDIUM": "medium_days", "LOW": "low_days"}[sev]],
        }
        for sev in SEVERITIES
    ]  # fmt: skip
    sql, params = q(
        """SELECT cve_id, hostname, package_name, package_version, severity_label, kev, first_seen_at,
                  first_seen_estimated, due_at, days_open, sla_days,
                  extract(epoch FROM now() - due_at) / 86400.0 AS days_overdue
           FROM t WHERE closed_at IS NULL AND now() > due_at
           ORDER BY now() - due_at DESC, cve_id, id LIMIT :lim""",
        lim=WORST_LIMIT,
    )
    worst = [
        {
            "cve_id": r.cve_id, "hostname": r.hostname, "package": f"{r.package_name} {r.package_version or ''}".strip(),
            "severity": r.severity_label, "kev": r.kev, "first_seen_at": r.first_seen_at,
            "first_seen_estimated": r.first_seen_estimated, "due_at": r.due_at, "days_open": _r1(r.days_open),
            "deadline_days": r.sla_days, "days_overdue": _r1(r.days_overdue),
        }
        for r in await conn.execute(sql, params)
    ]  # fmt: skip

    # ---- closed in the period (one row per severity, plus the total where severity_label is NULL)
    sql, params = q(
        """SELECT severity_label,
                  count(*) AS total,
                  count(*) FILTER (WHERE closed_reason = 'fixed') AS fixed,
                  count(*) FILTER (WHERE closed_reason = 'resolved') AS resolved,
                  count(*) FILTER (WHERE closed_reason = 'false_positive') AS false_positive,
                  count(*) FILTER (WHERE closed_reason IN ('no_longer_matches', 'machine_removed')) AS other,
                  count(*) FILTER (WHERE closed_reason IN ('fixed', 'resolved') AND NOT first_seen_estimated) AS measured,
                  count(*) FILTER (WHERE closed_reason IN ('fixed', 'resolved') AND NOT first_seen_estimated
                                     AND closed_at <= due_at) AS within,
                  percentile_cont(0.5) WITHIN GROUP (ORDER BY days_open)
                      FILTER (WHERE closed_reason IN ('fixed', 'resolved') AND NOT first_seen_estimated) AS median,
                  percentile_cont(0.9) WITHIN GROUP (ORDER BY days_open)
                      FILTER (WHERE closed_reason IN ('fixed', 'resolved') AND NOT first_seen_estimated) AS p90
           FROM t WHERE closed_at IS NOT NULL AND closed_at >= now() - make_interval(days => :period)
           GROUP BY GROUPING SETS ((severity_label), ())""",
        period=days,
    )
    closed = {r.severity_label: r for r in await conn.execute(sql, params)}

    def closed_row(r) -> dict:
        if r is None:
            return {"total": 0, "fixed": 0, "resolved": 0, "false_positive": 0, "other": 0, "measured": 0,
                    "within_deadline": 0, "median_days": None, "p90_days": None}  # fmt: skip
        return {
            "total": r.total, "fixed": r.fixed, "resolved": r.resolved, "false_positive": r.false_positive,
            "other": r.other, "measured": r.measured, "within_deadline": r.within,
            "median_days": _r1(r.median), "p90_days": _r1(r.p90),
        }  # fmt: skip

    # ---- week by week
    sql, params = q(
        """, w AS (SELECT generate_series(date_trunc('week', now() - make_interval(days => :period)),
                                          date_trunc('week', now()), interval '1 week') AS ws)
           SELECT w.ws::date AS week,
                  (SELECT count(*) FROM t WHERE NOT first_seen_estimated
                      AND first_seen_at >= w.ws AND first_seen_at < w.ws + interval '1 week') AS opened,
                  (SELECT count(*) FROM t WHERE closed_reason IN ('fixed', 'resolved')
                      AND closed_at >= w.ws AND closed_at < w.ws + interval '1 week') AS closed
           FROM w ORDER BY w.ws""",
        period=days,
    )
    weekly = [{"week": r.week, "opened": r.opened, "closed": r.closed} for r in await conn.execute(sql, params)]

    # ---- coverage
    cov_where = ["a.org_id = :o", "a.is_active"]
    cov_params: dict = {"o": org_id}
    add_group_filter(cov_where, cov_params, "a.id", group_id)
    cov = (
        await conn.execute(
            text(
                """SELECT count(*) AS machines,
                          count(*) FILTER (WHERE a.last_seen_at > now() - interval '48 hours') AS reporting
                   FROM agents a WHERE """
                + " AND ".join(cov_where)
            ),
            cov_params,
        )
    ).one()

    sql, params = q(
        """SELECT count(*) FILTER (WHERE closed_at IS NULL AND first_seen_estimated) AS open_estimated,
                  min(first_seen_at) FILTER (WHERE NOT first_seen_estimated) AS tracking_since
           FROM t"""
    )
    meta = (await conn.execute(sql, params)).one()

    return {
        "period_days": days,
        "policy": policy,
        "coverage": {"machines": cov.machines, "reporting": cov.reporting, "silent": cov.machines - cov.reporting},
        "open": {
            "total": sum(r["open"] for r in open_rows),
            "breached": sum(r["breached"] for r in open_rows),
            "already_open_at_start": meta.open_estimated,
            "by_severity": open_rows,
            "worst": worst,
        },
        "closed": {
            **closed_row(closed.get(None)),
            "by_severity": [{"severity": sev, **closed_row(closed.get(sev))} for sev in SEVERITIES],
        },
        "weekly": weekly,
        "tracking_since": meta.tracking_since,
    }


async def export_rows(conn: AsyncConnection, org_id: UUID, days: int, group_id: UUID | None) -> tuple[list[dict], bool]:
    """Findings open now or closed in the period, one row each. Returns (rows, truncated)."""
    policy = await get_policy(conn, org_id)
    sql, params = _query(
        """SELECT cve_id, hostname, package_name, package_version, severity_label, kev, first_seen_at,
                  first_seen_estimated, closed_at, closed_reason, days_open, sla_days, due_at,
                  CASE WHEN COALESCE(closed_at, now()) > due_at THEN 'late' ELSE 'on time' END AS verdict
           FROM t WHERE closed_at IS NULL OR closed_at >= now() - make_interval(days => :period)
           ORDER BY first_seen_at, cve_id, id LIMIT :lim""",
        org_id, policy, group_id, period=days, lim=EXPORT_LIMIT + 1,
    )  # fmt: skip
    rows = (await conn.execute(sql, params)).all()
    out = [
        {
            "cve_id": r.cve_id, "hostname": r.hostname, "package": r.package_name, "version": r.package_version,
            "severity": r.severity_label, "kev": r.kev, "first_seen_at": r.first_seen_at,
            "first_seen_estimated": r.first_seen_estimated, "closed_at": r.closed_at, "closed_reason": r.closed_reason,
            "days_open": _r1(r.days_open), "deadline_days": r.sla_days, "due_at": r.due_at, "verdict": r.verdict,
        }
        for r in rows[:EXPORT_LIMIT]
    ]  # fmt: skip
    return out, len(rows) > EXPORT_LIMIT
