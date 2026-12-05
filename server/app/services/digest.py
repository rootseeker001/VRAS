"""Weekly summary e-mail for each organization's admins."""

import logging
from html import escape

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from app.config import Settings
from app.services.notifier import send_email

log = logging.getLogger(__name__)

TOP_N = 10


async def org_summary(conn: AsyncConnection, org_id) -> dict:
    counts = (
        await conn.execute(
            text(
                """SELECT count(*) FILTER (WHERE severity_label = 'CRITICAL') AS critical,
                          count(*) FILTER (WHERE severity_label = 'HIGH') AS high
                   FROM risk_scores WHERE org_id = :o AND status = 'open'"""
            ),
            {"o": org_id},
        )
    ).one()
    stale = (
        await conn.execute(
            text(
                """SELECT count(*) FROM agents WHERE org_id = :o AND is_active
                   AND (last_seen_at IS NULL OR last_seen_at < NOW() - INTERVAL '48 hours')"""
            ),
            {"o": org_id},
        )
    ).scalar_one()
    machines = (
        await conn.execute(text("SELECT count(*) FROM agents WHERE org_id = :o AND is_active"), {"o": org_id})
    ).scalar_one()
    top = await conn.execute(
        text(
            """SELECT r.cve_id, max(r.final_score) AS score, count(DISTINCT r.agent_id) AS machines,
                      (array_agg(r.severity_label ORDER BY r.final_score DESC))[1] AS severity
               FROM risk_scores r WHERE r.org_id = :o AND r.status = 'open'
               GROUP BY r.cve_id ORDER BY max(r.final_score) DESC, count(DISTINCT r.agent_id) DESC, r.cve_id
               LIMIT :n"""
        ),
        {"o": org_id, "n": TOP_N},
    )
    return {
        "critical": counts.critical,
        "high": counts.high,
        "stale": stale,
        "machines": machines,
        "top": [dict(r._mapping) for r in top],
    }


def build_email(org_name: str, s: dict, dashboard_url: str) -> tuple[str, str]:
    subject = f"[VRAS] Weekly summary for {org_name}: {s['critical']} critical, {s['high']} high"
    rows = "".join(
        f"<tr><td>{escape(t['severity'])}</td><td>{escape(t['cve_id'])}</td><td>{float(t['score']):.1f}</td>"
        f"<td>{t['machines']}</td></tr>"
        for t in s["top"]
    )
    table = (
        "<table border='1' cellpadding='4' cellspacing='0'><tr><th>Severity</th><th>CVE</th><th>Score</th>"
        f"<th>Machines</th></tr>{rows}</table>"
        if rows
        else "<p>No open findings. Nice work.</p>"
    )
    stale = (
        f"<p><b>{s['stale']}</b> machine(s) have not reported for over 48 hours; their results may be out of date.</p>"
        if s["stale"]
        else ""
    )
    html = (
        f"<p>Weekly summary for <b>{escape(org_name)}</b> ({s['machines']} machines).</p>"
        f"<p>Open findings: <b>{s['critical']}</b> critical, <b>{s['high']}</b> high.</p>{stale}{table}"
        f"<p><a href='{escape(dashboard_url)}'>Open the dashboard</a>. "
        "You can switch this e-mail off under Settings, Organization.</p>"
    )
    return subject, html


async def send_weekly_digests(engine: AsyncEngine, settings: Settings) -> int:
    """Returns how many e-mails the provider accepted."""
    async with engine.connect() as conn:
        orgs = (
            await conn.execute(
                text(
                    """SELECT o.id, o.name,
                              COALESCE(array_agg(m.email) FILTER (WHERE m.role = 'admin' AND m.email IS NOT NULL), '{}') AS admins
                       FROM organizations o LEFT JOIN org_members m ON m.org_id = o.id
                       WHERE o.weekly_digest AND o.suspended_at IS NULL GROUP BY o.id"""
                )
            )
        ).all()
        sent = 0
        for org in orgs:
            if not org.admins:
                continue
            subject, html = build_email(org.name, await org_summary(conn, org.id), settings.dashboard_url)
            if await send_email(settings, list(org.admins), subject, html):
                sent += 1
    return sent
