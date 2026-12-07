"""Scheduled reports: which are due, and e-mailing them.

`python -m app.cli send-reports` runs once a day from GitHub Actions (04:00 UTC). A report is due when
its frequency matches today's UTC date and it has not already been sent today. A failed send is retried
the next time the job runs (for example when you press "Run workflow" again), and the reason is kept.
"""

import logging
from datetime import date, datetime, timezone
from html import escape
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from app.config import Settings
from app.services import partners, reports
from app.services.notifier import email_configured, send_email
from app.services.partners import Branding

log = logging.getLogger(__name__)

MAX_SCHEDULES = 20
MAX_RECIPIENTS = 10
COLUMNS = """id, org_id, name, report_type, group_id, period_days, frequency, weekday, day_of_month,
             recipients, is_active, created_at, last_sent_on, last_attempt_at, last_error"""


def is_due(row, today: date) -> bool:
    if not row.is_active or row.frequency == "none" or row.last_sent_on == today:
        return False
    if row.frequency == "daily":
        return True
    if row.frequency == "weekly":
        return today.weekday() == row.weekday
    return today.day == row.day_of_month  # monthly


async def members_among(conn: AsyncConnection, org_id: UUID, emails: list[str]) -> tuple[list[str], list[str]]:
    """(people who are in the organization, addresses that are not). Reports go only to members."""
    known = {
        r[0]
        for r in await conn.execute(
            text("SELECT lower(email) FROM org_members WHERE org_id = :o AND email IS NOT NULL"), {"o": org_id}
        )
    }
    wanted = [e.lower() for e in dict.fromkeys(emails)]
    return [e for e in wanted if e in known], [e for e in wanted if e not in known]


def build_message(row, group_name: str | None, report: reports.Report, dashboard_url: str, branding: Branding | None = None) -> tuple[str, str, str]:
    """(subject, html, attachment name). A partner's client gets the partner's name and colour; the credit line is optional."""
    label = reports.TYPES[row.report_type]
    today = datetime.now(timezone.utc).date().isoformat()
    scope = f" ({group_name})" if group_name else ""
    subject = f"[{branding.display_name if branding else 'VRAS'}] {row.name}: {len(report.rows)} row(s)"
    note = (
        f"<p><b>The file holds the first {len(report.rows):,} rows only.</b> Narrow the report to a group to get the rest.</p>"
        if report.truncated
        else ""
    )
    html = (
        f"<p>Your scheduled report <b>{escape(row.name)}</b>{escape(scope)} is attached as a CSV file.</p>"
        f"<p>{escape(label)} · {len(report.rows):,} row(s) · made {today} (UTC).</p>{note}"
        f"<p><a href='{escape(dashboard_url)}'>Open the dashboard</a>. "
        "Admins can change or stop this report under Saved reports.</p>"
    )
    if branding is not None:
        head = f"<p style='font-size:16px;font-weight:bold;color:{escape(branding.accent)};margin:0 0 12px'>{escape(branding.display_name)}</p>"
        credit = "" if branding.hide_credit else "<p style='font-size:11px;color:#64748b'>Powered by VRAS</p>"
        html = head + html + credit
    slug = "".join(c if c.isalnum() else "-" for c in row.name.lower()).strip("-")[:40] or row.report_type
    return subject, html, f"vras-{slug}-{today}.csv"


async def send_report(conn: AsyncConnection, settings: Settings, row) -> tuple[bool, str]:
    """E-mail one saved report to the members listed on it. Returns (ok, short reason)."""
    if not email_configured(settings):
        return False, "E-mail is not set up on the server (no SMTP or Resend settings)."
    to, gone = await members_among(conn, row.org_id, list(row.recipients))
    if not to:
        return False, "None of the recipients is a member of the organization any more."
    group_name = None
    if row.group_id is not None:
        group_name = (
            await conn.execute(
                text("SELECT name FROM machine_groups WHERE id = :g AND org_id = :o"), {"g": row.group_id, "o": row.org_id}
            )
        ).scalar_one_or_none()
    report = await reports.build(conn, row.org_id, row.report_type, row.group_id, row.period_days)
    subject, html, filename = build_message(row, group_name, report, settings.dashboard_url, await partners.branding_for_org(conn, row.org_id))
    ok = await send_email(settings, to, subject, html, attachments=[(filename, report.csv_bytes(), "text/csv")])
    if not ok:
        return False, "The e-mail provider did not accept the message. Check the SMTP settings and the server log."
    return True, f"Sent to {len(to)} {'person' if len(to) == 1 else 'people'}" + (
        f"; skipped {len(gone)} who {'is' if len(gone) == 1 else 'are'} no longer in the organization" if gone else ""
    )


async def record_result(conn: AsyncConnection, schedule_id: UUID, ok: bool, detail: str, today: date) -> None:
    await conn.execute(
        text(
            """UPDATE report_schedules SET last_attempt_at = now(), last_error = :err,
                      last_sent_on = CASE WHEN :ok THEN CAST(:today AS date) ELSE last_sent_on END
               WHERE id = :i"""
        ),
        {"i": schedule_id, "ok": ok, "err": None if ok else detail[:300], "today": today},
    )


async def send_due_reports(engine: AsyncEngine, settings: Settings, today: date | None = None) -> tuple[int, int]:
    """Sends every report due today. Returns (sent, failed)."""
    today = today or datetime.now(timezone.utc).date()
    async with engine.connect() as conn:
        rows = (
            await conn.execute(
                text(
                    f"""SELECT {', '.join('s.' + c.strip() for c in COLUMNS.split(','))}
                        FROM report_schedules s JOIN organizations o ON o.id = s.org_id
                        WHERE s.is_active AND s.frequency <> 'none' AND o.suspended_at IS NULL
                        ORDER BY s.created_at, s.id"""
                )
            )
        ).all()
    sent = failed = 0
    for row in (r for r in rows if is_due(r, today)):
        try:
            async with engine.begin() as conn:
                ok, detail = await send_report(conn, settings, row)
                await record_result(conn, row.id, ok, detail, today)
        except Exception as exc:  # one broken report must not stop the others
            log.exception("scheduled report %s failed", row.id)
            ok, detail = False, f"Unexpected error: {type(exc).__name__}"
            async with engine.begin() as conn:
                await record_result(conn, row.id, False, detail, today)
        sent += ok
        failed += not ok
        if not ok:
            log.error("Scheduled report %s (%s) not sent: %s", row.name, row.id, detail)
    return sent, failed
