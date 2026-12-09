"""Saved reports: download them, or have them e-mailed to colleagues on a schedule."""

from datetime import datetime, timezone
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.config import Settings, get_settings
from app.db import get_conn
from app.deps import OrgCtx, current_org, require_export, require_role
from app.errors import ApiError
from app.schemas.api import ReportType, SavedReportIn, SavedReportOut, SavedReportSendResult
from app.services import audit, report_schedules, reports
from app.services.groups import require_group

router = APIRouter(tags=["Reports"])

_SELECT = """SELECT s.id, s.org_id, s.name, s.report_type, s.group_id, g.name AS group_name, s.period_days, s.frequency,
                    s.weekday, s.day_of_month, s.recipients, s.is_active, s.created_at, s.last_sent_on,
                    s.last_attempt_at, s.last_error
             FROM report_schedules s LEFT JOIN machine_groups g ON g.id = s.group_id AND g.org_id = s.org_id"""


def _out(r) -> SavedReportOut:
    return SavedReportOut(**{k: getattr(r, k) for k in SavedReportOut.model_fields})


async def _one(conn: AsyncConnection, org: OrgCtx, report_id: UUID):
    row = (
        await conn.execute(text(_SELECT + " WHERE s.id = :i AND s.org_id = :o"), {"i": report_id, "o": org.org_id})
    ).first()
    if row is None:
        raise ApiError(404, "REPORT_NOT_FOUND", "Saved report not found")
    return row


async def _check(conn: AsyncConnection, org: OrgCtx, body: SavedReportIn) -> list[str]:
    """Group must exist here; recipients must be members. Returns the recipients, lower-cased and de-duplicated."""
    if body.group_id is not None:
        await require_group(conn, org.org_id, body.group_id)
    members, outsiders = await report_schedules.members_among(conn, org.org_id, [str(e) for e in body.recipients])
    if outsiders:
        raise ApiError(
            422,
            "RECIPIENT_NOT_MEMBER",
            "Reports can only be sent to people in your organization. Invite them first: " + ", ".join(outsiders),
        )
    return members


def _csv_response(report: reports.Report, report_type: str) -> Response:
    today = datetime.now(timezone.utc).date().isoformat()
    return Response(
        content=report.csv_bytes(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="vras-{report_type}-{today}.csv"', "Cache-Control": "no-store"},
    )


@router.get("/saved-reports", response_model=list[SavedReportOut])
async def list_saved_reports(
    org: OrgCtx = Depends(current_org), conn: AsyncConnection = Depends(get_conn, scope="function")
) -> list[SavedReportOut]:
    rows = await conn.execute(text(_SELECT + " WHERE s.org_id = :o ORDER BY s.created_at, s.id"), {"o": org.org_id})
    return [_out(r) for r in rows]


@router.post("/saved-reports", response_model=SavedReportOut, status_code=201)
async def create_saved_report(
    body: SavedReportIn,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> SavedReportOut:
    recipients = await _check(conn, org, body)
    count = (
        await conn.execute(text("SELECT count(*) FROM report_schedules WHERE org_id = :o"), {"o": org.org_id})
    ).scalar_one()
    if count >= report_schedules.MAX_SCHEDULES:
        raise ApiError(409, "TOO_MANY_REPORTS", f"At most {report_schedules.MAX_SCHEDULES} saved reports per organization")
    new_id = (
        await conn.execute(
            text(
                """INSERT INTO report_schedules (org_id, name, report_type, group_id, period_days, frequency, weekday,
                                                 day_of_month, recipients, is_active, created_by)
                   VALUES (:o, :n, :t, :g, :p, :f, :w, :d, CAST(:r AS text[]), :a, :by) RETURNING id"""
            ),
            {
                "o": org.org_id, "n": body.name, "t": body.report_type, "g": body.group_id, "p": body.period_days,
                "f": body.frequency, "w": body.weekday, "d": body.day_of_month, "r": recipients, "a": body.is_active,
                "by": org.user_id,
            },
        )  # fmt: skip
    ).scalar_one()
    await audit.record(
        conn, org.org_id, org.user_id, org.email, "report.create", str(new_id),
        {"name": body.name, "report_type": body.report_type, "frequency": body.frequency},
    )  # fmt: skip
    return _out(await _one(conn, org, new_id))


@router.put("/saved-reports/{report_id}", response_model=SavedReportOut)
async def update_saved_report(
    report_id: UUID,
    body: SavedReportIn,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> SavedReportOut:
    await _one(conn, org, report_id)
    recipients = await _check(conn, org, body)
    await conn.execute(
        text(
            """UPDATE report_schedules SET name = :n, report_type = :t, group_id = :g, period_days = :p, frequency = :f,
                      weekday = :w, day_of_month = :d, recipients = CAST(:r AS text[]), is_active = :a
               WHERE id = :i AND org_id = :o"""
        ),
        {
            "i": report_id, "o": org.org_id, "n": body.name, "t": body.report_type, "g": body.group_id,
            "p": body.period_days, "f": body.frequency, "w": body.weekday, "d": body.day_of_month,
            "r": recipients, "a": body.is_active,
        },
    )  # fmt: skip
    await audit.record(
        conn, org.org_id, org.user_id, org.email, "report.update", str(report_id),
        {"name": body.name, "report_type": body.report_type, "frequency": body.frequency},
    )  # fmt: skip
    return _out(await _one(conn, org, report_id))


@router.delete("/saved-reports/{report_id}", status_code=204)
async def delete_saved_report(
    report_id: UUID,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> Response:
    row = await _one(conn, org, report_id)
    await conn.execute(text("DELETE FROM report_schedules WHERE id = :i AND org_id = :o"), {"i": report_id, "o": org.org_id})
    await audit.record(conn, org.org_id, org.user_id, org.email, "report.delete", str(report_id), {"name": row.name})
    return Response(status_code=204)


@router.get("/saved-reports/{report_id}/download")
async def download_saved_report(
    report_id: UUID,
    org: OrgCtx = Depends(require_export),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> Response:
    row = await _one(conn, org, report_id)
    report = await reports.build(conn, org.org_id, row.report_type, row.group_id, row.period_days)
    return _csv_response(report, row.report_type)


@router.post("/saved-reports/{report_id}/send", response_model=SavedReportSendResult)
async def send_saved_report_now(
    report_id: UUID,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
    settings: Settings = Depends(get_settings),
) -> SavedReportSendResult:
    """E-mail the report to its recipients now (also works for a report that has no schedule)."""
    row = await _one(conn, org, report_id)
    ok, detail = await report_schedules.send_report(conn, settings, row)
    await audit.record(conn, org.org_id, org.user_id, org.email, "report.send", str(report_id), {"name": row.name, "ok": ok})
    return SavedReportSendResult(ok=ok, detail=detail)


@router.get("/reports/download")
async def download_report(
    report_type: ReportType,
    group_id: UUID | None = None,
    days: int = Query(default=90, ge=7, le=400),
    org: OrgCtx = Depends(require_export),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> Response:
    """A report as a CSV file, without saving it."""
    if group_id is not None:
        await require_group(conn, org.org_id, group_id)
    return _csv_response(await reports.build(conn, org.org_id, report_type, group_id, days), report_type)
