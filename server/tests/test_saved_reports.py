"""Saved reports: downloading them, the schedule rules, and the daily e-mail job."""

import csv
import io
from datetime import date

import pytest
from sqlalchemy import text

from app.config import Settings
from app.services import report_schedules, reports
from tests.helpers import add_member, onboard, pkg, register_machine, submit
from tests.test_distro_pipeline import add_cve
from tests.test_groups import MISSING, call, make_group

API = "/api/v1"
MONDAY = date(2026, 12, 7)  # a Monday
TUESDAY = date(2026, 12, 8)
CONFIGURED = Settings(smtp_host="smtp.example.com", smtp_user="u@example.com", smtp_password="x")


def rows_of(resp) -> list[list[str]]:
    assert resp.status_code == 200, resp.text
    assert resp.headers["content-type"].startswith("text/csv")
    return list(csv.reader(io.StringIO(resp.content.decode("utf-8-sig"))))


def body(**over) -> dict:
    return {"name": "Weekly vulnerabilities", "report_type": "vulnerabilities", **over}


@pytest.fixture
def outbox(monkeypatch):
    sent = []

    async def fake(settings, to, subject, html, client=None, attachments=None):
        sent.append({"to": to, "subject": subject, "html": html, "attachments": attachments})
        return True

    monkeypatch.setattr(report_schedules, "send_email", fake)
    return sent


async def fleet(client, db):
    await add_cve(db, "CVE-2099-0901", "acme", "widget", "3.0")
    admin = await onboard(client)
    web1 = await register_machine(client, admin, "web-01", os_version="CentOS Linux 7")
    web2 = await register_machine(client, admin, "web-02", os_version="CentOS Linux 7")
    await submit(client, web1, [pkg("widget", "1.0-1", source="rpm")])
    await submit(client, web2, [pkg("widget", "4.0-1", source="rpm"), pkg("bash", "5.0", source="rpm")])
    return admin, web1["agent_id"], web2["agent_id"]


# ------------------------------------------------------------------ the report contents


async def test_every_report_type_downloads_as_csv_with_a_header_row(client, db):
    admin, web1, _ = await fleet(client, db)
    expect = {
        "vulnerabilities": ("machine", 1),  # one open finding, on web-01
        "machines": ("machine", 2),
        "software": ("machine", 3),  # widget x2 + bash
        "remediation": ("cve", 1),
    }
    for kind, (first_col, n) in expect.items():
        got = rows_of(await client.get(f"{API}/reports/download?report_type={kind}", headers=admin.h))
        assert got[0][0] == first_col and len(got) - 1 == n, (kind, got)


async def test_the_vulnerability_report_lists_what_a_person_needs_to_act(client, db):
    admin, *_ = await fleet(client, db)
    head, row = rows_of(await client.get(f"{API}/reports/download?report_type=vulnerabilities", headers=admin.h))
    r = dict(zip(head, row))
    assert (r["machine"], r["cve"], r["software"], r["version"]) == ("web-01", "CVE-2099-0901", "widget", "1.0-1")
    assert r["severity"] == "HIGH" and r["fixed_in"] and r["known_exploited"] == "no"


async def test_the_machine_report_counts_open_findings_by_severity(client, db):
    admin, *_ = await fleet(client, db)
    head, *rows = rows_of(await client.get(f"{API}/reports/download?report_type=machines", headers=admin.h))
    by = {dict(zip(head, r))["machine"]: dict(zip(head, r)) for r in rows}
    assert by["web-01"]["high"] == "1" and by["web-02"]["high"] == "0" and by["web-02"]["reporting"] == "yes"


async def test_a_group_narrows_every_report_type(client, db):
    admin, web1, _ = await fleet(client, db)
    g = await make_group(client, admin, "Prod", [web1])
    for kind, n in (("vulnerabilities", 1), ("machines", 1), ("software", 1), ("remediation", 1)):
        got = rows_of(await client.get(f"{API}/reports/download?report_type={kind}&group_id={g['id']}", headers=admin.h))
        assert len(got) - 1 == n, kind
    await call(client, admin, "GET", f"/reports/download?report_type=machines&group_id={MISSING}", 404)


async def test_a_spreadsheet_cannot_be_tricked_into_running_a_machine_name(client, db):
    admin = await onboard(client)
    agent = await register_machine(client, admin, "=HYPERLINK(1)", os_version="CentOS Linux 7")
    await submit(client, agent, [pkg("bash", "5.0", source="rpm")])
    got = rows_of(await client.get(f"{API}/reports/download?report_type=software", headers=admin.h))
    assert got[1][0] == "'=HYPERLINK(1)"


def test_csv_cells_are_escaped_and_typed():
    r = reports.Report("software", ["a", "b", "c", "d", "e"], [["-1+1", True, None, 3.14159, 'say "hi", ok']], False)
    (head, row) = list(csv.reader(io.StringIO(r.csv_bytes().decode("utf-8-sig"))))
    assert row == ["'-1+1", "yes", "", "3.1", 'say "hi", ok']


async def test_analysts_can_download_but_viewers_and_other_organizations_cannot(client, db):
    admin, *_ = await fleet(client, db)
    viewer = await add_member(db, admin.org_id, "viewer", "v@example.com")
    analyst = await add_member(db, admin.org_id, "analyst", "a@example.com")
    assert (await client.get(f"{API}/reports/download?report_type=software", headers=viewer.h)).status_code == 403
    assert len(rows_of(await client.get(f"{API}/reports/download?report_type=software", headers=analyst.h))) == 4
    other = await onboard(client, "Other")
    assert len(rows_of(await client.get(f"{API}/reports/download?report_type=software", headers=other.h))) == 1  # header only
    bad = await client.get(f"{API}/reports/download?report_type=secrets", headers=admin.h)
    assert bad.status_code == 422


# ------------------------------------------------------------------ saving reports


async def test_an_admin_saves_edits_and_deletes_a_report(client, db):
    admin, web1, _ = await fleet(client, db)
    group = await make_group(client, admin, "Prod", [web1])
    made = await call(client, admin, "POST", "/saved-reports", 201, json=body(group_id=group["id"]))
    assert made["group_name"] == "Prod" and made["frequency"] == "none" and made["recipients"] == []
    changed = await call(client, admin, "PUT", f"/saved-reports/{made['id']}", 200,
                         json=body(name="Renamed", report_type="software", frequency="daily", recipients=["Admin@Example.com"]))  # fmt: skip
    assert changed["name"] == "Renamed" and changed["group_id"] is None and changed["recipients"] == ["admin@example.com"]
    assert len(await call(client, admin, "GET", "/saved-reports", 200)) == 1
    await call(client, admin, "DELETE", f"/saved-reports/{made['id']}", 204)
    assert await call(client, admin, "GET", "/saved-reports", 200) == []
    actions = [e["action"] for e in (await client.get(f"{API}/org/audit", headers=admin.h)).json()["items"]]
    assert {"report.create", "report.update", "report.delete"} <= set(actions)


async def test_the_schedule_must_make_sense(client, db):
    admin = await onboard(client)
    me = ["admin@example.com"]
    bad = [
        body(frequency="weekly", recipients=me),  # no weekday
        body(frequency="daily", weekday=1, recipients=me),  # weekday on a daily report
        body(frequency="monthly", recipients=me),  # no day
        body(frequency="monthly", day_of_month=31, recipients=me),
        body(frequency="weekly", weekday=7, recipients=me),
        body(frequency="daily"),  # nobody to send to
        body(report_type="payroll"),
        body(name="  "),
        body(period_days=3),
        body(recipients=["not-an-email"]),
        body(recipients=[f"p{i}@example.com" for i in range(11)]),
    ]
    for b in bad:
        resp = await client.post(f"{API}/saved-reports", json=b, headers=admin.h)
        assert resp.status_code == 422, (b, resp.text)


async def test_reports_can_only_go_to_people_in_the_organization(client, db):
    admin = await onboard(client)
    resp = await client.post(f"{API}/saved-reports", json=body(frequency="daily", recipients=["boss@elsewhere.com"]), headers=admin.h)
    assert resp.status_code == 422 and resp.json()["code"] == "RECIPIENT_NOT_MEMBER"
    assert "boss@elsewhere.com" in resp.json()["detail"]
    await add_member(db, admin.org_id, "viewer", "boss@elsewhere.com")  # once invited and joined, it works
    await call(client, admin, "POST", "/saved-reports", 201, json=body(frequency="daily", recipients=["boss@elsewhere.com"]))


async def test_only_an_admin_manages_reports_and_a_foreign_group_is_refused(client, db):
    admin, *_ = await fleet(client, db)
    analyst = await add_member(db, admin.org_id, "analyst", "a@example.com")
    made = await call(client, admin, "POST", "/saved-reports", 201, json=body())
    await call(client, analyst, "POST", "/saved-reports", 403, json=body())
    await call(client, analyst, "PUT", f"/saved-reports/{made['id']}", 403, json=body())
    await call(client, analyst, "DELETE", f"/saved-reports/{made['id']}", 403)
    await call(client, analyst, "POST", f"/saved-reports/{made['id']}/send", 403)
    assert len(await call(client, analyst, "GET", "/saved-reports", 200)) == 1  # reading is open to members
    assert rows_of(await client.get(f"{API}/saved-reports/{made['id']}/download", headers=analyst.h))
    other = await onboard(client, "Other")
    foreign = await make_group(client, other, "Theirs")
    await call(client, admin, "POST", "/saved-reports", 404, json=body(group_id=foreign["id"]))
    await call(client, other, "GET", f"/saved-reports/{made['id']}/download", 404)
    await call(client, other, "PUT", f"/saved-reports/{made['id']}", 404, json=body())
    await call(client, other, "DELETE", f"/saved-reports/{made['id']}", 404)


async def test_there_is_a_limit_on_saved_reports(client, db, monkeypatch):
    admin = await onboard(client)
    monkeypatch.setattr(report_schedules, "MAX_SCHEDULES", 2)
    for _ in range(2):
        await call(client, admin, "POST", "/saved-reports", 201, json=body())
    resp = await client.post(f"{API}/saved-reports", json=body(), headers=admin.h)
    assert resp.status_code == 409 and resp.json()["code"] == "TOO_MANY_REPORTS"


async def test_deleting_a_group_removes_its_scheduled_reports_instead_of_widening_them(client, db):
    admin, web1, _ = await fleet(client, db)
    group = await make_group(client, admin, "Prod", [web1])
    await call(client, admin, "POST", "/saved-reports", 201, json=body(group_id=group["id"]))
    await call(client, admin, "POST", "/saved-reports", 201, json=body(name="Whole fleet"))
    await call(client, admin, "DELETE", f"/groups/{group['id']}", 204)
    assert [r["name"] for r in await call(client, admin, "GET", "/saved-reports", 200)] == ["Whole fleet"]


# ------------------------------------------------------------------ when reports are due


def row(**kw):
    base = {"is_active": True, "frequency": "daily", "weekday": None, "day_of_month": None, "last_sent_on": None}
    return type("Row", (), {**base, **kw})


def test_which_reports_are_due():
    due = report_schedules.is_due
    assert due(row(), MONDAY) and due(row(last_sent_on=date(2026, 12, 6)), MONDAY)
    assert not due(row(last_sent_on=MONDAY), MONDAY)  # already sent today
    assert not due(row(is_active=False), MONDAY) and not due(row(frequency="none"), MONDAY)
    assert due(row(frequency="weekly", weekday=0), MONDAY) and not due(row(frequency="weekly", weekday=0), TUESDAY)
    assert due(row(frequency="monthly", day_of_month=7), MONDAY) and not due(row(frequency="monthly", day_of_month=8), MONDAY)


async def test_the_daily_job_sends_each_due_report_once_with_the_csv_attached(client, db, outbox):
    admin, *_ = await fleet(client, db)
    await add_member(db, admin.org_id, "viewer", "viewer@example.com")
    await call(client, admin, "POST", "/saved-reports", 201,
               json=body(frequency="weekly", weekday=0, recipients=["admin@example.com", "viewer@example.com"]))  # fmt: skip
    await call(client, admin, "POST", "/saved-reports", 201, json=body(name="Not scheduled"))
    assert await report_schedules.send_due_reports(db, CONFIGURED, TUESDAY) == (0, 0)  # wrong weekday
    assert await report_schedules.send_due_reports(db, CONFIGURED, MONDAY) == (1, 0)
    assert await report_schedules.send_due_reports(db, CONFIGURED, MONDAY) == (0, 0)  # not twice in one day
    (mail,) = outbox
    assert mail["to"] == ["admin@example.com", "viewer@example.com"]
    name, data, mime = mail["attachments"][0]
    assert name.startswith("vras-weekly-vulnerabilities-") and name.endswith(".csv") and mime == "text/csv"
    assert b"CVE-2099-0901" in data
    listed = (await call(client, admin, "GET", "/saved-reports", 200))[0]
    assert listed["last_sent_on"] == "2026-12-07" and listed["last_error"] is None


async def test_a_failed_send_is_recorded_and_tried_again_by_the_next_run(client, db, monkeypatch):
    admin, *_ = await fleet(client, db)
    await call(client, admin, "POST", "/saved-reports", 201, json=body(frequency="daily", recipients=["admin@example.com"]))

    async def refuse(*a, **k):
        return False

    monkeypatch.setattr(report_schedules, "send_email", refuse)
    assert await report_schedules.send_due_reports(db, CONFIGURED, MONDAY) == (0, 1)
    listed = (await call(client, admin, "GET", "/saved-reports", 200))[0]
    assert listed["last_sent_on"] is None and "did not accept" in listed["last_error"]
    sent = []

    async def accept(settings, to, subject, html, client=None, attachments=None):
        sent.append(to)
        return True

    monkeypatch.setattr(report_schedules, "send_email", accept)
    assert await report_schedules.send_due_reports(db, CONFIGURED, MONDAY) == (1, 0)  # same day, second try
    assert (await call(client, admin, "GET", "/saved-reports", 200))[0]["last_error"] is None


async def test_without_email_settings_the_reason_is_clear_and_nothing_is_marked_sent(client, db, outbox):
    admin, *_ = await fleet(client, db)
    await call(client, admin, "POST", "/saved-reports", 201, json=body(frequency="daily", recipients=["admin@example.com"]))
    assert await report_schedules.send_due_reports(db, Settings(), MONDAY) == (0, 1)
    listed = (await call(client, admin, "GET", "/saved-reports", 200))[0]
    assert "not set up" in listed["last_error"] and listed["last_sent_on"] is None and outbox == []


async def test_people_who_left_the_organization_stop_receiving_reports(client, db, outbox):
    admin, *_ = await fleet(client, db)
    leaver = await add_member(db, admin.org_id, "viewer", "leaver@example.com")
    await call(client, admin, "POST", "/saved-reports", 201,
               json=body(frequency="daily", recipients=["admin@example.com", "leaver@example.com"]))  # fmt: skip
    await call(client, admin, "DELETE", f"/org/members/{leaver.id}", 204)
    assert await report_schedules.send_due_reports(db, CONFIGURED, MONDAY) == (1, 0)
    assert outbox[0]["to"] == ["admin@example.com"]


async def test_a_suspended_organization_gets_no_reports_and_paused_reports_are_skipped(client, db, outbox):
    admin, *_ = await fleet(client, db)
    made = await call(client, admin, "POST", "/saved-reports", 201,
                      json=body(frequency="daily", recipients=["admin@example.com"]))  # fmt: skip
    await call(client, admin, "PUT", f"/saved-reports/{made['id']}", 200,
               json=body(frequency="daily", recipients=["admin@example.com"], is_active=False))  # fmt: skip
    assert await report_schedules.send_due_reports(db, CONFIGURED, MONDAY) == (0, 0)
    await call(client, admin, "PUT", f"/saved-reports/{made['id']}", 200,
               json=body(frequency="daily", recipients=["admin@example.com"]))  # fmt: skip
    async with db.begin() as conn:
        await conn.execute(text("UPDATE organizations SET suspended_at = now() WHERE id = :o"), {"o": admin.org_id})
    assert await report_schedules.send_due_reports(db, CONFIGURED, MONDAY) == (0, 0) and outbox == []


async def test_one_broken_report_does_not_stop_the_others(client, db, monkeypatch, outbox):
    admin, *_ = await fleet(client, db)
    for n in ("First", "Second"):
        await call(client, admin, "POST", "/saved-reports", 201,
                   json=body(name=n, frequency="daily", recipients=["admin@example.com"]))  # fmt: skip
    real = reports.build
    calls = []

    async def flaky(conn, *a, **k):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("boom")
        return await real(conn, *a, **k)

    monkeypatch.setattr(reports, "build", flaky)
    assert await report_schedules.send_due_reports(db, CONFIGURED, MONDAY) == (1, 1)
    errors = {r["name"]: r["last_error"] for r in await call(client, admin, "GET", "/saved-reports", 200)}
    assert errors["First"] == "Unexpected error: RuntimeError" and errors["Second"] is None


# ------------------------------------------------------------------ send now


async def test_send_now_reports_what_happened_and_is_audited(client, db, outbox, monkeypatch):
    admin, *_ = await fleet(client, db)
    made = await call(client, admin, "POST", "/saved-reports", 201, json=body(recipients=["admin@example.com"]))
    from app.config import get_settings

    for k, v in (("SMTP_HOST", "smtp.example.com"), ("SMTP_USER", "u@example.com"), ("SMTP_PASSWORD", "x")):
        monkeypatch.setenv(k, v)
    get_settings.cache_clear()
    try:
        res = await call(client, admin, "POST", f"/saved-reports/{made['id']}/send", 200)
    finally:
        monkeypatch.undo()
        get_settings.cache_clear()
    assert res["ok"] is True and "Sent to 1 person" in res["detail"] and len(outbox) == 1
    no_mail = await call(client, admin, "POST", f"/saved-reports/{made['id']}/send", 200)  # default settings: no e-mail
    assert no_mail["ok"] is False and "not set up" in no_mail["detail"]
    actions = [e["action"] for e in (await client.get(f"{API}/org/audit", headers=admin.h)).json()["items"]]
    assert actions.count("report.send") == 2


async def test_a_report_without_recipients_cannot_be_sent_now(client, db, outbox):
    admin, *_ = await fleet(client, db)
    made = await call(client, admin, "POST", "/saved-reports", 201, json=body())
    res = await call(client, admin, "POST", f"/saved-reports/{made['id']}/send", 200)
    assert res["ok"] is False and outbox == []


# ------------------------------------------------------------------ e-mail attachments


async def test_the_smtp_message_carries_the_attachment(monkeypatch):
    from app.services import notifier
    from tests.test_smtp_notifier import FakeSMTP

    FakeSMTP.instances.clear()
    monkeypatch.setattr(notifier.smtplib, "SMTP", FakeSMTP)
    ok = await notifier.send_email(
        Settings(smtp_host="h", smtp_user="u@example.com", smtp_password="p"), ["a@example.com"], "S", "<p>x</p>",
        attachments=[("r.csv", b"a,b\n1,2\n", "text/csv")],
    )  # fmt: skip
    assert ok
    (part,) = list(FakeSMTP.instances[0].sent.iter_attachments())
    assert part.get_filename() == "r.csv" and part.get_content_type() == "text/csv"
    assert part.get_content().strip() == "a,b\n1,2"


async def test_resend_gets_the_attachment_as_base64():
    import base64

    import httpx

    from app.services import notifier

    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        import json

        seen.update(json.loads(request.content))
        return httpx.Response(200, json={"id": "1"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
        ok = await notifier.send_email(
            Settings(resend_api_key="k", alert_from_email="v@example.com"), ["a@example.com"], "S", "<p>x</p>",
            client=c, attachments=[("r.csv", b"hello", "text/csv")],
        )  # fmt: skip
    assert ok and seen["attachments"] == [{"filename": "r.csv", "content": base64.b64encode(b"hello").decode()}]
