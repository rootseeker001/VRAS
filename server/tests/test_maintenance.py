"""Maintenance windows, restart control and retries for update-now jobs (roadmap item 15)."""

import json
from datetime import UTC, datetime, time, timedelta

from sqlalchemy import text

from app.services import maintenance as mw
from tests.helpers import add_member, onboard
from tests.test_groups import call
from tests.test_jobs import API, ask, claim, linux_machine

UTC_ = UTC


def W(days, start="02:00", minutes=120, tz="UTC", group=None):
    h, m = start.split(":")
    return mw.Window(None, "w", group, tuple(days), time(int(h), int(m)), minutes, tz)


async def sql(db, query, **params):
    """Run one statement against the test database (the `db` fixture is an engine) and return its first column."""
    async with db.begin() as conn:
        result = await conn.execute(text(query), params)
        return result.first() if result.returns_rows else None


def at(y, mo, d, h=0, mi=0):
    return datetime(y, mo, d, h, mi, tzinfo=UTC)


# ------------------------------------------------------------------ the arithmetic (no database)


def test_a_weekly_window_is_open_inside_and_closed_outside():
    sunday = [6]
    w = [W(sunday, "02:00", 120)]  # Sundays 02:00-04:00 UTC; 2026-12-06 is a Sunday
    assert mw.state(w, at(2026, 12, 6, 3, 0)).open_now
    s = mw.state(w, at(2026, 12, 6, 5, 0))
    assert not s.open_now and s.opens_at == at(2026, 12, 13, 2, 0) and s.closes_at == at(2026, 12, 13, 4, 0)
    s = mw.state(w, at(2026, 12, 8, 12, 0))  # Tuesday: next Sunday
    assert s.opens_at == at(2026, 12, 13, 2, 0)
    assert mw.state(w, at(2026, 12, 6, 2, 0)).open_now and not mw.state(w, at(2026, 12, 6, 4, 0)).open_now  # end is exclusive


def test_no_windows_means_unrestricted():
    s = mw.state([], at(2026, 12, 6, 5))
    assert not s.restricted and s.open_now


def test_a_window_that_runs_past_midnight_belongs_to_the_evening_it_started():
    w = [W([4], "22:00", 240)]  # Fridays 22:00 until Saturday 02:00; 2026-12-04 is a Friday
    assert mw.state(w, at(2026, 12, 4, 23, 0)).open_now
    s = mw.state(w, at(2026, 12, 5, 1, 0))  # Saturday 01:00
    assert s.open_now and s.closes_at == at(2026, 12, 5, 2, 0)
    assert not mw.state(w, at(2026, 12, 5, 2, 0)).open_now


def test_times_are_local_wall_clock_across_daylight_saving():
    w = [W([6], "02:00", 120, "Europe/Berlin")]
    winter = mw.state(w, at(2026, 1, 3, 12))  # Sunday 4 January 02:00 CET = 01:00 UTC
    summer = mw.state(w, at(2026, 6, 20, 12))  # Sunday 21 June 02:00 CEST = 00:00 UTC
    assert winter.opens_at == at(2026, 1, 4, 1, 0)
    assert summer.opens_at == at(2026, 6, 21, 0, 0)


def test_overlapping_windows_merge_when_open():
    w = [W([6], "02:00", 120), W([6], "03:00", 120)]
    s = mw.state(w, at(2026, 12, 6, 3, 30))
    assert s.open_now and s.closes_at == at(2026, 12, 6, 5, 0)


def test_the_earliest_of_several_windows_is_next():
    w = [W([2], "10:00", 60), W([1], "23:00", 60)]  # Wed 10:00 and Tue 23:00
    s = mw.state(w, at(2026, 12, 6, 12))  # Sunday
    assert s.opens_at == at(2026, 12, 8, 23, 0)


def test_timezone_names_are_checked():
    assert mw.valid_zone("Asia/Karachi") and not mw.valid_zone("Mars/Olympus") and not mw.valid_zone("../etc/passwd")


def test_describe_reads_naturally():
    assert mw.describe(W([6], "02:00", 120, "Asia/Karachi")) == "Sun 02:00-04:00 (Asia/Karachi)"
    assert mw.describe(W(range(7), "23:00", 120)) == "every day 23:00-01:00 (UTC)"


# ------------------------------------------------------------------ the windows API

NEVER_OPEN = {"days": [(datetime.now(UTC).weekday() + 3) % 7], "start_time": "12:00", "duration_minutes": 60}
ALWAYS_OPEN = {"days": [0, 1, 2, 3, 4, 5, 6], "start_time": "00:00", "duration_minutes": 1440}


def win(name="Weekend", tz="UTC", group_id=None, **shape):
    return {"name": name, "timezone": tz, "group_id": group_id, **(shape or NEVER_OPEN)}


async def v2(client, agent, reboot=False):
    """Pretend to be agent 0.8.0: say so in a poll."""
    r = await client.post(f"{API}/agents/jobs/claim", json={"enabled": True, "job_level": 2, "reboot_enabled": reboot}, headers=agent["h"])
    assert r.status_code == 200, r.text
    return r.json()["job"]


async def test_admins_manage_windows_and_everyone_can_read_them(client, db):
    admin = await onboard(client)
    viewer = await add_member(db, admin.org_id, "viewer")
    made = await call(client, admin, "POST", "/maintenance/windows", 201, json=win(days=[6], start_time="02:00", duration_minutes=120, tz="Asia/Karachi") if False else {
        "name": "Sunday night", "timezone": "Asia/Karachi", "days": [6, 6, 5], "start_time": "02:00", "duration_minutes": 120})
    assert made["days"] == [5, 6] and made["summary"] == "Sat, Sun 02:00-04:00 (Asia/Karachi)" and made["next_start"]
    assert made["group_id"] is None and made["is_active"]
    listed = await call(client, viewer, "GET", "/maintenance/windows", 200)
    assert [w["name"] for w in listed] == ["Sunday night"]
    await call(client, viewer, "POST", "/maintenance/windows", 403, json=win())
    await call(client, viewer, "DELETE", f"/maintenance/windows/{made['id']}", 403)
    changed = await call(client, admin, "PUT", f"/maintenance/windows/{made['id']}", 200, json={**win("Renamed"), "is_active": False})
    assert changed["name"] == "Renamed" and changed["next_start"] is None
    await call(client, admin, "DELETE", f"/maintenance/windows/{made['id']}", 204)
    await call(client, admin, "DELETE", f"/maintenance/windows/{made['id']}", 404)
    log = await call(client, admin, "GET", "/org/audit", 200)
    actions = {e["action"] for e in log["items"]}
    assert {"maintenance.create", "maintenance.update", "maintenance.delete"} <= actions


async def test_bad_windows_are_refused(client, db):
    admin = await onboard(client)
    for bad in (
        {**win(), "timezone": "Mars/Olympus"},
        {**win(), "start_time": "25:00"},
        {**win(), "start_time": "2:00"},
        {**win(), "duration_minutes": 5},
        {**win(), "duration_minutes": 2000},
        {**win(), "days": []},
        {**win(), "days": [7]},
        {**win(), "name": "  "},
    ):
        await call(client, admin, "POST", "/maintenance/windows", 422, json=bad)
    await call(client, admin, "POST", "/maintenance/windows", 404, json={**win(), "group_id": "00000000-0000-0000-0000-000000000001"})


async def test_the_number_of_windows_is_limited(client, db, monkeypatch):
    admin = await onboard(client)
    monkeypatch.setattr(mw, "MAX_WINDOWS", 2)
    for i in range(2):
        await call(client, admin, "POST", "/maintenance/windows", 201, json=win(f"w{i}"))
    await call(client, admin, "POST", "/maintenance/windows", 409, json=win("one too many"))


async def test_windows_stay_inside_their_organization(client, db):
    a = await onboard(client)
    b = await onboard(client)
    mine = await call(client, a, "POST", "/maintenance/windows", 201, json=win())
    assert await call(client, b, "GET", "/maintenance/windows", 200) == []
    await call(client, b, "DELETE", f"/maintenance/windows/{mine['id']}", 404)
    group = await call(client, b, "POST", "/groups", 201, json={"name": "Theirs"})
    await call(client, a, "POST", "/maintenance/windows", 404, json=win(group_id=group["id"]))


async def test_a_windows_machine_count_follows_its_group_and_deleting_the_group_deletes_it(client, db):
    admin = await onboard(client)
    web = await linux_machine(client, admin)
    await linux_machine(client, admin, "web-02")
    g = await call(client, admin, "POST", "/groups", 201, json={"name": "Prod"})
    await call(client, admin, "PUT", f"/groups/{g['id']}/machines", 200, json={"agent_ids": [web["agent_id"]]})
    org_wide = await call(client, admin, "POST", "/maintenance/windows", 201, json=win("all"))
    scoped = await call(client, admin, "POST", "/maintenance/windows", 201, json=win("prod", group_id=g["id"]))
    assert org_wide["machine_count"] == 2 and scoped["machine_count"] == 1 and scoped["group_name"] == "Prod"
    await call(client, admin, "DELETE", f"/groups/{g['id']}", 204)
    assert [w["name"] for w in await call(client, admin, "GET", "/maintenance/windows", 200)] == ["all"]


async def test_what_the_windows_mean_for_a_machine(client, db):
    admin = await onboard(client)
    web = await linux_machine(client, admin)
    free = await call(client, admin, "GET", f"/maintenance/machines/{web['agent_id']}", 200)
    assert free["restricted"] is False and free["open_now"] is True and free["windows"] == []
    await call(client, admin, "POST", "/maintenance/windows", 201, json=win())
    closed = await call(client, admin, "GET", f"/maintenance/machines/{web['agent_id']}", 200)
    assert closed["restricted"] and not closed["open_now"] and closed["opens_at"] and len(closed["windows"]) == 1
    await call(client, admin, "POST", "/maintenance/windows", 201, json={**win("always"), **ALWAYS_OPEN})
    assert (await call(client, admin, "GET", f"/maintenance/machines/{web['agent_id']}", 200))["open_now"] is True
    await call(client, admin, "GET", "/maintenance/machines/00000000-0000-0000-0000-000000000001", 404)


async def test_inactive_windows_do_not_restrict(client, db):
    admin = await onboard(client)
    web = await linux_machine(client, admin)
    await call(client, admin, "POST", "/maintenance/windows", 201, json={**win(), "is_active": False})
    assert (await call(client, admin, "GET", f"/maintenance/machines/{web['agent_id']}", 200))["restricted"] is False


async def test_the_export_includes_windows(client, db):
    admin = await onboard(client)
    await call(client, admin, "POST", "/maintenance/windows", 201, json=win("Sun"))
    out = await call(client, admin, "GET", "/org/export", 200)
    assert out["maintenance_windows"][0]["name"] == "Sun" and out["maintenance_windows"][0]["start_time"] == "12:00"


# ------------------------------------------------------------------ jobs and windows


async def request_and_approve(client, admin, agent, **extra):
    body = {"agent_id": agent["agent_id"], "packages": ["openssl"], **extra}
    job = await call(client, admin, "POST", "/jobs", 201, json=body)
    if job["status"] == "pending_approval":
        job = await call(client, admin, "POST", f"/jobs/{job['id']}/approve", 200)
    return job


async def test_a_job_waits_for_the_window_and_is_signed_until_its_end(client, db):
    admin = await onboard(client)
    web = await linux_machine(client, admin)
    await v2(client, web)
    made = await call(client, admin, "POST", "/maintenance/windows", 201, json=win())
    job = await request_and_approve(client, admin, web)
    assert job["status"] == "approved" and job["waiting_for_window"] is True and job["window_opens_at"]
    opens = datetime.fromisoformat(made["next_start"])
    signed = (await sql(db, "SELECT payload FROM jobs WHERE id = :i", i=job["id"]))[0]
    expires = datetime.fromisoformat(json.loads(signed)["expires_at"])
    assert expires == opens + timedelta(minutes=60)  # valid until the window closes, however far away
    assert await v2(client, web) is None  # the machine asks; nothing is handed out while the window is closed
    # the window opens (a second, always-open one)
    await call(client, admin, "POST", "/maintenance/windows", 201, json={**win("now"), **ALWAYS_OPEN})
    handed = await v2(client, web)
    assert handed and handed["id"] == job["id"]
    listed = (await call(client, admin, "GET", "/jobs", 200))["items"][0]
    assert listed["status"] == "running" and listed["waiting_for_window"] is False


async def test_a_job_that_missed_its_window_expires(client, db):
    admin = await onboard(client)
    web = await linux_machine(client, admin)
    await v2(client, web)
    await call(client, admin, "POST", "/maintenance/windows", 201, json=win())
    job = await request_and_approve(client, admin, web)
    await sql(db, "UPDATE jobs SET expires_at = now() - interval '1 minute' WHERE id = :i", i=job["id"])
    assert await v2(client, web) is None
    assert (await call(client, admin, "GET", "/jobs", 200))["items"][0]["status"] == "expired"


async def test_run_now_ignores_the_window_and_is_recorded(client, db):
    admin = await onboard(client)
    web = await linux_machine(client, admin)
    await v2(client, web)
    await call(client, admin, "POST", "/maintenance/windows", 201, json=win())
    job = await request_and_approve(client, admin, web, ignore_window=True)
    assert job["ignore_window"] and job["waiting_for_window"] is False
    handed = await v2(client, web)
    assert handed and handed["id"] == job["id"]
    log = await call(client, admin, "GET", "/org/audit", 200)
    req = [e for e in log["items"] if e["action"] == "job.request"][0]
    assert req["detail"]["run_outside_window"] is True


async def test_a_preview_never_waits_for_a_window(client, db):
    admin = await onboard(client)
    web = await linux_machine(client, admin)
    await call(client, admin, "POST", "/maintenance/windows", 201, json=win())
    job = await ask(client, admin, web, dry_run=True)  # even an old agent (level 1) may preview
    assert job["status"] == "approved" and job["waiting_for_window"] is False
    assert await claim(client, web) is not None


async def test_an_agent_that_cannot_wait_for_windows_is_told_to_update(client, db):
    admin = await onboard(client)
    web = await linux_machine(client, admin)  # level 1 until it says otherwise
    await call(client, admin, "POST", "/maintenance/windows", 201, json=win())
    err = await call(client, admin, "POST", "/jobs", 409, json={"agent_id": web["agent_id"], "packages": ["openssl"]})
    assert err["code"] == "AGENT_TOO_OLD"
    await call(client, admin, "POST", "/jobs", 201, json={"agent_id": web["agent_id"], "packages": ["openssl"], "ignore_window": True})


async def test_windows_only_bind_machines_in_their_group(client, db):
    admin = await onboard(client)
    web1 = await linux_machine(client, admin)
    web2 = await linux_machine(client, admin, "web-02")
    await v2(client, web1)
    await v2(client, web2)
    g = await call(client, admin, "POST", "/groups", 201, json={"name": "Prod"})
    await call(client, admin, "PUT", f"/groups/{g['id']}/machines", 200, json={"agent_ids": [web1["agent_id"]]})
    await call(client, admin, "POST", "/maintenance/windows", 201, json=win("prod only", group_id=g["id"]))
    bound = await request_and_approve(client, admin, web1)
    free = await request_and_approve(client, admin, web2)
    assert bound["waiting_for_window"] is True and free["waiting_for_window"] is False
    assert await v2(client, web1) is None
    assert (await v2(client, web2))["id"] == free["id"]


async def test_an_old_agent_that_polls_says_so_and_new_ones_say_more(client, db):
    admin = await onboard(client)
    web = await linux_machine(client, admin)
    row = await sql(db, "SELECT job_level, reboot_enabled FROM agents WHERE id = :a", a=web["agent_id"])
    assert (row.job_level, row.reboot_enabled) == (1, False)
    await v2(client, web, reboot=True)
    row = await sql(db, "SELECT job_level, reboot_enabled FROM agents WHERE id = :a", a=web["agent_id"])
    assert (row.job_level, row.reboot_enabled) == (2, True)
    machines = await call(client, admin, "GET", "/machines", 200)
    assert machines["items"][0]["reboot_enabled"] is True
    # switching jobs off also switches restarts off
    await client.post(f"{API}/agents/jobs/claim", json={"enabled": False, "job_level": 2, "reboot_enabled": True}, headers=web["h"])
    assert (await sql(db, "SELECT reboot_enabled FROM agents WHERE id = :a", a=web["agent_id"]))[0] is False


async def test_inventory_reports_the_same_two_facts(client, db):
    admin = await onboard(client)
    web = await linux_machine(client, admin)
    r = await client.post(
        f"{API}/inventory",
        json={"packages": [{"name": "openssl", "version": "3.0.2", "source": "dpkg"}], "jobs_enabled": True, "job_level": 2, "reboot_enabled": True},
        headers=web["h"],
    )
    assert r.status_code == 202, r.text
    row = await sql(db, "SELECT job_level, reboot_enabled FROM agents WHERE id = :a", a=web["agent_id"])
    assert (row.job_level, row.reboot_enabled) == (2, True)


# ------------------------------------------------------------------ restarts


async def test_a_restart_needs_the_owners_permission(client, db):
    admin = await onboard(client)
    web = await linux_machine(client, admin)
    await v2(client, web, reboot=False)
    err = await call(client, admin, "POST", "/jobs", 409, json={"agent_id": web["agent_id"], "packages": ["openssl"], "reboot": "if_needed"})
    assert err["code"] == "REBOOT_NOT_ENABLED" and "allow-reboot" in err["detail"]


async def test_a_restart_request_is_part_of_the_signed_job(client, db):
    admin = await onboard(client)
    web = await linux_machine(client, admin)
    await v2(client, web, reboot=True)
    job = await request_and_approve(client, admin, web, reboot="if_needed")
    assert job["reboot"] == "if_needed"
    handed = await v2(client, web, reboot=True)
    assert json.loads(handed["payload"])["params"] == {"dry_run": False, "packages": ["openssl"], "reboot": "if_needed"}


async def test_without_a_restart_request_the_job_has_the_old_shape(client, db):
    admin = await onboard(client)
    web = await linux_machine(client, admin)
    await v2(client, web, reboot=True)
    await request_and_approve(client, admin, web)
    handed = await v2(client, web, reboot=True)
    assert set(json.loads(handed["payload"])["params"]) == {"dry_run", "packages"}  # agents 0.6 and 0.7 stay happy


async def test_a_preview_never_restarts(client, db):
    admin = await onboard(client)
    web = await linux_machine(client, admin)
    job = await call(client, admin, "POST", "/jobs", 201, json={"agent_id": web["agent_id"], "packages": ["openssl"], "dry_run": True, "reboot": "if_needed"})
    assert job["reboot"] == "never"


# ------------------------------------------------------------------ retries


async def fail(client, agent, job_id, retryable=True, status="failed"):
    r = await client.post(
        f"{API}/agents/jobs/{job_id}/result",
        json={"status": status, "summary": "Could not get lock", "retryable": retryable}, headers=agent["h"],
    )
    assert r.status_code == 204, r.text


async def running_job(client, admin, agent, **extra):
    job = await request_and_approve(client, admin, agent, **extra)
    handed = await v2(client, agent)
    assert handed and handed["id"] == job["id"]
    return job


async def test_a_temporary_failure_is_retried_later_with_the_same_approval(client, db):
    admin = await onboard(client)
    web = await linux_machine(client, admin)
    first = await running_job(client, admin, web, max_attempts=3)
    await fail(client, web, first["id"])
    jobs = (await call(client, admin, "GET", "/jobs", 200))["items"]
    old = next(j for j in jobs if j["id"] == first["id"])
    new = next(j for j in jobs if j["id"] != first["id"])
    assert old["status"] == "failed" and "Trying again automatically (attempt 2 of 3)" in old["result"]["summary"]
    assert new["status"] == "approved" and new["attempt"] == 2 and new["max_attempts"] == 3
    assert new["approved_by_email"] == first["approved_by_email"] and new["not_before"]
    assert await v2(client, web) is None  # not before the delay is over
    await sql(db, "UPDATE jobs SET not_before = now() - interval '1 minute' WHERE id = :i", i=new["id"])
    assert (await v2(client, web))["id"] == new["id"]
    log = await call(client, admin, "GET", "/org/audit", 200)
    assert any(e["action"] == "job.retry" for e in log["items"])


async def test_retries_stop_at_the_limit(client, db):
    admin = await onboard(client)
    web = await linux_machine(client, admin)
    first = await running_job(client, admin, web, max_attempts=2)
    await fail(client, web, first["id"])
    second = next(j for j in (await call(client, admin, "GET", "/jobs", 200))["items"] if j["id"] != first["id"])
    await sql(db, "UPDATE jobs SET not_before = NULL WHERE id = :i", i=second["id"])
    assert (await v2(client, web))["id"] == second["id"]
    await fail(client, web, second["id"])
    items = (await call(client, admin, "GET", "/jobs", 200))["items"]
    assert len(items) == 2 and all(j["status"] == "failed" for j in items)
    assert "Trying again" not in next(j for j in items if j["id"] == second["id"])["result"]["summary"]


async def test_only_temporary_failures_real_runs_and_opted_in_jobs_are_retried(client, db):
    admin = await onboard(client)
    web = await linux_machine(client, admin)
    plain = await running_job(client, admin, web, max_attempts=3)
    await fail(client, web, plain["id"], retryable=False)  # a refusal or a real error
    assert len((await call(client, admin, "GET", "/jobs", 200))["items"]) == 1
    none = await running_job(client, admin, web)  # max_attempts defaults to 1
    await fail(client, web, none["id"])
    assert len((await call(client, admin, "GET", "/jobs", 200))["items"]) == 2
    prev = await call(client, admin, "POST", "/jobs", 201, json={"agent_id": web["agent_id"], "packages": ["openssl"], "dry_run": True, "max_attempts": 3})
    assert prev["max_attempts"] == 1


async def test_a_retry_waits_for_the_window_too(client, db):
    admin = await onboard(client)
    web = await linux_machine(client, admin)
    await v2(client, web)
    await call(client, admin, "POST", "/maintenance/windows", 201, json={**win("always"), **ALWAYS_OPEN})
    first = await running_job(client, admin, web, max_attempts=2)
    await call(client, admin, "POST", "/maintenance/windows", 201, json=win("never"))  # and now one that is shut
    await sql(db, "DELETE FROM maintenance_windows WHERE name = 'always'")
    await fail(client, web, first["id"])
    retry = next(j for j in (await call(client, admin, "GET", "/jobs", 200))["items"] if j["id"] != first["id"])
    assert retry["waiting_for_window"] is True
    await sql(db, "UPDATE jobs SET not_before = now() - interval '1 minute' WHERE id = :i", i=retry["id"])
    assert await v2(client, web) is None


async def test_the_one_live_job_rule_still_holds_during_a_retry(client, db):
    admin = await onboard(client)
    web = await linux_machine(client, admin)
    first = await running_job(client, admin, web, max_attempts=2)
    await fail(client, web, first["id"])
    err = await call(client, admin, "POST", "/jobs", 409, json={"agent_id": web["agent_id"], "packages": ["curl"]})
    assert err["code"] == "JOB_ACTIVE"


async def test_a_preview_and_a_real_request_do_not_block_each_other(client, db):
    admin = await onboard(client)
    web = await linux_machine(client, admin)
    await v2(client, web)
    preview = await ask(client, admin, web, dry_run=True)
    real = await ask(client, admin, web, ["curl"])  # a waiting preview does not stop a real request
    assert preview["dry_run"] is True and real["dry_run"] is False
    # a real request still blocks the next real one, and a preview still blocks the next preview
    assert (await ask(client, admin, web, ["openssl"], expect=409))["code"] == "JOB_ACTIVE"
    assert (await ask(client, admin, web, ["openssl"], dry_run=True, expect=409))["code"] == "JOB_ACTIVE"
    # and a real request waiting for approval does not stop a preview once the first preview is done
    await call(client, admin, "POST", f"/jobs/{preview['id']}/cancel", 200)
    assert (await ask(client, admin, web, ["openssl"], dry_run=True))["dry_run"] is True


async def test_a_preview_is_handed_over_while_a_real_job_waits_for_a_closed_window(client, db):
    admin = await onboard(client)
    web = await linux_machine(client, admin)
    await v2(client, web)
    await call(client, admin, "POST", "/maintenance/windows", 201, json=win("never"))
    real = await request_and_approve(client, admin, web)
    assert real["waiting_for_window"] is True
    assert await v2(client, web) is None  # the held job stays put
    preview = await ask(client, admin, web, ["curl"], dry_run=True)
    handed = await v2(client, web)
    assert handed and handed["id"] == preview["id"]  # not stuck behind the held job
    await call(client, admin, "DELETE", f"/maintenance/windows/{(await call(client, admin, 'GET', '/maintenance/windows', 200))[0]['id']}", 204)
    again = await v2(client, web)
    assert again and again["id"] == real["id"]  # once no window applies, the real job goes
