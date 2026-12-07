"""Update policies, auto-approval and rings (roadmap item 16)."""

import json
from datetime import UTC, datetime, timedelta


from app.services import policies as pol
from tests.helpers import add_member, onboard
from tests.test_groups import call
from tests.test_jobs import API, linux_machine, windows_machine
from tests.test_maintenance import sql


def at(**delta):
    return datetime.now(UTC) + timedelta(**delta)


# ------------------------------------------------------------------ the decisions (no database)


def test_exclusions_are_exact_names_or_prefixes_and_ignore_case():
    assert pol.excluded("openssl", ["openssl"]) and pol.excluded("OpenSSL", ["openssl"])
    assert pol.excluded("linux-image-5.15.0-91", ["linux-image*"]) and pol.excluded("kernel-core", ["kernel*"])
    assert not pol.excluded("openssl-dev", ["openssl"]) and not pol.excluded("curl", ["linux*", "kernel*"])
    assert not pol.excluded("curl", [])


def ev(**kw):
    return pol.Evidence(**kw)


NOW = datetime(2030, 1, 10, 12, tzinfo=UTC)


def test_a_ring_is_released_when_the_previous_one_succeeded_long_enough():
    done = ev(succeeded=3, last_success=NOW - timedelta(days=3))
    g = pol.decide(done, 2, 90, NOW)
    assert g.released and g.state == "released"


def test_nothing_is_released_while_the_previous_ring_is_still_working_or_untried():
    assert pol.decide(ev(succeeded=2, inflight=1, last_success=NOW - timedelta(days=9)), 0, 90, NOW).state == "waiting"
    assert pol.decide(ev(succeeded=2, unattempted=1, last_success=NOW - timedelta(days=9)), 0, 90, NOW).state == "waiting"


def test_the_soak_time_counts_from_the_last_success():
    g = pol.decide(ev(succeeded=2, last_success=NOW - timedelta(hours=20)), 2, 90, NOW)
    assert not g.released and g.state == "soaking"
    assert pol.decide(ev(succeeded=2, last_success=NOW - timedelta(days=2, minutes=1)), 2, 90, NOW).released
    assert pol.decide(ev(succeeded=1, last_success=NOW), 0, 90, NOW).released  # no soak at all


def test_too_many_failures_pause_the_roll_out():
    g = pol.decide(ev(succeeded=8, failed=2, last_success=NOW - timedelta(days=9)), 0, 90, NOW)
    assert not g.released and g.state == "paused" and "8 of 10" in g.detail
    assert pol.decide(ev(succeeded=9, failed=1, last_success=NOW - timedelta(days=9)), 0, 90, NOW).released  # exactly 90%
    assert pol.decide(ev(failed=1), 0, 50, NOW).state == "paused"  # nothing succeeded at all


def test_nobody_in_the_previous_ring_means_nothing_to_learn_from():
    g = pol.decide(ev(), 5, 100, NOW)
    assert g.released and "nobody" in g.detail


# ------------------------------------------------------------------ helpers


async def group(client, admin, name, *agents):
    g = await call(client, admin, "POST", "/groups", 201, json={"name": name})
    if agents:
        await call(client, admin, "PUT", f"/groups/{g['id']}/machines", 200, json={"agent_ids": [a["agent_id"] for a in agents]})
    return g["id"]


def body(*rings, **over):
    return {"name": "Security patches", "rings": list(rings), "soak_days": 0, **over}


async def make_policy(client, admin, *rings, expect=201, **over):
    return await call(client, admin, "POST", "/policies", expect, json=body(*rings, **over))


async def poll(client, db, agent, level=2, reboot=False):
    """The machine asks for work (the policy check is normally rate limited; the test lifts that)."""
    await sql(db, "UPDATE agents SET policy_checked_at = NULL WHERE id = :a", a=agent["agent_id"])
    r = await client.post(
        f"{API}/agents/jobs/claim", json={"enabled": True, "job_level": level, "reboot_enabled": reboot}, headers=agent["h"]
    )
    assert r.status_code == 200, r.text
    return r.json()["job"]


async def jobs_of(client, admin, agent=None):
    q = f"?agent_id={agent['agent_id']}" if agent else ""
    return (await call(client, admin, "GET", f"/jobs{q}", 200))["items"]


async def finish(client, agent, job_id, status="succeeded", retryable=False):
    r = await client.post(
        f"{API}/agents/jobs/{job_id}/result",
        json={"status": status, "summary": "done", "retryable": retryable}, headers=agent["h"],
    )
    assert r.status_code == 204, r.text


async def two_rings(client, db, soak_days=0, **over):
    admin = await onboard(client)
    canary = await linux_machine(client, admin, "canary", updates=("openssl",))
    fleet_ = await linux_machine(client, admin, "web-01", updates=("openssl",))
    g1 = await group(client, admin, "Canary", canary)
    g2 = await group(client, admin, "Everyone else", fleet_)
    p = await make_policy(client, admin, g1, g2, soak_days=soak_days, **over)
    return admin, canary, fleet_, p


# ------------------------------------------------------------------ managing policies


async def test_admins_manage_policies_and_everyone_can_read_them(client, db):
    admin = await onboard(client)
    viewer = await add_member(db, admin.org_id, "viewer")
    g = await group(client, admin, "Canary")
    made = await call(client, admin, "POST", "/policies", 201, json=body(g, exclude=["Kernel*", "kernel*", "mysql-server"]))
    assert made["exclude"] == ["kernel*", "mysql-server"] and made["rings"][0]["group_name"] == "Canary"
    assert made["scope"] == "security" and not made["auto_approve"] and made["is_active"]
    assert [p["id"] for p in await call(client, viewer, "GET", "/policies", 200)] == [made["id"]]
    await call(client, viewer, "POST", "/policies", 403, json=body(g, name="x"))
    changed = await call(client, admin, "PUT", f"/policies/{made['id']}", 200, json=body(g, name="Renamed", scope="all", soak_days=5))
    assert changed["name"] == "Renamed" and changed["scope"] == "all" and changed["soak_days"] == 5
    await call(client, viewer, "DELETE", f"/policies/{made['id']}", 403)
    await call(client, admin, "DELETE", f"/policies/{made['id']}", 204)
    assert await call(client, admin, "GET", "/policies", 200) == []
    await call(client, admin, "DELETE", f"/policies/{made['id']}", 404)
    actions = [e["action"] for e in (await call(client, admin, "GET", "/org/audit", 200))["items"]]
    assert {"policy.create", "policy.update", "policy.delete"} <= set(actions)


async def test_bad_policies_are_refused(client, db):
    admin = await onboard(client)
    other = await onboard(client)
    g = await group(client, admin, "Canary")
    foreign = await group(client, other, "Theirs")
    await make_policy(client, admin, g, expect=201)
    assert (await make_policy(client, admin, g, expect=409))["code"] == "POLICY_EXISTS"
    assert (await make_policy(client, admin, g, name="Other", scope="all", auto_approve=True, expect=422))["code"] == "AUTO_APPROVE_SECURITY_ONLY"
    assert (await make_policy(client, admin, foreign, name="Other", expect=404))["code"] == "GROUP_NOT_FOUND"
    await make_policy(client, admin, g, g, name="Dup", expect=422)  # one group twice
    await make_policy(client, admin, name="None", expect=422)  # no ring
    await make_policy(client, admin, g, name="Bad", exclude=["rm -rf"], expect=422)
    await make_policy(client, admin, g, name="Bad", min_success_pct=10, expect=422)
    await make_policy(client, admin, g, name="Bad", soak_days=99, expect=422)


async def test_the_number_of_policies_is_limited(client, db, monkeypatch):
    admin = await onboard(client)
    g = await group(client, admin, "Canary")
    monkeypatch.setattr(pol, "MAX_POLICIES", 2)
    await make_policy(client, admin, g, name="a")
    await make_policy(client, admin, g, name="b")
    assert (await make_policy(client, admin, g, name="c", expect=409))["code"] == "POLICY_LIMIT"


async def test_deleting_a_group_removes_its_ring(client, db):
    admin, canary, other, p = await two_rings(client, db)
    groups = await call(client, admin, "GET", "/groups", 200)
    canary_group = next(g for g in groups if g["name"] == "Canary")
    await call(client, admin, "DELETE", f"/groups/{canary_group['id']}", 204)
    got = (await call(client, admin, "GET", "/policies", 200))[0]
    assert [r["group_name"] for r in got["rings"]] == ["Everyone else"]


async def test_policies_stay_inside_their_organization(client, db):
    a = await onboard(client)
    b = await onboard(client)
    g = await group(client, a, "Canary")
    p = await make_policy(client, a, g)
    assert await call(client, b, "GET", "/policies", 200) == []
    await call(client, b, "PUT", f"/policies/{p['id']}", 404, json=body(await group(client, b, "G")))
    await call(client, b, "DELETE", f"/policies/{p['id']}", 404)
    await call(client, b, "GET", f"/policies/{p['id']}/status", 404)
    await call(client, b, "POST", f"/policies/{p['id']}/confirm", 404)


# ------------------------------------------------------------------ approving by itself


async def test_with_one_admin_asking_for_automatic_approval_is_the_confirmation(client, db):
    admin = await onboard(client)
    g = await group(client, admin, "Canary")
    p = await make_policy(client, admin, g, auto_approve=True)
    assert p["auto_approve_active"] and not p["needs_confirmation"] and p["confirmed_by"]


async def test_with_two_admins_a_second_one_must_confirm_and_any_edit_resets_it(client, db):
    admin = await onboard(client)
    second = await add_member(db, admin.org_id, "admin", "second@example.com")
    g = await group(client, admin, "Canary")
    p = await make_policy(client, admin, g, auto_approve=True)
    assert p["auto_approve"] and not p["auto_approve_active"] and p["needs_confirmation"] and not p["can_confirm"]
    await call(client, admin, "POST", f"/policies/{p['id']}/confirm", 403)  # not their own
    seen = (await call(client, second, "GET", "/policies", 200))[0]
    assert seen["can_confirm"]
    done = await call(client, second, "POST", f"/policies/{p['id']}/confirm", 200)
    assert done["auto_approve_active"] and done["confirmed_by"]
    await call(client, second, "POST", f"/policies/{p['id']}/confirm", 409)  # nothing left to confirm
    # any edit, even a rename, takes the confirmation away until someone else gives it again
    edited = await call(client, admin, "PUT", f"/policies/{p['id']}", 200, json=body(g, auto_approve=True, name="Renamed"))
    assert edited["needs_confirmation"] and not edited["auto_approve_active"]
    # turning it off needs nobody
    off = await call(client, admin, "PUT", f"/policies/{p['id']}", 200, json=body(g, auto_approve=False))
    assert not off["auto_approve"] and not off["needs_confirmation"]
    await call(client, second, "POST", f"/policies/{p['id']}/confirm", 409)
    actions = [e["action"] for e in (await call(client, admin, "GET", "/org/audit", 200))["items"]]
    assert "policy.confirm" in actions


async def test_a_policy_waiting_for_confirmation_only_asks_it_never_approves(client, db):
    admin = await onboard(client)
    await add_member(db, admin.org_id, "admin", "second@example.com")
    m = await linux_machine(client, admin, "web-01", updates=("openssl",))
    g = await group(client, admin, "Canary", m)
    await make_policy(client, admin, g, auto_approve=True)
    assert await poll(client, db, m) is None  # nothing handed over: the request waits for a person
    job = (await jobs_of(client, admin, m))[0]
    assert job["status"] == "pending_approval" and job["policy_name"] == "Security patches"


# ------------------------------------------------------------------ what a policy asks for


async def test_a_policy_asks_for_waiting_updates_and_a_person_approves(client, db):
    admin, canary, other, p = await two_rings(client, db)
    assert await poll(client, db, canary) is None
    job = (await jobs_of(client, admin, canary))[0]
    assert job["status"] == "pending_approval" and job["packages"] == ["openssl"] and job["dry_run"] is False
    assert job["requested_by_email"] == "policy: Security patches" and job["policy_name"] == "Security patches" and job["ring"] == 1
    assert job["can_approve"]  # nobody asked as a person, so any admin may approve
    approved = await call(client, admin, "POST", f"/jobs/{job['id']}/approve", 200)
    assert approved["status"] == "approved" and approved["approved_by_email"]
    assert await poll(client, db, canary) is not None  # and the machine collects it
    # it is not asked twice while it is waiting, and the machine is busy
    assert len(await jobs_of(client, admin, canary)) == 1


async def test_an_auto_approving_policy_signs_and_hands_over_in_the_same_poll(client, db):
    admin = await onboard(client)
    m = await linux_machine(client, admin, "web-01", updates=("openssl",))
    g = await group(client, admin, "Canary", m)
    await make_policy(client, admin, g, auto_approve=True)
    handed = await poll(client, db, m)
    assert handed and handed["signature"]
    payload = json.loads(handed["payload"])
    assert payload["kind"] == "upgrade_packages" and payload["params"]["packages"] == ["openssl"] and payload["params"]["dry_run"] is False
    job = (await jobs_of(client, admin, m))[0]
    assert job["status"] == "running" and job["approved_by_email"] == "policy: Security patches"
    audit = (await call(client, admin, "GET", "/org/audit", 200))["items"]
    approve = next(e for e in audit if e["action"] == "job.approve")
    assert approve["actor_email"] == "policy: Security patches" and approve["detail"]["auto_approved_by_policy"] == "Security patches"
    request = next(e for e in audit if e["action"] == "job.request")
    assert request["detail"]["auto_approve"] is True and request["detail"]["ring"] == 1


async def test_a_version_is_never_offered_twice_even_after_a_failure(client, db):
    admin = await onboard(client)
    m = await linux_machine(client, admin, "web-01", updates=("openssl",))
    g = await group(client, admin, "Canary", m)
    await make_policy(client, admin, g, auto_approve=True)
    job = await poll(client, db, m)
    await finish(client, m, job["id"], "failed")
    assert await poll(client, db, m) is None
    assert len(await jobs_of(client, admin, m)) == 1
    # a person can still ask again by hand
    again = await call(client, admin, "POST", "/jobs", 201, json={"agent_id": m["agent_id"], "packages": ["openssl"]})
    assert again["policy_name"] is None


async def test_a_new_version_is_a_new_offer(client, db):
    admin = await onboard(client)
    m = await linux_machine(client, admin, "web-01", updates=("openssl",))
    g = await group(client, admin, "Canary", m)
    await make_policy(client, admin, g, auto_approve=True)
    job = await poll(client, db, m)
    await finish(client, m, job["id"], "succeeded")
    await sql(db, "UPDATE pending_updates SET available_version = '3.0' WHERE agent_id = :a", a=m["agent_id"])
    assert await poll(client, db, m) is not None


async def test_scope_exclusions_and_non_matching_names(client, db):
    admin = await onboard(client)
    m = await linux_machine(client, admin, "web-01", updates=("openssl", "curl", "linux-image-5.15", "mysql-server"))
    await sql(db, "UPDATE pending_updates SET is_security = FALSE WHERE agent_id = :a AND name = 'curl'", a=m["agent_id"])
    g = await group(client, admin, "Canary", m)
    await make_policy(client, admin, g, exclude=["linux-image*", "mysql-server"])
    await poll(client, db, m)
    assert (await jobs_of(client, admin, m))[0]["packages"] == ["openssl"]  # curl is not a security update


async def test_the_all_scope_includes_everything_and_never_approves_by_itself(client, db):
    admin = await onboard(client)
    m = await linux_machine(client, admin, "web-01", updates=("openssl", "curl"))
    await sql(db, "UPDATE pending_updates SET is_security = FALSE WHERE agent_id = :a AND name = 'curl'", a=m["agent_id"])
    g = await group(client, admin, "Canary", m)
    await make_policy(client, admin, g, scope="all")
    assert await poll(client, db, m) is None
    job = (await jobs_of(client, admin, m))[0]
    assert sorted(job["packages"]) == ["curl", "openssl"] and job["status"] == "pending_approval"


async def test_at_most_twenty_updates_per_request_and_the_rest_follow(client, db):
    admin = await onboard(client)
    names = tuple(f"pkg{i:02d}" for i in range(25))
    m = await linux_machine(client, admin, "web-01", updates=names)
    g = await group(client, admin, "Canary", m)
    await make_policy(client, admin, g, auto_approve=True)
    first = await poll(client, db, m)
    assert len(json.loads(first["payload"])["params"]["packages"]) == 20
    await finish(client, m, first["id"], "succeeded")
    await sql(db, "DELETE FROM pending_updates WHERE agent_id = :a AND name < 'pkg20'", a=m["agent_id"])
    second = await poll(client, db, m)
    assert sorted(json.loads(second["payload"])["params"]["packages"]) == [f"pkg{i}" for i in range(20, 25)]


async def test_machines_not_in_a_ring_or_not_opted_in_or_under_an_inactive_policy_are_left_alone(client, db):
    admin = await onboard(client)
    inside = await linux_machine(client, admin, "in", updates=("openssl",))
    outside = await linux_machine(client, admin, "out", updates=("openssl",))
    g = await group(client, admin, "Canary", inside)
    p = await make_policy(client, admin, g, is_active=False)
    await poll(client, db, inside)
    assert await jobs_of(client, admin) == []
    await call(client, admin, "PUT", f"/policies/{p['id']}", 200, json=body(g))
    await poll(client, db, outside)
    assert await jobs_of(client, admin, outside) == []
    await poll(client, db, inside)
    assert len(await jobs_of(client, admin, inside)) == 1


async def test_a_machine_that_has_not_opted_in_gets_nothing(client, db):
    admin = await onboard(client)
    m = await linux_machine(client, admin, "web-01", updates=("openssl",))
    g = await group(client, admin, "Canary", m)
    await make_policy(client, admin, g, auto_approve=True)
    await sql(db, "UPDATE agents SET policy_checked_at = NULL WHERE id = :a", a=m["agent_id"])
    r = await client.post(f"{API}/agents/jobs/claim", json={"enabled": False}, headers=m["h"])
    assert r.json()["job"] is None
    assert await jobs_of(client, admin) == []


async def test_evaluation_is_limited_to_once_per_interval(client, db):
    admin = await onboard(client)
    m = await linux_machine(client, admin, "web-01", updates=("openssl",))
    g = await group(client, admin, "Canary", m)
    await make_policy(client, admin, g)
    await poll(client, db, m)
    (await jobs_of(client, admin, m))
    await call(client, admin, "POST", f"/jobs/{(await jobs_of(client, admin, m))[0]['id']}/reject", 200)
    # no reset of policy_checked_at this time: the machine asked again moments ago, so nothing happens
    r = await client.post(f"{API}/agents/jobs/claim", json={"enabled": True, "job_level": 2}, headers=m["h"])
    assert r.json()["job"] is None
    assert len(await jobs_of(client, admin, m)) == 1


async def test_a_policy_problem_never_stops_a_machine_getting_its_job(client, db, monkeypatch):
    admin = await onboard(client)
    m = await linux_machine(client, admin, "web-01", updates=("openssl",))
    job = await call(client, admin, "POST", "/jobs", 201, json={"agent_id": m["agent_id"], "packages": ["openssl"], "dry_run": True})

    async def boom(*a, **k):
        raise RuntimeError("bug")

    monkeypatch.setattr(pol, "evaluate_machine", boom)
    handed = await poll(client, db, m)
    assert handed and handed["id"] == job["id"]


async def test_restarts_follow_the_machines_permission(client, db):
    admin = await onboard(client)
    yes = await linux_machine(client, admin, "yes", updates=("openssl",))
    no = await linux_machine(client, admin, "no", updates=("openssl",))
    g = await group(client, admin, "Canary", yes, no)
    await make_policy(client, admin, g, reboot=True, max_attempts=2)
    await poll(client, db, yes, reboot=True)
    await poll(client, db, no, reboot=False)
    a = (await jobs_of(client, admin, yes))[0]
    b = (await jobs_of(client, admin, no))[0]
    assert a["reboot"] == "if_needed" and b["reboot"] == "never" and a["max_attempts"] == 2


async def test_windows_machines_get_windows_updates_not_apps(client, db):
    admin = await onboard(client)
    w = await windows_machine(client, admin, "desk-01")
    await sql(db, "SELECT 1")
    g = await group(client, admin, "Desks", w)
    await make_policy(client, admin, g, scope="all")
    await poll(client, db, w)
    job = (await jobs_of(client, admin, w))[0]
    assert job["kind"] == "install_windows_updates"
    assert all(p.startswith("KB") for p in job["packages"]) and job["packages"]


async def test_a_machine_under_a_window_with_an_old_agent_is_skipped(client, db):
    admin = await onboard(client)
    m = await linux_machine(client, admin, "web-01", updates=("openssl",))
    g = await group(client, admin, "Canary", m)
    await make_policy(client, admin, g)
    await call(client, admin, "POST", "/maintenance/windows", 201, json={
        "name": "Always", "timezone": "UTC", "days": [0, 1, 2, 3, 4, 5, 6], "start_time": "00:00", "duration_minutes": 1440})
    await poll(client, db, m, level=1)
    assert await jobs_of(client, admin, m) == []
    await poll(client, db, m, level=2)
    assert len(await jobs_of(client, admin, m)) == 1


async def test_a_retry_keeps_the_policy(client, db):
    admin = await onboard(client)
    m = await linux_machine(client, admin, "web-01", updates=("openssl",))
    g = await group(client, admin, "Canary", m)
    await make_policy(client, admin, g, auto_approve=True, max_attempts=2)
    job = await poll(client, db, m)
    await finish(client, m, job["id"], "failed", retryable=True)
    rows = await sql(db, "SELECT count(*) AS n, count(policy_id) AS withp FROM jobs WHERE agent_id = :a", a=m["agent_id"])
    assert (rows.n, rows.withp) == (2, 2)


# ------------------------------------------------------------------ rings


async def test_the_next_ring_waits_for_the_first(client, db):
    admin, canary, rest, p = await two_rings(client, db, soak_days=0)
    assert await poll(client, db, rest) is None
    assert await jobs_of(client, admin, rest) == []  # nobody in the canary ring has tried it yet
    job = (await jobs_of(client, admin, canary)) or []
    assert job == []
    await poll(client, db, canary)
    canary_job = (await jobs_of(client, admin, canary))[0]
    await call(client, admin, "POST", f"/jobs/{canary_job['id']}/approve", 200)
    assert await poll(client, db, rest) is None  # the canary request is still running, so still waiting
    assert await jobs_of(client, admin, rest) == []
    handed = await poll(client, db, canary)
    await finish(client, canary, handed["id"], "succeeded")
    await poll(client, db, rest)
    got = await jobs_of(client, admin, rest)
    assert len(got) == 1 and got[0]["ring"] == 2


async def test_the_soak_time_holds_the_next_ring_back(client, db):
    admin, canary, rest, p = await two_rings(client, db, soak_days=2, auto_approve=True)
    handed = await poll(client, db, canary)
    await finish(client, canary, handed["id"], "succeeded")
    await poll(client, db, rest)
    assert await jobs_of(client, admin, rest) == []
    held = await call(client, admin, "GET", f"/policies/{p['id']}/status", 200)
    assert held["held"][0]["state"] == "soaking" and held["held"][0]["name"] == "openssl"
    await sql(db, "UPDATE jobs SET finished_at = now() - interval '3 days' WHERE agent_id = :a", a=canary["agent_id"])
    await poll(client, db, rest)
    assert len(await jobs_of(client, admin, rest)) == 1


async def test_a_failure_pauses_the_next_ring_and_the_status_says_why(client, db):
    admin, canary, rest, p = await two_rings(client, db, soak_days=0, auto_approve=True)
    handed = await poll(client, db, canary)
    await finish(client, canary, handed["id"], "failed")
    await poll(client, db, rest)
    assert await jobs_of(client, admin, rest) == []
    st = await call(client, admin, "GET", f"/policies/{p['id']}/status", 200)
    assert st["held"][0]["state"] == "paused" and "0 of 1" in st["held"][0]["detail"]
    ring1, ring2 = st["rings"]
    assert (ring1["failed"], ring1["succeeded"]) == (1, 0) and ring2["held"] == 1 and ring2["open"] == 0


async def test_a_success_rate_below_the_threshold_pauses_but_enough_successes_release(client, db):
    admin = await onboard(client)
    c1 = await linux_machine(client, admin, "c1", updates=("openssl",))
    c2 = await linux_machine(client, admin, "c2", updates=("openssl",))
    rest = await linux_machine(client, admin, "rest", updates=("openssl",))
    g1 = await group(client, admin, "Canary", c1, c2)
    g2 = await group(client, admin, "Rest", rest)
    await make_policy(client, admin, g1, g2, soak_days=0, auto_approve=True, min_success_pct=50)
    j1 = await poll(client, db, c1)
    j2 = await poll(client, db, c2)
    await finish(client, c1, j1["id"], "succeeded")
    await poll(client, db, rest)
    assert await jobs_of(client, admin, rest) == []  # c2 is still running
    await finish(client, c2, j2["id"], "failed")
    await poll(client, db, rest)
    assert len(await jobs_of(client, admin, rest)) == 1  # one of two succeeded: exactly 50%


async def test_a_retry_chain_counts_once_by_its_last_attempt(client, db):
    admin, canary, rest, p = await two_rings(client, db, soak_days=0, auto_approve=True, max_attempts=2)
    first = await poll(client, db, canary)
    await finish(client, canary, first["id"], "failed", retryable=True)  # temporary: a second attempt follows
    await poll(client, db, rest)
    assert await jobs_of(client, admin, rest) == []  # not a failure yet: the retry is still to come
    st = await call(client, admin, "GET", f"/policies/{p['id']}/status", 200)
    assert st["rings"][0]["failed"] == 0 and st["rings"][0]["in_progress"] == 1


async def test_an_update_nobody_in_the_previous_ring_has_goes_straight_through(client, db):
    admin = await onboard(client)
    canary = await linux_machine(client, admin, "canary", updates=("curl",))
    rest = await linux_machine(client, admin, "rest", updates=("openssl",))
    g1 = await group(client, admin, "Canary", canary)
    g2 = await group(client, admin, "Rest", rest)
    await make_policy(client, admin, g1, g2, soak_days=30, auto_approve=True)
    await poll(client, db, rest)
    assert len(await jobs_of(client, admin, rest)) == 1


async def test_machines_that_cannot_test_an_update_do_not_hold_the_next_ring_up(client, db):
    admin = await onboard(client)
    canary = await linux_machine(client, admin, "canary", updates=("openssl",))
    rest = await linux_machine(client, admin, "rest", updates=("openssl",))
    g1 = await group(client, admin, "Canary", canary)
    g2 = await group(client, admin, "Rest", rest)
    await make_policy(client, admin, g1, g2, soak_days=0, auto_approve=True)
    await sql(db, "UPDATE agents SET jobs_enabled = FALSE WHERE id = :a", a=canary["agent_id"])  # not opted in
    await poll(client, db, rest)
    assert len(await jobs_of(client, admin, rest)) == 1
    await sql(db, "UPDATE agents SET jobs_enabled = TRUE, last_seen_at = now() - interval '5 days' WHERE id = :a", a=canary["agent_id"])
    # a machine that has not reported for days does not count either
    rest2 = await linux_machine(client, admin, "rest2", updates=("openssl",))
    await call(client, admin, "PUT", f"/groups/{g2}/machines", 200, json={"agent_ids": [rest["agent_id"], rest2["agent_id"]]})
    await poll(client, db, rest2)
    assert len(await jobs_of(client, admin, rest2)) == 1


async def test_a_declined_request_does_not_block_the_next_ring_forever(client, db):
    admin, canary, rest, p = await two_rings(client, db, soak_days=0)
    await poll(client, db, canary)
    job = (await jobs_of(client, admin, canary))[0]
    await call(client, admin, "POST", f"/jobs/{job['id']}/reject", 200)  # a person said no
    await poll(client, db, rest)
    assert len(await jobs_of(client, admin, rest)) == 1


async def test_three_rings_chain(client, db):
    admin = await onboard(client)
    ms = [await linux_machine(client, admin, n, updates=("openssl",)) for n in ("a", "b", "c")]
    gs = [await group(client, admin, f"Ring {i}", m) for i, m in enumerate(ms)]
    await make_policy(client, admin, *gs, soak_days=0, auto_approve=True)
    await poll(client, db, ms[2])
    assert await jobs_of(client, admin, ms[2]) == []
    for i, m in enumerate(ms):
        handed = await poll(client, db, m)
        assert handed, f"ring {i + 1} should have been released"
        await finish(client, m, handed["id"], "succeeded")


async def test_a_machine_in_two_rings_counts_as_the_earlier_one(client, db):
    admin = await onboard(client)
    m = await linux_machine(client, admin, "web-01", updates=("openssl",))
    g1 = await group(client, admin, "Canary", m)
    g2 = await group(client, admin, "Everyone", m)
    await make_policy(client, admin, g1, g2, soak_days=30, auto_approve=True)
    assert await poll(client, db, m) is not None


async def test_status_for_a_new_policy_and_the_export(client, db):
    admin, canary, rest, p = await two_rings(client, db)
    st = await call(client, admin, "GET", f"/policies/{p['id']}/status", 200)
    assert [r["group_name"] for r in st["rings"]] == ["Canary", "Everyone else"]
    assert st["rings"][0]["ready"] == 1 and st["rings"][0]["updates_waiting"] == 1 and st["rings"][0]["open"] == 1
    assert st["rings"][1]["held"] == 1 and st["held"][0]["state"] == "waiting"
    dump = await call(client, admin, "GET", "/org/export", 200)
    assert dump["update_policies"][0]["rings"] == ["Canary", "Everyone else"]
