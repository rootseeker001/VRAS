"""Remediation deadlines (SLAs) and the evidence report built from finding history."""

from sqlalchemy import text

from tests.helpers import add_member, onboard, pkg, register_machine, submit
from tests.test_distro_pipeline import add_cve
from tests.test_groups import MISSING, call, make_group

API = "/api/v1"


async def age(db, cve, days, **cols):
    """Make a recorded finding look `days` old (and optionally set other columns)."""
    sets = ["first_seen_at = now() - make_interval(days => :d)"] + [f"{k} = :{k}" for k in cols]
    async with db.begin() as conn:
        await conn.execute(
            text(f"UPDATE finding_history SET {', '.join(sets)} WHERE cve_id = :c"), {"d": days, "c": cve, **cols}
        )


async def close_after(db, cve, open_days, reason="fixed"):
    """Close a finding that was open for `open_days` days."""
    async with db.begin() as conn:
        await conn.execute(
            text(
                """UPDATE finding_history SET first_seen_at = now() - make_interval(days => :d),
                          closed_at = now(), closed_reason = :r WHERE cve_id = :c"""
            ),
            {"d": open_days, "c": cve, "r": reason},
        )


async def one_machine(client, db, cve="CVE-2099-0801", fixed_before="3.0"):
    await add_cve(db, cve, "acme", "widget", fixed_before)
    admin = await onboard(client)
    agent = await register_machine(client, admin, "web-01", os_version="CentOS Linux 7")
    await submit(client, agent, [pkg("widget", "1.0-1", source="rpm")])
    return admin, agent


async def report(client, admin, query=""):
    return await call(client, admin, "GET", f"/reports/remediation{query}", 200)


# ------------------------------------------------------------------ the policy


async def test_the_defaults_apply_until_an_organization_sets_its_own(client, db):
    admin = await onboard(client)
    assert await call(client, admin, "GET", "/sla", 200) == {
        "critical_days": 7, "high_days": 30, "medium_days": 90, "low_days": 180, "kev_days": 14, "is_default": True,
    }  # fmt: skip


async def test_an_admin_sets_and_resets_the_policy_and_it_is_audited(client, db):
    admin = await onboard(client)
    mine = {"critical_days": 3, "high_days": 14, "medium_days": 60, "low_days": 120, "kev_days": 5}
    got = await call(client, admin, "PUT", "/sla", 200, json=mine)
    assert got == {**mine, "is_default": False}
    assert (await call(client, admin, "GET", "/sla", 200))["critical_days"] == 3
    await call(client, admin, "PUT", "/sla", 200, json={**mine, "critical_days": 4})  # a second save updates
    assert (await call(client, admin, "GET", "/sla", 200))["critical_days"] == 4
    assert (await call(client, admin, "DELETE", "/sla", 200))["is_default"] is True
    actions = [e["action"] for e in (await client.get(f"{API}/org/audit", headers=admin.h)).json()["items"]]
    assert actions.count("sla.update") == 2 and "sla.reset" in actions


async def test_a_policy_that_makes_no_sense_is_refused(client, db):
    admin = await onboard(client)
    ok = {"critical_days": 7, "high_days": 30, "medium_days": 90, "low_days": 180, "kev_days": 14}
    for bad in (
        {"critical_days": 40},  # critical slower than high
        {"low_days": 60},  # low faster than medium
        {"critical_days": 0},
        {"high_days": 731},
        {"kev_days": -1},
    ):
        resp = await client.put(f"{API}/sla", json={**ok, **bad}, headers=admin.h)
        assert resp.status_code == 422, (bad, resp.text)
    assert (await call(client, admin, "GET", "/sla", 200))["is_default"] is True


async def test_only_an_admin_can_change_the_policy_but_everyone_can_read_it(client, db):
    admin = await onboard(client)
    viewer = await add_member(db, admin.org_id, "viewer")
    analyst = await add_member(db, admin.org_id, "analyst")
    body = {"critical_days": 7, "high_days": 30, "medium_days": 90, "low_days": 180, "kev_days": 14}
    for user in (viewer, analyst):
        await call(client, user, "PUT", "/sla", 403, json=body)
        await call(client, user, "DELETE", "/sla", 403)
        await call(client, user, "GET", "/sla", 200)
        await call(client, user, "GET", "/reports/remediation", 200)


async def test_one_organizations_policy_never_applies_to_another(client, db):
    a, b = await onboard(client, "A"), await onboard(client, "B")
    await call(client, a, "PUT", "/sla", 200,
               json={"critical_days": 1, "high_days": 2, "medium_days": 3, "low_days": 4, "kev_days": 1})  # fmt: skip
    assert (await call(client, b, "GET", "/sla", 200))["is_default"] is True


# ------------------------------------------------------------------ open findings and breaches


async def test_a_young_open_finding_is_within_its_deadline(client, db):
    admin, _ = await one_machine(client, db)
    await age(db, "CVE-2099-0801", 3)  # HIGH: 30 days
    r = await report(client, admin)
    assert r["open"]["total"] == 1 and r["open"]["breached"] == 0 and r["open"]["worst"] == []
    high = next(s for s in r["open"]["by_severity"] if s["severity"] == "HIGH")
    assert high["open"] == 1 and high["breached"] == 0 and high["deadline_days"] == 30
    assert 2.9 < high["oldest_days"] < 3.1


async def test_an_old_open_finding_is_breached_and_listed_worst_first(client, db):
    await add_cve(db, "CVE-2099-0802", "acme", "gadget", "3.0")
    admin, agent = await one_machine(client, db)
    await submit(client, agent, [pkg("widget", "1.0-1", source="rpm"), pkg("gadget", "1.0-1", source="rpm")])
    await age(db, "CVE-2099-0801", 40)  # 10 days over
    await age(db, "CVE-2099-0802", 100)  # 70 days over
    r = await report(client, admin)
    assert r["open"]["breached"] == 2
    assert [w["cve_id"] for w in r["open"]["worst"]] == ["CVE-2099-0802", "CVE-2099-0801"]
    worst = r["open"]["worst"][0]
    assert worst["hostname"] == "web-01" and worst["package"] == "gadget 1.0-1" and worst["deadline_days"] == 30
    assert 69.9 < worst["days_overdue"] < 70.1


async def test_the_organizations_own_deadline_decides_what_is_breached(client, db):
    admin, _ = await one_machine(client, db)
    await age(db, "CVE-2099-0801", 10)
    assert (await report(client, admin))["open"]["breached"] == 0
    await call(client, admin, "PUT", "/sla", 200,
               json={"critical_days": 2, "high_days": 5, "medium_days": 90, "low_days": 180, "kev_days": 14})  # fmt: skip
    r = await report(client, admin)
    assert r["open"]["breached"] == 1 and r["policy"]["high_days"] == 5


async def test_a_known_exploited_finding_gets_the_shorter_deadline(client, db):
    admin, _ = await one_machine(client, db)
    await age(db, "CVE-2099-0801", 20)  # inside HIGH's 30 days, outside KEV's 14
    assert (await report(client, admin))["open"]["breached"] == 0
    async with db.begin() as conn:
        await conn.execute(
            text("INSERT INTO exploit_references (cve_id, source, exploit_id) VALUES ('CVE-2099-0801', 'cisa_kev', 'x')")
        )
    r = await report(client, admin)  # KEV status is read live for open findings
    assert r["open"]["breached"] == 1
    assert r["open"]["worst"][0]["kev"] is True and r["open"]["worst"][0]["deadline_days"] == 14


async def test_a_kev_deadline_longer_than_the_severity_one_changes_nothing(client, db):
    admin, _ = await one_machine(client, db)
    await call(client, admin, "PUT", "/sla", 200,
               json={"critical_days": 7, "high_days": 10, "medium_days": 90, "low_days": 180, "kev_days": 60})  # fmt: skip
    async with db.begin() as conn:
        await conn.execute(
            text("INSERT INTO exploit_references (cve_id, source, exploit_id) VALUES ('CVE-2099-0801', 'cisa_kev', 'x')")
        )
    await age(db, "CVE-2099-0801", 12)
    assert (await report(client, admin))["open"]["worst"][0]["deadline_days"] == 10


async def test_findings_already_open_at_the_start_are_flagged_as_estimates(client, db):
    admin, _ = await one_machine(client, db)
    await age(db, "CVE-2099-0801", 50, first_seen_estimated=True)
    r = await report(client, admin)
    assert r["open"]["already_open_at_start"] == 1
    assert r["open"]["breached"] == 1 and r["open"]["worst"][0]["first_seen_estimated"] is True  # still overdue
    assert r["tracking_since"] is None  # no measured finding yet


# ------------------------------------------------------------------ closed findings and time to fix


async def test_time_to_fix_and_the_share_fixed_in_time(client, db):
    admin, agent = await one_machine(client, db)
    for n, cve in enumerate(("CVE-2099-0811", "CVE-2099-0812", "CVE-2099-0813")):
        await add_cve(db, cve, "acme", f"tool{n}", "3.0")
    await submit(client, agent, [pkg(f"tool{n}", "1.0-1", source="rpm") for n in range(3)])
    async with db.begin() as conn:  # leave only the three we measure
        await conn.execute(text("DELETE FROM finding_history WHERE cve_id = 'CVE-2099-0801'"))
    await close_after(db, "CVE-2099-0811", 10)
    await close_after(db, "CVE-2099-0812", 20)
    await close_after(db, "CVE-2099-0813", 40)  # 10 days late (HIGH = 30)
    c = (await report(client, admin))["closed"]
    assert (c["total"], c["fixed"], c["measured"], c["within_deadline"]) == (3, 3, 3, 2)
    assert 19.9 < c["median_days"] < 20.1  # exact percentile of 10, 20, 40
    assert 35.9 < c["p90_days"] < 36.1  # 20 + 0.8 * (40 - 20) -> 36
    high = next(s for s in c["by_severity"] if s["severity"] == "HIGH")
    assert high["measured"] == 3 and high["within_deadline"] == 2


async def test_only_real_fixes_count_towards_time_to_fix(client, db):
    admin, agent = await one_machine(client, db)
    reasons = {"CVE-2099-0821": "fixed", "CVE-2099-0822": "resolved", "CVE-2099-0823": "false_positive",
               "CVE-2099-0824": "no_longer_matches", "CVE-2099-0825": "machine_removed"}  # fmt: skip
    for n, cve in enumerate(reasons):
        await add_cve(db, cve, "acme", f"lib{n}", "3.0")
    await submit(client, agent, [pkg(f"lib{n}", "1.0-1", source="rpm") for n in range(5)])
    async with db.begin() as conn:
        await conn.execute(text("DELETE FROM finding_history WHERE cve_id = 'CVE-2099-0801'"))
    for cve, reason in reasons.items():
        await close_after(db, cve, 5, reason)
    c = (await report(client, admin))["closed"]
    assert (c["total"], c["fixed"], c["resolved"], c["false_positive"], c["other"]) == (5, 1, 1, 1, 2)
    assert c["measured"] == 2


async def test_estimated_start_times_are_left_out_of_time_to_fix(client, db):
    admin, _ = await one_machine(client, db)
    await close_after(db, "CVE-2099-0801", 200)
    async with db.begin() as conn:
        await conn.execute(text("UPDATE finding_history SET first_seen_estimated = TRUE"))
    c = (await report(client, admin))["closed"]
    assert c["total"] == 1 and c["fixed"] == 1  # it was closed, so it is counted…
    assert c["measured"] == 0 and c["median_days"] is None and c["p90_days"] is None  # …but not timed


async def test_nothing_to_report_gives_empty_figures_not_errors(client, db):
    admin = await onboard(client)
    r = await report(client, admin)
    assert r["open"]["total"] == 0 and r["closed"]["total"] == 0
    assert r["closed"]["median_days"] is None and r["coverage"] == {"machines": 0, "reporting": 0, "silent": 0}
    assert [s["severity"] for s in r["open"]["by_severity"]] == ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


async def test_the_period_limits_what_counts_as_closed(client, db):
    admin, _ = await one_machine(client, db)
    await close_after(db, "CVE-2099-0801", 5)
    async with db.begin() as conn:
        await conn.execute(text("UPDATE finding_history SET closed_at = now() - interval '60 days'"))
    assert (await report(client, admin, "?days=30"))["closed"]["total"] == 0
    assert (await report(client, admin, "?days=90"))["closed"]["total"] == 1


async def test_the_weekly_series_covers_the_period_and_counts_openings_and_fixes(client, db):
    admin, _ = await one_machine(client, db)
    r = await report(client, admin, "?days=28")
    assert 4 <= len(r["weekly"]) <= 6
    assert sum(w["opened"] for w in r["weekly"]) == 1 and sum(w["closed"] for w in r["weekly"]) == 0
    await close_after(db, "CVE-2099-0801", 1)
    r = await report(client, admin, "?days=28")
    assert sum(w["closed"] for w in r["weekly"]) == 1
    assert [w["week"] for w in r["weekly"]] == sorted(w["week"] for w in r["weekly"])


async def test_the_period_must_be_sensible(client, db):
    admin = await onboard(client)
    for bad in (0, 6, 401, "x"):
        assert (await client.get(f"{API}/reports/remediation?days={bad}", headers=admin.h)).status_code == 422


# ------------------------------------------------------------------ coverage


async def test_coverage_counts_machines_that_stopped_reporting(client, db):
    admin, agent = await one_machine(client, db)
    other = await register_machine(client, admin, "web-02", os_version="CentOS Linux 7")
    await submit(client, other, [pkg("bash", "5.0", source="rpm")])
    async with db.begin() as conn:
        await conn.execute(text("UPDATE agents SET last_seen_at = now() - interval '5 days' WHERE hostname = 'web-02'"))
    assert (await report(client, admin))["coverage"] == {"machines": 2, "reporting": 1, "silent": 1}


# ------------------------------------------------------------------ groups and isolation


async def test_a_group_narrows_the_report_to_its_machines(client, db):
    await add_cve(db, "CVE-2099-0831", "acme", "gizmo", "3.0")
    admin, agent = await one_machine(client, db)
    other = await register_machine(client, admin, "web-02", os_version="CentOS Linux 7")
    await submit(client, other, [pkg("gizmo", "1.0-1", source="rpm")])
    await age(db, "CVE-2099-0801", 50)
    await age(db, "CVE-2099-0831", 50)
    group = await make_group(client, admin, "Prod", [agent["agent_id"]])
    assert (await report(client, admin))["open"]["breached"] == 2
    r = await report(client, admin, f"?group_id={group['id']}")
    assert r["open"]["breached"] == 1 and r["open"]["worst"][0]["cve_id"] == "CVE-2099-0801"
    assert r["coverage"]["machines"] == 1
    export = await call(client, admin, "GET", f"/reports/remediation/export?group_id={group['id']}", 200)
    assert [i["cve_id"] for i in export["items"]] == ["CVE-2099-0801"]


async def test_an_unknown_or_foreign_group_is_not_found(client, db):
    a, b = await onboard(client, "A"), await onboard(client, "B")
    foreign = await make_group(client, b, "Theirs")
    for gid in (MISSING, foreign["id"]):
        await call(client, a, "GET", f"/reports/remediation?group_id={gid}", 404)
        await call(client, a, "GET", f"/reports/remediation/export?group_id={gid}", 404)


async def test_one_organization_never_sees_anothers_findings(client, db):
    admin, _ = await one_machine(client, db)
    await age(db, "CVE-2099-0801", 99)
    other = await onboard(client, "Other")
    r = await report(client, other)
    assert r["open"]["total"] == 0 and r["coverage"]["machines"] == 0
    assert (await call(client, other, "GET", "/reports/remediation/export", 200))["items"] == []


# ------------------------------------------------------------------ export


async def test_the_export_has_one_row_per_finding_with_a_verdict(client, db):
    await add_cve(db, "CVE-2099-0841", "acme", "doohickey", "3.0")
    admin, agent = await one_machine(client, db)
    await submit(client, agent, [pkg("widget", "1.0-1", source="rpm"), pkg("doohickey", "1.0-1", source="rpm")])
    await age(db, "CVE-2099-0801", 45)  # open and late
    await close_after(db, "CVE-2099-0841", 10)  # fixed on time
    out = await call(client, admin, "GET", "/reports/remediation/export", 200)
    assert out["truncated"] is False
    rows = {i["cve_id"]: i for i in out["items"]}
    assert rows["CVE-2099-0801"]["verdict"] == "late" and rows["CVE-2099-0801"]["closed_at"] is None
    assert rows["CVE-2099-0841"]["verdict"] == "on time" and rows["CVE-2099-0841"]["closed_reason"] == "fixed"
    assert rows["CVE-2099-0841"]["package"] == "doohickey" and rows["CVE-2099-0841"]["version"] == "1.0-1"


async def test_the_export_leaves_out_findings_closed_before_the_period(client, db):
    admin, _ = await one_machine(client, db)
    await close_after(db, "CVE-2099-0801", 5)
    async with db.begin() as conn:
        await conn.execute(text("UPDATE finding_history SET closed_at = now() - interval '200 days'"))
    assert (await call(client, admin, "GET", "/reports/remediation/export?days=90", 200))["items"] == []
