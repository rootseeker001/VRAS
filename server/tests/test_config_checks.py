"""Configuration checks (9h): what agents report about machine settings, stored apart from findings, shown on their own page."""

import csv
import io
import re
from pathlib import Path

from sqlalchemy import text

from app.deps import API_KEY_ROUTES
from app.services import compliance, config_checks, insurer
from tests.helpers import add_member, onboard, pkg, register_machine
from tests.test_groups import call, make_group

AGENT_DIR = Path(__file__).resolve().parents[2] / "agent"


def check(cid, status="pass", detail=""):
    return {"id": cid, "status": status, "detail": detail}


async def report(client, agent, checks, *, config=True):
    body = {"packages": [pkg("curl", "8.5.0")]}
    if config:
        body["config"] = {"checks": checks}
    resp = await client.post("/api/v1/inventory", json=body, headers=agent["h"])
    assert resp.status_code == 202, resp.text


async def machines(client, admin):
    """One Linux server, one Windows PC and one Mac, none of which has reported configuration yet."""
    lin = await register_machine(client, admin, "web-01", os_version="Ubuntu 22.04")
    win = await register_machine(client, admin, "win-01", os_type="windows", os_version="Windows 11")
    mac = await register_machine(client, admin, "mac-01", os_type="macos", os_version="macOS 14")
    return lin, win, mac


# ------------------------------------------------------------------ the catalog


def test_every_check_has_words_and_a_known_topic():
    ids = [c["id"] for c in config_checks.CATALOG]
    assert len(ids) == len(set(ids))
    for c in config_checks.CATALOG:
        assert re.fullmatch(r"(lin|win|mac)\.[a-z0-9_]{2,40}", c["id"])
        assert c["id"].startswith(config_checks.OS_PREFIX[c["os"]])
        assert c["topic"] in config_checks.TOPICS and c["severity"] in config_checks.SEVERITIES
        assert c["title"] and len(c["why"]) > 20 and len(c["fix"]) > 20
        assert c["cis"] and c["cis"].startswith("CIS Controls v8, safeguard ")
    assert "not the CIS Benchmarks" in config_checks.CIS_NOTE


def test_the_agents_and_the_server_know_the_same_checks():
    """A check the agent can send but the server cannot explain would be dropped; one the server lists but no agent sends would stay empty."""
    found = set()
    for path in AGENT_DIR.glob("*/collectors/config.py"):
        found |= set(re.findall(r"[\"']((?:lin|win|mac)\.[a-z0-9_]+)[\"']", path.read_text()))
    assert found == {c["id"] for c in config_checks.CATALOG}


def test_configuration_is_not_open_to_api_keys():
    assert not any(r.startswith("/config") for r in API_KEY_ROUTES)


# ------------------------------------------------------------------ ingesting


async def test_results_are_stored_and_replaced_not_piled_up(client, db):
    admin = await onboard(client)
    lin, *_ = await machines(client, admin)
    await report(client, lin, [check("lin.firewall", "fail", "ufw is inactive"), check("lin.aslr", "pass"), check("lin.time_sync", "unknown")])
    first = await call(client, admin, "GET", f"/config/machines/{lin['agent_id']}", 200)
    assert {r["id"]: r["status"] for r in first["results"]} == {"lin.firewall": "fail", "lin.aslr": "pass", "lin.time_sync": "unknown"}
    assert [r["id"] for r in first["results"]][0] == "lin.firewall"  # failures first
    assert first["results"][0]["detail"] == "ufw is inactive" and first["results"][0]["fix"]

    await report(client, lin, [check("lin.firewall", "pass")])
    again = await call(client, admin, "GET", f"/config/machines/{lin['agent_id']}", 200)
    assert [r["id"] for r in again["results"]] == ["lin.firewall"]  # checks the agent stopped sending are gone


async def test_unknown_ids_and_other_systems_checks_are_ignored(client, db):
    admin = await onboard(client)
    lin, win, _ = await machines(client, admin)
    await report(client, lin, [check("lin.firewall", "pass"), check("lin.from_the_future", "fail"), check("win.firewall", "fail")])
    got = await call(client, admin, "GET", f"/config/machines/{lin['agent_id']}", 200)
    assert [r["id"] for r in got["results"]] == ["lin.firewall"]  # a newer agent's check and a Windows check on Linux are dropped
    await report(client, win, [check("win.firewall", "fail", "Public profile is off")])
    assert [r["id"] for r in (await call(client, admin, "GET", f"/config/machines/{win['agent_id']}", 200))["results"]] == ["win.firewall"]


async def test_bad_input_is_refused_not_stored(client, db):
    admin = await onboard(client)
    lin, *_ = await machines(client, admin)
    for bad in (
        [check("firewall", "pass")],
        [check("lin.firewall", "maybe")],
        [check("lin.firewall", "pass", "x" * 201)],
        [check("lin.firewall"), ] * 61,
        [check("lin.FIREWALL", "pass")],
    ):
        resp = await client.post("/api/v1/inventory", json={"packages": [pkg("curl", "8.5.0")], "config": {"checks": bad}}, headers=lin["h"])
        assert resp.status_code == 422, bad[:1]
    async with db.connect() as conn:
        assert (await conn.execute(text("SELECT count(*) FROM config_results"))).scalar_one() == 0


async def test_an_old_agent_that_sends_no_config_leaves_results_alone(client, db):
    admin = await onboard(client)
    lin, *_ = await machines(client, admin)
    await report(client, lin, [check("lin.firewall", "fail")])
    await report(client, lin, [], config=False)  # agents before 0.14.0, or a run where the collector was off
    got = await call(client, admin, "GET", f"/config/machines/{lin['agent_id']}", 200)
    assert [r["id"] for r in got["results"]] == ["lin.firewall"]


async def test_detail_is_cleaned_of_control_characters(client, db):
    admin = await onboard(client)
    lin, *_ = await machines(client, admin)
    await report(client, lin, [check("lin.firewall", "fail", "ufw\x00 is\x1b[31m off")])
    got = await call(client, admin, "GET", f"/config/machines/{lin['agent_id']}", 200)
    assert got["results"][0]["detail"] == "ufw is[31m off"


# ------------------------------------------------------------------ history


async def changes(db):
    async with db.connect() as conn:
        return [tuple(r) for r in await conn.execute(text("SELECT check_id, from_status, to_status FROM config_changes ORDER BY id"))]


async def test_a_flip_between_pass_and_fail_is_recorded_once(client, db):
    admin = await onboard(client)
    lin, *_ = await machines(client, admin)
    await report(client, lin, [check("lin.firewall", "fail"), check("lin.aslr", "pass")])
    assert await changes(db) == []  # the first report is a starting point, not a change
    await report(client, lin, [check("lin.firewall", "pass"), check("lin.aslr", "pass")])
    assert await changes(db) == [("lin.firewall", "fail", "pass")]
    await report(client, lin, [check("lin.firewall", "pass")])  # no change, nothing new
    assert len(await changes(db)) == 1
    got = await call(client, admin, "GET", f"/config/machines/{lin['agent_id']}", 200)
    assert [(c["check_id"], c["from_status"], c["to_status"]) for c in got["changes"]] == [("lin.firewall", "fail", "pass")]
    assert got["changes"][0]["title"]


async def test_unknown_in_between_is_not_a_change_and_flapping_is_throttled(client, db):
    admin = await onboard(client)
    lin, *_ = await machines(client, admin)
    await report(client, lin, [check("lin.firewall", "pass")])
    await report(client, lin, [check("lin.firewall", "unknown")])  # could not be read this time
    await report(client, lin, [check("lin.firewall", "fail")])
    assert await changes(db) == []  # pass -> unknown -> fail: the flip is only counted between two real answers
    await report(client, lin, [check("lin.firewall", "pass")])
    await report(client, lin, [check("lin.firewall", "fail")])
    await report(client, lin, [check("lin.firewall", "pass")])
    assert len(await changes(db)) == 1  # a check that flaps is recorded at most once an hour


async def test_old_changes_are_pruned_with_the_finding_history(client, db):
    admin = await onboard(client)
    lin, *_ = await machines(client, admin)
    await report(client, lin, [check("lin.firewall", "fail")])
    await report(client, lin, [check("lin.firewall", "pass")])
    async with db.begin() as conn:
        await conn.execute(text("UPDATE config_changes SET changed_at = now() - interval '500 days'"))
    from app.config import Settings
    from app.services.history import prune_history

    assert await prune_history(db, Settings(history_keep_days=0)) == 0
    assert await prune_history(db, Settings(history_keep_days=400)) == 1
    assert await changes(db) == []
    got = await call(client, admin, "GET", f"/config/machines/{lin['agent_id']}", 200)
    assert got["results"]  # current results are never pruned


async def test_results_go_with_the_machine(client, db):
    admin = await onboard(client)
    lin, *_ = await machines(client, admin)
    await report(client, lin, [check("lin.firewall", "fail")])
    await report(client, lin, [check("lin.firewall", "pass")])
    async with db.begin() as conn:
        await conn.execute(text("DELETE FROM agents WHERE id = :a"), {"a": lin["agent_id"]})
    async with db.connect() as conn:
        assert (await conn.execute(text("SELECT count(*) FROM config_results"))).scalar_one() == 0
        assert (await conn.execute(text("SELECT count(*) FROM config_changes"))).scalar_one() == 0


# ------------------------------------------------------------------ reading


async def fleet_with_results(client):
    admin = await onboard(client)
    lin, win, mac = await machines(client, admin)
    await report(client, lin, [check("lin.firewall", "fail", "ufw inactive"), check("lin.ssh_root_login", "fail", "PermitRootLogin yes"), check("lin.aslr", "pass")])
    await report(client, win, [check("win.firewall", "pass"), check("win.bitlocker", "fail", "C: not protected"), check("win.uac", "unknown")])
    return admin, lin, win, mac


async def test_overview_counts_per_check_and_per_machine(client, db):
    admin, lin, win, mac = await fleet_with_results(client)
    o = await call(client, admin, "GET", "/config", 200)
    assert o["summary"] == {**o["summary"], "machines": 3, "reporting": 2, "failed_checks": 3, "machines_with_failures": 2, "high_failures": 2}
    by_id = {c["id"]: c for c in o["checks"]}
    assert by_id["lin.firewall"]["failed"] == 1 and by_id["lin.aslr"]["passed"] == 1 and by_id["win.uac"]["unknown"] == 1
    assert "mac.filevault" not in by_id  # a check nobody reported is not listed as passing
    assert o["checks"][0]["severity"] == "high"  # worst first
    names = [m["hostname"] for m in o["machines"]]
    assert names[-1] == "mac-01" and next(m for m in o["machines"] if m["hostname"] == "mac-01")["reporting"] is False
    assert next(m for m in o["machines"] if m["hostname"] == "web-01")["worst_severity"] == "high"
    assert "not the CIS Benchmarks" in o["note"]

    only_win = await call(client, admin, "GET", "/config?os_type=windows", 200)
    assert only_win["summary"]["machines"] == 1 and {c["os"] for c in only_win["checks"]} == {"windows"}


async def test_scoping_by_group(client, db):
    admin, lin, win, mac = await fleet_with_results(client)
    g = await make_group(client, admin, "Servers", [lin["agent_id"]])
    o = await call(client, admin, "GET", f"/config?group_id={g['id']}", 200)
    assert o["summary"]["machines"] == 1 and o["summary"]["failed_checks"] == 2
    await call(client, admin, "GET", "/config?group_id=00000000-0000-0000-0000-000000000000", 404)
    csv_text = (await client.get(f"/api/v1/config/export.csv?group_id={g['id']}", headers=admin.h)).text
    assert "win-01" not in csv_text and "web-01" in csv_text


async def test_check_detail_lists_machines_and_the_fix(client, db):
    admin, lin, win, mac = await fleet_with_results(client)
    d = await call(client, admin, "GET", "/config/checks/lin.firewall", 200)
    assert d["check"]["fix"] and d["check"]["why"] and d["check"]["cis"].startswith("CIS Controls v8")
    assert [(m["hostname"], m["status"], m["detail"]) for m in d["machines"]] == [("web-01", "fail", "ufw inactive")]
    await call(client, admin, "GET", "/config/checks/lin.nope", 404)


async def test_machine_detail_for_another_organizations_machine_is_not_found(client, db):
    admin, lin, *_ = await fleet_with_results(client)
    other = await onboard(client, "Other Co")
    await call(client, other, "GET", f"/config/machines/{lin['agent_id']}", 404)
    o = await call(client, other, "GET", "/config", 200)
    assert o["summary"]["machines"] == 0 and o["checks"] == []


async def test_a_viewer_can_read_it_and_a_stranger_cannot(client, db):
    admin, lin, *_ = await fleet_with_results(client)
    viewer = await add_member(db, admin.org_id, "viewer")
    assert (await call(client, viewer, "GET", "/config", 200))["summary"]["failed_checks"] == 3
    assert (await client.get("/api/v1/config")).status_code == 401
    assert (await client.get("/api/v1/config", headers=lin["h"])).status_code in (401, 403)


async def test_csv_has_one_row_per_result_and_the_fix_only_for_failures(client, db):
    admin, *_ = await fleet_with_results(client)
    resp = await client.get("/api/v1/config/export.csv", headers=admin.h)
    assert resp.status_code == 200 and resp.headers["content-type"].startswith("text/csv")
    assert "attachment" in resp.headers["content-disposition"] and resp.headers["cache-control"] == "no-store"
    rows = list(csv.DictReader(io.StringIO(resp.text.lstrip("﻿"))))
    assert len(rows) == 6
    fails = [r for r in rows if r["result"] == "fail"]
    assert len(fails) == 3 and all(r["how_to_fix"] for r in fails)
    assert all(r["how_to_fix"] == "" for r in rows if r["result"] != "fail")


async def test_csv_cells_cannot_run_as_formulas(client, db):
    admin = await onboard(client)
    lin, *_ = await machines(client, admin)
    await report(client, lin, [check("lin.firewall", "fail", "=HYPERLINK(\"http://x\")")])
    rows = list(csv.DictReader(io.StringIO((await client.get("/api/v1/config/export.csv", headers=admin.h)).text.lstrip("﻿"))))
    assert rows[0]["evidence"].startswith("'=")


async def test_download_my_data_includes_the_results(client, db):
    admin, *_ = await fleet_with_results(client)
    resp = await client.get("/api/v1/org/export", headers=admin.h)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert len(data["config_results"]) == 6 and {r["machine"] for r in data["config_results"]} == {"web-01", "win-01"}
    assert data["config_changes"] == []


async def test_configuration_never_reaches_risks_overview_or_alerts(client, db):
    admin, *_ = await fleet_with_results(client)
    assert (await call(client, admin, "GET", "/risks", 200))["total"] == 0
    summary = await call(client, admin, "GET", "/dashboard/summary", 200)
    assert summary["open_risks"] == {"critical": 0, "high": 0, "medium": 0, "low": 0}
    actions = await call(client, admin, "GET", "/actions", 200)
    assert actions["actions"] == [] and actions["no_fix"] == [] and actions["open_findings"] == 0


# ------------------------------------------------------------------ the packs


def find(pack, cid):
    return next(c for c in pack["controls"] if c["id"] == cid)


async def test_compliance_uses_configuration_and_never_treats_silence_as_a_pass(client, db):
    admin = await onboard(client)
    await machines(client, admin)
    quiet = await call(client, admin, "GET", "/compliance/cyber_essentials", 200)
    fw = find(quiet, "CE-FW")
    assert fw["coverage"] == "partly" and fw["result"] == "ok"  # nothing failed, but the line below says nothing was checked
    assert fw["checks"][0]["status"] == "info" and "not a pass" in fw["checks"][0]["text"]


async def test_compliance_flags_a_failing_firewall_and_passes_when_all_pass(client, db):
    admin, lin, win, mac = await fleet_with_results(client)
    pack = await call(client, admin, "GET", "/compliance/cyber_essentials", 200)
    fw = find(pack, "CE-FW")
    assert fw["result"] == "attention" and "1 without an active host firewall" in fw["checks"][0]["text"] and "2 of 3" in fw["checks"][0]["text"]
    await report(client, lin, [check("lin.firewall", "pass")])
    ok = find(await call(client, admin, "GET", "/compliance/cyber_essentials", 200), "CE-FW")
    assert ok["checks"][0]["status"] == "ok" and "all passed" in ok["checks"][0]["text"]
    assert "do not report" in ok["checks"][0]["text"]  # the Mac says nothing, and the pack says so


def test_a_control_that_vras_cannot_see_has_no_checks():
    for fw in compliance.FRAMEWORKS.values():
        for c in fw["controls"]:
            assert (c["coverage"] == "not_covered") == (not c["checks"]), c["id"]


async def test_insurer_answers_come_from_configuration(client, db):
    admin = await onboard(client)
    lin, win, mac = await machines(client, admin)
    quiet = await call(client, admin, "GET", "/insurer-pack", 200)
    answers = {a["id"]: a for a in quiet["pack"]["answers"]}
    assert answers["host_firewall"]["answer"] == "not_evidenced" and answers["disk_encryption"]["answer"] == "not_evidenced"
    assert "network firewalls" in {a["id"]: a for a in quiet["pack"]["not_evidenced"]}["firewall"]["question"].lower()

    await report(client, lin, [check("lin.firewall", "pass"), check("lin.disk_encryption", "pass")])
    await report(client, win, [check("win.firewall", "fail", "x"), check("win.bitlocker", "fail", "x")])
    await report(client, mac, [check("mac.firewall", "pass"), check("mac.filevault", "pass")])
    got = {a["id"]: a for a in (await call(client, admin, "GET", "/insurer-pack", 200))["pack"]["answers"]}
    assert got["host_firewall"]["answer"] == "partly" and "1 of 3" in got["host_firewall"]["detail"]
    assert got["disk_encryption"]["answer"] == "partly"

    await report(client, win, [check("win.firewall", "pass"), check("win.bitlocker", "pass")])
    full = {a["id"]: a for a in (await call(client, admin, "GET", "/insurer-pack", 200))["pack"]["answers"]}
    assert full["host_firewall"]["answer"] == "yes" and full["disk_encryption"]["answer"] == "yes"


async def test_one_reporting_machine_out_of_three_is_partly_not_yes(client, db):
    admin = await onboard(client)
    lin, *_ = await machines(client, admin)
    await report(client, lin, [check("lin.firewall", "pass")])
    got = {a["id"]: a for a in (await call(client, admin, "GET", "/insurer-pack", 200))["pack"]["answers"]}
    assert got["host_firewall"]["answer"] == "partly" and "2 machines did not report" in got["host_firewall"]["detail"]


def test_the_insurer_list_of_unseen_things_no_longer_claims_disk_encryption():
    assert "encryption" not in {k for k, *_ in insurer.NOT_EVIDENCED}
