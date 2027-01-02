"""Compliance audit packs (9f): evidence mapped to the controls of four frameworks, as data, CSV and PDF."""

import csv
import io

import pytest
from sqlalchemy import text

from app.deps import API_KEY_ROUTES
from app.services import compliance
from tests.helpers import add_member, onboard, pkg, register_machine, submit
from tests.test_groups import call, fleet, make_group
from tests.test_sla import age

KEYS = ("cyber_essentials", "iso27001", "pci_dss", "hipaa")


async def pack(client, user, framework="cyber_essentials", query=""):
    return await call(client, user, "GET", f"/compliance/{framework}{query}", 200)


def control(p, cid):
    return next(c for c in p["controls"] if c["id"] == cid)


# ------------------------------------------------------------------ definitions


def test_every_framework_is_well_formed():
    assert set(compliance.FRAMEWORKS) == set(KEYS)
    for key, fw in compliance.FRAMEWORKS.items():
        ids = [c["id"] for c in fw["controls"]]
        assert len(ids) == len(set(ids)) >= 5, key
        for c in fw["controls"]:
            assert c["coverage"] in ("evidenced", "partly", "not_covered"), c["id"]
            assert c["title"] and c["asks"] and c["note"], c["id"]
            if c["coverage"] == "not_covered":
                assert c["checks"] == [], f"{c['id']} claims no evidence but has checks"
            else:
                assert c["checks"], f"{c['id']} claims evidence but has no checks"
        assert any(c["coverage"] != "evidenced" for c in fw["controls"]), f"{key} must admit what VRAS cannot fully show"


# ------------------------------------------------------------------ the pack as data


async def test_every_framework_builds_for_an_empty_organization(client, db):
    admin = await onboard(client)
    for key in KEYS:
        p = await pack(client, admin, key)
        s = p["summary"]
        assert s["controls"] == len(p["controls"]) == s["evidenced"] + s["partly"] + s["not_covered"]
        assert p["facts"]["machines"]["total"] == 0 and p["organization"] == "Acme Corp" and p["scope"]["label"] == "all machines"
        assert p["disclaimer"].startswith("This pack is produced by VRAS")
        assert all(c["result"] == "not_assessed" for c in p["controls"] if c["coverage"] == "not_covered")
        assert control(p, p["controls"][0]["id"])["id"]
    sc = control(await pack(client, admin), "CE-SC")
    assert sc["result"] == "attention" and "No machines are enrolled" in sc["checks"][0]["text"]


async def test_a_machine_past_its_deadline_needs_attention_until_it_is_fixed(client, db):
    admin, web1, web2, win = await fleet(client, db)
    fresh = await pack(client, admin, "iso27001")
    assert fresh["facts"]["findings"]["open"] >= 1 and fresh["facts"]["findings"]["past_deadline"] == 0
    assert control(fresh, "A.8.8")["result"] == "ok"
    await age(db, "CVE-2099-0701", 400)
    late = await pack(client, admin, "iso27001")
    a88 = control(late, "A.8.8")
    assert late["facts"]["findings"]["past_deadline"] >= 1 and a88["result"] == "attention"
    assert any(c["status"] == "attention" and "past the deadline" in c["text"] for c in a88["checks"])
    assert late["facts"]["findings"]["past_deadline_worst"][0]["cve_id"] == "CVE-2099-0701"
    assert late["summary"]["attention"] > fresh["summary"]["attention"]


async def test_deadline_settings_are_judged_against_each_framework(client, db):
    admin, *_ = await fleet(client, db)
    ce = await pack(client, admin, "cyber_essentials")  # default high deadline is 30 days; Cyber Essentials expects 14
    sum_ = control(ce, "CE-SUM")
    assert sum_["result"] == "attention" and any("no more than 14 days" in c["text"] for c in sum_["checks"])
    assert not any(c["status"] == "attention" and "expects" in c["text"] for c in control(await pack(client, admin, "pci_dss"), "6.3.3")["checks"])
    await call(client, admin, "PUT", "/sla", 200, json={"critical_days": 5, "high_days": 14, "medium_days": 60, "low_days": 120, "kev_days": 7})
    again = control(await pack(client, admin, "cyber_essentials"), "CE-SUM")
    assert not any(c["status"] == "attention" and "expects" in c["text"] for c in again["checks"])


async def test_unsupported_operating_systems_are_named(client, db):
    admin = await onboard(client)
    old = await register_machine(client, admin, "old-box", os_version="CentOS Linux 7")
    await submit(client, old, [pkg("curl", "7.29.0", "rpm")])
    p = await pack(client, admin)
    assert p["facts"]["machines"]["os_support_ended"] == 1
    sc = control(p, "CE-SC")
    assert sc["result"] == "attention" and any("old-box" in c["text"] for c in sc["checks"])


async def test_silent_machines_and_old_names_are_shown_safely(client, db):
    admin = await onboard(client)
    odd = await register_machine(client, admin, "сервер-<b>&x", os_version="Ubuntu 22.04")
    await submit(client, odd, [pkg("curl", "8.5.0")])
    async with db.begin() as conn:
        await conn.execute(text("UPDATE agents SET last_seen_at = now() - interval '5 days'"))
    p = await pack(client, admin, "pci_dss")
    assert p["facts"]["machines"]["silent"] == 1
    assert "сервер-<b>&x" in control(p, "12.5.1")["checks"][0]["text"]
    for kind in ("csv", "pdf"):  # must not crash on markup characters or letters the PDF font cannot draw
        resp = await client.get(f"/api/v1/compliance/pci_dss/{kind}", headers=admin.h)
        assert resp.status_code == 200, resp.text


async def test_people_changes_and_second_admin(client, db):
    admin, *_ = await fleet(client, db)
    first = await pack(client, admin, "iso27001")
    assert first["facts"]["people"]["admins"] == 1 and first["facts"]["change"]["second_admin_required"] is False
    assert control(first, "A.8.32")["checks"][1]["status"] == "info"
    await add_member(db, admin.org_id, "admin", "second@example.com")
    await add_member(db, admin.org_id, "viewer", "v@example.com")
    second = await pack(client, admin, "iso27001")
    ppl = second["facts"]["people"]
    assert (ppl["members"], ppl["admins"], ppl["viewers"]) == (3, 2, 1)
    assert control(second, "A.8.32")["checks"][1]["status"] == "ok"


async def test_group_scope_and_unknown_group(client, db):
    admin, web1, web2, win = await fleet(client, db)
    g = await make_group(client, admin, "Prod", [web1, win])
    everything = await pack(client, admin)
    grouped = await pack(client, admin, query=f"?group_id={g['id']}")
    assert everything["facts"]["machines"]["total"] == 3 and grouped["facts"]["machines"]["total"] == 2
    assert grouped["scope"] == {"group": "Prod", "label": "group Prod"}
    await call(client, admin, "GET", "/compliance/hipaa?group_id=00000000-0000-0000-0000-000000000000", 404)


async def test_the_fingerprint_can_be_checked_and_notices_edits(client, db):
    admin, *_ = await fleet(client, db)
    p = await pack(client, admin, "hipaa")
    assert len(p["fingerprint"]) == 64 and compliance.fingerprint(p) == p["fingerprint"]
    p["facts"]["findings"]["past_deadline"] = 99
    assert compliance.fingerprint(p) != p["fingerprint"]


async def test_choices_are_validated(client, db):
    admin = await onboard(client)
    await call(client, admin, "GET", "/compliance/soc2", 422)
    await call(client, admin, "GET", "/compliance/hipaa?days=3", 422)
    for days in (30, 90, 180, 365):
        assert (await pack(client, admin, query=f"?days={days}"))["period_days"] == days


# ------------------------------------------------------------------ roles


async def test_roles_and_api_keys(client, db):
    admin = await onboard(client)
    viewer = await add_member(db, admin.org_id, "viewer", "v@example.com")
    analyst = await add_member(db, admin.org_id, "analyst", "a@example.com")
    for path in ("/compliance/frameworks", "/compliance/hipaa", "/compliance/hipaa/csv", "/compliance/hipaa/pdf"):
        assert (await client.get(f"/api/v1{path}", headers=viewer.h)).status_code == 403, path
        assert (await client.get(f"/api/v1{path}", headers=analyst.h)).status_code == 200, path
    listed = await call(client, analyst, "GET", "/compliance/frameworks", 200)
    assert [f["key"] for f in listed] == list(KEYS) and all(f["controls"] >= 5 for f in listed)
    assert not any(r.startswith("/compliance") for r in API_KEY_ROUTES)
    assert (await client.get("/api/v1/compliance/hipaa")).status_code == 401


# ------------------------------------------------------------------ files


@pytest.mark.parametrize("framework", KEYS)
async def test_csv_download(client, db, framework):
    admin, *_ = await fleet(client, db)
    resp = await client.get(f"/api/v1/compliance/{framework}/csv", headers=admin.h)
    assert resp.status_code == 200 and resp.headers["content-type"].startswith("text/csv")
    assert resp.headers["content-disposition"].startswith(f'attachment; filename="vras-{framework.replace("_", "-")}-pack-') and resp.headers["cache-control"] == "no-store"
    rows = list(csv.reader(io.StringIO(resp.content.decode("utf-8-sig"))))
    assert rows[0] == ["framework", "control", "title", "vras_coverage", "current_result", "item", "status", "detail"]
    ids = {r[1] for r in rows[1:] if len(r) == 8}
    assert ids == {c["id"] for c in compliance.FRAMEWORKS[framework]["controls"]}
    assert any(r[:1] == ["fingerprint_sha256"] and len(r[1]) == 64 for r in rows)
    assert any(r[3] in ("Not evidenced by VRAS", "Partly evidenced") for r in rows if len(r) == 8)


async def test_pdf_download_and_audit_trail(client, db):
    admin, *_ = await fleet(client, db)
    resp = await client.get("/api/v1/compliance/iso27001/pdf?days=180", headers=admin.h)
    assert resp.status_code == 200 and resp.headers["content-type"] == "application/pdf"
    assert resp.content.startswith(b"%PDF") and len(resp.content) > 3000 and resp.content.rstrip().endswith(b"%%EOF")
    await client.get("/api/v1/compliance/iso27001/csv", headers=admin.h)
    await client.get("/api/v1/compliance/iso27001", headers=admin.h)  # viewing is not logged
    log = await call(client, admin, "GET", "/org/audit", 200)
    lines = [e for e in log["items"] if e["action"] == "compliance.export"]
    assert sorted(e["detail"]["format"] for e in lines) == ["csv", "pdf"] and lines[0]["detail"]["period_days"] in (90, 180)
    assert all(len(e["detail"]["fingerprint"]) == 16 for e in lines)


def test_support_ended_sentence_agrees_with_the_count():
    from app.services import compliance

    one = {"machines": {"total": 2, "os_support_ended": 1, "os_support_ended_list": [{"machine": "pc", "os": "Windows 11 24H2"}], "os_support_ending_soon": 0}}
    two = {"machines": {"total": 2, "os_support_ended": 2, "os_support_ended_list": [{"machine": "a", "os": "X"}, {"machine": "b", "os": "Y"}], "os_support_ending_soon": 0}}
    assert "1 machine runs an operating system" in compliance.c_supported_os(one)[1]
    assert "2 machines run an operating system" in compliance.c_supported_os(two)[1]


def test_no_overdue_says_so_when_some_ages_are_only_estimates():
    from app.services import compliance

    base = {"past_deadline": 0, "past_deadline_by_severity": {}, "already_open_at_tracking_start": 0}
    result, text = compliance.c_no_overdue({"findings": base})
    assert text == "No open finding is past its deadline."  # nothing estimated: plain statement
    est = {**base, "already_open_at_tracking_start": 1209}
    for fn in (compliance.c_no_overdue, compliance.c_no_overdue_high):
        result, text = fn({"findings": est})
        assert result == compliance.OK and "1209 findings had to be given an estimated start date" in text and "may understate" in text
    # a real overdue finding is still reported plainly
    late = {**est, "past_deadline": 3, "past_deadline_by_severity": {"CRITICAL": 2, "HIGH": 1}}
    result, text = compliance.c_no_overdue({"findings": late})
    assert result == compliance.ATTENTION and text == "3 open findings are past the deadline."


# ------------------------------------------------------------------ wording and coverage of the settings checks (9z15)


def _facts(**cfg):
    topics = {t: {"checked": 0, "failing": 0, "failed_titles": []} for t in ("firewall", "hardening", "services", "updates", "time")}
    topics.update(cfg)
    return {"configuration": {"machines": 3, "reporting": 3, "by_topic": topics}, "machines": {}}


def test_a_passing_settings_line_names_what_was_checked():
    hardening = compliance.c_cfg_hardening(_facts(hardening={"checked": 3, "failing": 0, "failed_titles": []}))[1]
    services = compliance.c_cfg_services(_facts(services={"checked": 3, "failing": 0, "failed_titles": []}))[1]
    assert "system hardening settings" in hardening and "network service settings" in services and hardening != services


def test_a_failing_settings_line_labels_the_titles_as_failed_checks():
    status, line = compliance.c_cfg_firewall(_facts(firewall={"checked": 3, "failing": 1, "failed_titles": ["A host firewall is active"]}))
    assert status == compliance.ATTENTION
    assert "1 without an active host firewall (failed: A host firewall is active)" in line


def test_waiting_updates_that_are_not_security_fixes_are_a_note_not_an_ok():
    f = {"machines": {"updates_reported": 3, "updates_waiting": 1344, "security_updates_waiting": 0}}
    assert compliance.c_updates_waiting(f)[0] == compliance.INFO
    f["machines"]["security_updates_waiting"] = 2
    assert compliance.c_updates_waiting(f)[0] == compliance.ATTENTION
    f["machines"].update(updates_waiting=0, security_updates_waiting=0)
    assert compliance.c_updates_waiting(f)[0] == compliance.OK
    f["machines"].update(updates_reported=1, updates_waiting=2)
    assert "on 1 machine," in compliance.c_updates_waiting(f)[1]


def test_automatic_updates_and_the_clock_check_are_part_of_the_packs():
    def checks(fw, cid):
        return next(x for x in compliance.FRAMEWORKS[fw]["controls"] if x["id"] == cid)["checks"]

    for fw, cid in (("cyber_essentials", "CE-SUM"), ("iso27001", "A.8.8"), ("pci_dss", "6.3.3")):
        assert compliance.c_cfg_updates in checks(fw, cid), (fw, cid)
    assert compliance.c_cfg_time in checks("iso27001", "A.8.17")
