"""Software deployment and uninstall (roadmap item 17): the catalog, deploying to machines and groups, and the limits."""

import json

import pytest

from app.services import software as sw
from tests.helpers import add_member, onboard
from tests.test_groups import call
from tests.test_jobs import API, claim, linux_machine, windows_machine
from tests.test_maintenance import sql
from tests.test_policies import group

FIREFOX = {"name": "Firefox", "apt_name": "firefox", "dnf_name": "firefox", "winget_id": "Mozilla.Firefox", "notes": "Browser"}


async def level3(db, *agents):
    await sql(db, "UPDATE agents SET job_level = 3 WHERE id = ANY(CAST(:a AS uuid[]))", a=[x["agent_id"] for x in agents])


async def add_item(client, admin, **over):
    return await call(client, admin, "POST", "/catalog", 201, json={**FIREFOX, **over})


async def deploy(client, user, item, expect=201, **kw):
    body = {"catalog_id": item["id"], **kw}
    return await call(client, user, "POST", "/catalog/deploy", expect, json=body)


# ------------------------------------------------------------------ choosing the package (no database)


class Item:
    def __init__(self, apt=None, dnf=None, winget=None):
        self.apt_name, self.dnf_name, self.winget_id = apt, dnf, winget


def test_the_package_name_follows_the_machines_package_manager():
    it = Item("firefox-esr", "firefox", "Mozilla.Firefox")
    assert sw.choose_package("linux", "apt", None, it) == ("firefox-esr", None)
    assert sw.choose_package("linux", "dnf", None, it) == ("firefox", None)
    assert sw.choose_package("linux", "yum", None, it) == ("firefox", None)
    assert sw.choose_package("windows", None, None, it) == ("Mozilla.Firefox", None)


def test_the_distro_decides_when_the_machine_has_not_reported_a_manager():
    it = Item("a", "d", "w")
    assert sw.choose_package("linux", None, "Ubuntu 22.04", it)[0] == "a"
    assert sw.choose_package("linux", None, "Rocky Linux 9", it)[0] == "d"
    name, why = sw.choose_package("linux", None, "Arch Linux", it)
    assert name is None and "package manager" in why


def test_a_missing_name_for_that_system_is_explained():
    for os_type, manager, item, word in (
        ("windows", None, Item("a", "d"), "winget"),
        ("linux", "apt", Item(None, "d", "w"), "apt"),
        ("linux", "dnf", Item("a", None, "w"), "dnf"),
    ):
        name, why = sw.choose_package(os_type, manager, None, item)
        assert name is None and word in why
    assert sw.choose_package("macos", None, None, Item("a"))[0] is None


# ------------------------------------------------------------------ the catalog


async def test_everyone_reads_the_catalog_and_only_admins_change_it(client, db):
    admin = await onboard(client)
    item = await add_item(client, admin)
    assert item["name"] == "Firefox" and item["winget_id"] == "Mozilla.Firefox" and item["created_by_email"]
    for role in ("viewer", "analyst"):
        user = await add_member(db, admin.org_id, role)
        assert [i["id"] for i in await call(client, user, "GET", "/catalog", 200)] == [item["id"]]
        await call(client, user, "POST", "/catalog", 403, json=FIREFOX)
        await call(client, user, "PUT", f"/catalog/{item['id']}", 403, json=FIREFOX)
        await call(client, user, "DELETE", f"/catalog/{item['id']}", 403)
        await deploy(client, user, item, 403, agent_ids=[])


async def test_a_program_needs_a_name_and_a_package_and_clean_names(client, db):
    admin = await onboard(client)
    await call(client, admin, "POST", "/catalog", 422, json={"name": "Nothing"})
    await call(client, admin, "POST", "/catalog", 422, json={"name": "  ", "apt_name": "x"})
    for bad in ("curl; rm -rf /", "-y", "a b", "../x", "$(id)", "x" * 101, "--allow-downgrades"):
        await call(client, admin, "POST", "/catalog", 422, json={"name": "Bad", "apt_name": bad})
        await call(client, admin, "POST", "/catalog", 422, json={"name": "Bad", "winget_id": bad})
    assert await call(client, admin, "GET", "/catalog", 200) == []


async def test_names_are_unique_per_organization_ignoring_case(client, db):
    admin = await onboard(client)
    await add_item(client, admin)
    r = await call(client, admin, "POST", "/catalog", 409, json={**FIREFOX, "name": "FIREFOX"})
    assert r["code"] == "CATALOG_ITEM_EXISTS"
    other = await onboard(client)
    await add_item(client, other)  # another organization may use the same name


async def test_edit_delete_and_audit(client, db):
    admin = await onboard(client)
    a = await add_item(client, admin)
    b = await add_item(client, admin, name="7-Zip", apt_name=None, dnf_name=None, winget_id="7zip.7zip")
    changed = await call(client, admin, "PUT", f"/catalog/{a['id']}", 200, json={**FIREFOX, "name": "Firefox ESR", "apt_name": "firefox-esr"})
    assert changed["name"] == "Firefox ESR" and changed["apt_name"] == "firefox-esr"
    r = await call(client, admin, "PUT", f"/catalog/{a['id']}", 409, json={**FIREFOX, "name": "7-zip"})
    assert r["code"] == "CATALOG_ITEM_EXISTS"
    await call(client, admin, "PUT", "/catalog/00000000-0000-0000-0000-000000000000", 404, json=FIREFOX)
    await call(client, admin, "DELETE", f"/catalog/{b['id']}", 204)
    await call(client, admin, "DELETE", f"/catalog/{b['id']}", 404)
    actions = [e["action"] for e in (await call(client, admin, "GET", "/org/audit", 200))["items"]]
    assert {"catalog.create", "catalog.update", "catalog.delete"} <= set(actions)


async def test_one_organization_cannot_see_or_use_anothers_catalog(client, db):
    admin = await onboard(client)
    other = await onboard(client)
    item = await add_item(client, admin)
    assert await call(client, other, "GET", "/catalog", 200) == []
    await call(client, other, "DELETE", f"/catalog/{item['id']}", 404)
    agent = await linux_machine(client, other)
    await level3(db, agent)
    r = await deploy(client, other, item, 404, agent_ids=[agent["agent_id"]])
    assert r["code"] == "CATALOG_ITEM_NOT_FOUND"


async def test_the_catalog_has_a_limit(client, db, monkeypatch):
    admin = await onboard(client)
    monkeypatch.setattr(sw, "MAX_CATALOG_ITEMS", 2)
    await add_item(client, admin, name="One")
    await add_item(client, admin, name="Two")
    r = await call(client, admin, "POST", "/catalog", 409, json={**FIREFOX, "name": "Three"})
    assert r["code"] == "CATALOG_LIMIT"


# ------------------------------------------------------------------ deploying


async def test_install_on_one_machine_is_signed_with_the_catalog_package(client, db):
    admin = await onboard(client)
    item = await add_item(client, admin)
    web = await linux_machine(client, admin)
    await level3(db, web)
    out = await deploy(client, admin, item, agent_ids=[web["agent_id"]])
    assert out["batch_id"] is None and out["skipped"] == []
    job = out["created"][0]
    assert job["kind"] == "install_software" and job["packages"] == ["firefox"] and job["catalog_item"] == "Firefox"
    assert job["status"] == "pending_approval" and job["batch_id"] is None
    approved = await call(client, admin, "POST", f"/jobs/{job['id']}/approve", 200)
    assert approved["status"] == "approved"
    got = await claim(client, web)
    payload = json.loads(got["payload"])
    assert payload["kind"] == "install_software"
    assert payload["params"] == {"packages": ["firefox"], "dry_run": False}
    assert payload["agent_id"] == web["agent_id"]


async def test_a_preview_is_approved_at_once_and_a_removal_has_its_own_kind(client, db):
    admin = await onboard(client)
    item = await add_item(client, admin)
    web = await linux_machine(client, admin)
    await level3(db, web)
    prev = (await deploy(client, admin, item, agent_ids=[web["agent_id"]], dry_run=True))["created"][0]
    assert prev["status"] == "approved" and prev["dry_run"]
    done = await claim(client, web)
    r = await client.post(f"{API}/agents/jobs/{done['id']}/result", json={"status": "succeeded", "summary": "ok"}, headers=web["h"])
    assert r.status_code in (200, 204), r.text
    await level3(db, web)  # every claim reports the agent's level again; the test helper reports level 1
    rem = (await deploy(client, admin, item, action="remove", agent_ids=[web["agent_id"]]))["created"][0]
    assert rem["kind"] == "remove_software" and rem["packages"] == ["firefox"]


async def test_each_system_gets_its_own_package_name(client, db):
    admin = await onboard(client)
    item = await add_item(client, admin, apt_name="firefox-esr", dnf_name="firefox")
    web = await linux_machine(client, admin)
    win = await windows_machine(client, admin)
    await level3(db, web, win)
    out = await deploy(client, admin, item, agent_ids=[web["agent_id"], win["agent_id"]])
    names = {j["hostname"]: j["packages"] for j in out["created"]}
    assert names == {"web-01": ["firefox-esr"], "desk-01": ["Mozilla.Firefox"]}
    assert out["batch_id"] and {j["batch_id"] for j in out["created"]} == {out["batch_id"]}


async def test_a_red_hat_machine_gets_the_dnf_name(client, db):
    admin = await onboard(client)
    item = await add_item(client, admin, apt_name="firefox-esr", dnf_name="firefox")
    web = await linux_machine(client, admin)
    await level3(db, web)
    await sql(db, "UPDATE machine_update_checks SET manager = 'dnf' WHERE agent_id = :a", a=web["agent_id"])
    job = (await deploy(client, admin, item, agent_ids=[web["agent_id"]]))["created"][0]
    assert job["packages"] == ["firefox"]


async def test_a_group_deploys_to_every_active_machine_and_reports_the_ones_it_skipped(client, db):
    admin = await onboard(client)
    item = await add_item(client, admin, name="7-Zip", apt_name=None, dnf_name=None, winget_id="7zip.7zip")
    win1 = await windows_machine(client, admin, "desk-01")
    win2 = await windows_machine(client, admin, "desk-02", enabled=False)
    web = await linux_machine(client, admin, "web-01")
    old = await windows_machine(client, admin, "desk-03")
    gone = await windows_machine(client, admin, "desk-04")
    await level3(db, win1, win2, web, old, gone)
    await sql(db, "UPDATE agents SET last_seen_at = now() - interval '3 days' WHERE id = :a", a=old["agent_id"])
    await sql(db, "UPDATE agents SET is_active = FALSE WHERE id = :a", a=gone["agent_id"])
    g = await group(client, admin, "Everything", win1, win2, web, old, gone)
    out = await deploy(client, admin, item, group_id=g)
    assert [j["hostname"] for j in out["created"]] == ["desk-01"]
    why = {s["hostname"]: s["code"] for s in out["skipped"]}
    assert why == {"desk-02": "JOBS_NOT_ENABLED", "desk-03": "MACHINE_STALE", "web-01": "NO_PACKAGE_FOR_MACHINE"}
    assert out["batch_id"] == out["created"][0]["batch_id"]  # a group request is always one batch


async def test_an_old_agent_is_skipped_with_the_reason(client, db):
    admin = await onboard(client)
    item = await add_item(client, admin)
    web = await linux_machine(client, admin)  # job_level stays 1
    out = await deploy(client, admin, item, agent_ids=[web["agent_id"]])
    assert out["created"] == [] and out["batch_id"] is None
    assert out["skipped"][0]["code"] == "AGENT_TOO_OLD" and "0.9.0" in out["skipped"][0]["reason"]


async def test_a_machine_with_a_request_in_progress_is_skipped(client, db):
    admin = await onboard(client)
    item = await add_item(client, admin)
    web = await linux_machine(client, admin)
    await level3(db, web)
    await deploy(client, admin, item, agent_ids=[web["agent_id"]])
    out = await deploy(client, admin, item, agent_ids=[web["agent_id"]])
    assert out["skipped"][0]["code"] == "JOB_ACTIVE"


async def test_choose_machines_or_one_group_never_both_or_neither(client, db):
    admin = await onboard(client)
    item = await add_item(client, admin)
    web = await linux_machine(client, admin)
    g = await group(client, admin, "G", web)
    await deploy(client, admin, item, 422)
    await deploy(client, admin, item, 422, agent_ids=[web["agent_id"]], group_id=g)
    await deploy(client, admin, item, 404, group_id="00000000-0000-0000-0000-000000000000")
    await deploy(client, admin, item, 404, agent_ids=["00000000-0000-0000-0000-000000000000"])
    empty = await group(client, admin, "Empty")
    assert (await deploy(client, admin, item, 409, group_id=empty))["code"] == "GROUP_EMPTY"


async def test_the_generic_job_route_never_accepts_the_software_kinds(client, db):
    """Otherwise anyone able to ask for a job could name any package; names must come from the catalog."""
    admin = await onboard(client)
    web = await linux_machine(client, admin)
    await level3(db, web)
    for kind in ("install_software", "remove_software"):
        await call(client, admin, "POST", "/jobs", 422, json={"agent_id": web["agent_id"], "kind": kind, "packages": ["firefox"]})


async def test_restart_needs_the_owner_to_have_allowed_it(client, db):
    admin = await onboard(client)
    item = await add_item(client, admin)
    web = await linux_machine(client, admin)
    await level3(db, web)
    r = await deploy(client, admin, item, agent_ids=[web["agent_id"]], reboot="if_needed")
    assert r["skipped"][0]["code"] == "REBOOT_NOT_ENABLED"


# ------------------------------------------------------------------ approving a batch


async def test_a_batch_is_approved_in_one_step(client, db):
    admin = await onboard(client)
    item = await add_item(client, admin)
    machines = [await linux_machine(client, admin, f"web-0{i}") for i in range(3)]
    await level3(db, *machines)
    out = await deploy(client, admin, item, agent_ids=[m["agent_id"] for m in machines])
    assert len(out["created"]) == 3 and out["batch_id"]
    done = await call(client, admin, "POST", f"/catalog/batches/{out['batch_id']}/approve", 200)
    assert done == {"approved": 3, "skipped": 0}
    jobs = (await call(client, admin, "GET", "/jobs", 200))["items"]
    assert {j["status"] for j in jobs} == {"approved"}
    again = await call(client, admin, "POST", f"/catalog/batches/{out['batch_id']}/approve", 200)
    assert again == {"approved": 0, "skipped": 3}
    await call(client, admin, "POST", "/catalog/batches/00000000-0000-0000-0000-000000000000/approve", 404)


async def test_with_two_admins_the_requester_cannot_approve_the_batch(client, db):
    admin = await onboard(client)
    second = await add_member(db, admin.org_id, "admin")
    item = await add_item(client, admin)
    machines = [await linux_machine(client, admin, f"web-0{i}") for i in range(2)]
    await level3(db, *machines)
    out = await deploy(client, admin, item, agent_ids=[m["agent_id"] for m in machines])
    mine = await call(client, admin, "POST", f"/catalog/batches/{out['batch_id']}/approve", 200)
    assert mine == {"approved": 0, "skipped": 2}
    theirs = await call(client, second, "POST", f"/catalog/batches/{out['batch_id']}/approve", 200)
    assert theirs == {"approved": 2, "skipped": 0}


async def test_a_batch_of_another_organization_is_not_found(client, db):
    admin = await onboard(client)
    other = await onboard(client)
    item = await add_item(client, admin)
    ms = [await linux_machine(client, admin, f"web-0{i}") for i in range(2)]
    await level3(db, *ms)
    out = await deploy(client, admin, item, agent_ids=[m["agent_id"] for m in ms])
    await call(client, other, "POST", f"/catalog/batches/{out['batch_id']}/approve", 404)


# ------------------------------------------------------------------ audit and retry


async def test_the_request_is_audited_with_the_program_and_batch(client, db):
    admin = await onboard(client)
    item = await add_item(client, admin)
    ms = [await linux_machine(client, admin, f"web-0{i}") for i in range(2)]
    await level3(db, *ms)
    out = await deploy(client, admin, item, agent_ids=[m["agent_id"] for m in ms])
    entries = [e for e in (await call(client, admin, "GET", "/org/audit", 200))["items"] if e["action"] == "job.request"]
    assert len(entries) == 2
    for e in entries:
        assert e["detail"]["catalog_item"] == "Firefox" and e["detail"]["batch_id"] == out["batch_id"]
        assert e["detail"]["kind"] == "install_software"


@pytest.mark.parametrize("kind_action", ["install", "remove"])
async def test_a_temporary_failure_is_retried_and_keeps_the_program_and_batch(client, db, kind_action):
    admin = await onboard(client)
    item = await add_item(client, admin)
    ms = [await linux_machine(client, admin, f"web-0{i}") for i in range(2)]
    await level3(db, *ms)
    out = await deploy(client, admin, item, action=kind_action, agent_ids=[m["agent_id"] for m in ms], max_attempts=2)
    await call(client, admin, "POST", f"/catalog/batches/{out['batch_id']}/approve", 200)
    got = await claim(client, ms[0])
    r = await client.post(
        f"{API}/agents/jobs/{got['id']}/result",
        json={"status": "failed", "summary": "locked", "retryable": True}, headers=ms[0]["h"],
    )  # fmt: skip
    assert r.status_code in (200, 204), r.text
    jobs = (await call(client, admin, "GET", "/jobs", 200))["items"]
    retry = next(j for j in jobs if j["attempt"] == 2)
    assert retry["catalog_item"] == "Firefox" and retry["batch_id"] == out["batch_id"]
    assert retry["kind"] == f"{kind_action}_software"
