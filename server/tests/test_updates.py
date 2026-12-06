"""Waiting updates: what the agent sends, what is stored, which findings an update clears, and the report."""

import csv
import io

import pytest
from sqlalchemy import text

from app.services import updates as updates_service
from app.schemas.api import UpdatesIn
from tests.helpers import add_member, onboard, pkg, register_machine, submit
from tests.test_distro_pipeline import add_cve, add_fixes
from tests.test_groups import call

API = "/api/v1"


def upd(name, available, installed=None, security=False, repo="jammy-updates", arch=None):
    return {"name": name, "available_version": available, "installed_version": installed, "security": security,
            "repo": repo, "arch": arch}  # fmt: skip


async def send(client, agent, updates=None, packages=None):
    body = {"packages": packages or [pkg("bash", "5.0")]}
    if updates is not None:
        body["updates"] = updates
    return await client.post(f"{API}/inventory", json=body, headers=agent["h"])


async def got(client, user, agent_id, expect=200):
    return await call(client, user, "GET", f"/machines/{agent_id}/updates", expect)


async def count(db, table="pending_updates"):
    async with db.connect() as conn:
        return (await conn.execute(text(f"SELECT count(*) FROM {table}"))).scalar_one()


# ------------------------------------------------------------------ storing what the agent saw


async def test_waiting_updates_are_stored_security_first(client, db):
    admin = await onboard(client)
    agent = await register_machine(client, admin, os_version="Ubuntu 22.04.5 LTS")
    items = [upd("vim", "2:8.2.3995-1ubuntu2.20", "2:8.2.3995-1ubuntu2.1"),
             upd("openssl", "3.0.2-0ubuntu1.19", "3.0.2-0ubuntu1.12", security=True, repo="jammy-security"),
             upd("a-tool", "1.1", "1.0")]  # fmt: skip
    assert (await send(client, agent, {"manager": "apt", "items": items})).status_code == 202
    data = await got(client, admin, agent["agent_id"])
    assert data["manager"] == "apt" and data["total"] == 3 and data["security_total"] == 1 and data["truncated"] is False
    assert [i["name"] for i in data["items"]] == ["openssl", "a-tool", "vim"]  # security first, then by name
    assert data["items"][0]["security"] is True and data["items"][0]["repo"] == "jammy-security"


async def test_nothing_pending_is_an_answer_but_never_checked_is_null(client, db):
    admin = await onboard(client)
    old = await register_machine(client, admin, "old-agent")
    await send(client, old)  # an agent before 0.4.0 sends no updates block
    fresh = await register_machine(client, admin, "fresh")
    await send(client, fresh, {"manager": "apt", "items": []})
    assert await got(client, admin, old["agent_id"]) is None
    data = await got(client, admin, fresh["agent_id"])
    assert data["total"] == 0 and data["items"] == []
    by = {m["hostname"]: m for m in (await call(client, admin, "GET", "/machines", 200))["items"]}
    assert by["old-agent"]["updates"] is None
    assert by["fresh"]["updates"]["total"] == 0 and by["fresh"]["updates"]["manager"] == "apt"


async def test_a_new_report_replaces_the_list_and_a_missing_block_keeps_it(client, db):
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    await send(client, agent, {"manager": "apt", "items": [upd("vim", "2"), upd("curl", "3")]})
    await send(client, agent, {"manager": "apt", "items": [upd("vim", "2")]})
    assert [i["name"] for i in (await got(client, admin, agent["agent_id"]))["items"]] == ["vim"]
    await send(client, agent)  # this run could not read updates: the last known list stays
    assert [i["name"] for i in (await got(client, admin, agent["agent_id"]))["items"]] == ["vim"]
    await send(client, agent, {"manager": "apt", "items": []})
    assert (await got(client, admin, agent["agent_id"]))["items"] == [] and await count(db) == 0


async def test_an_unchanged_list_is_not_rewritten_only_the_check_time_moves(client, db):
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    body = {"manager": "dnf", "items": [upd("kernel", "5.14.0-2", arch="x86_64")]}
    await send(client, agent, body)
    async with db.begin() as conn:
        await conn.execute(text("UPDATE machine_update_checks SET checked_at = now() - interval '5 hours'"))
        await conn.execute(text("UPDATE pending_updates SET repo = 'marker'"))
    await send(client, agent, body)
    async with db.connect() as conn:
        assert (await conn.execute(text("SELECT repo FROM pending_updates"))).scalar_one() == "marker"  # not rewritten
        assert (await conn.execute(text("SELECT checked_at > now() - interval '1 hour' FROM machine_update_checks"))).scalar_one()
    await send(client, agent, {"manager": "dnf", "items": [upd("kernel", "5.14.0-3", arch="x86_64")]})
    assert (await got(client, admin, agent["agent_id"]))["items"][0]["available_version"] == "5.14.0-3"


async def test_a_manager_that_cannot_say_which_are_security_fixes_is_not_shown_as_zero(client, db):
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    await send(client, agent, {"manager": "dnf", "items": [upd("vim", "2")], "security_known": False})
    assert (await got(client, admin, agent["agent_id"]))["security_known"] is False
    summary = (await call(client, admin, "GET", "/machines", 200))["items"][0]["updates"]
    assert summary["security_known"] is False and summary["security"] == 0
    await send(client, agent, {"manager": "dnf", "items": [upd("vim", "2")]})  # same list, but now known: rewritten
    assert (await got(client, admin, agent["agent_id"]))["security_known"] is True


async def test_a_cut_list_still_reports_the_true_totals(client, db):
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    await send(client, agent, {"manager": "apt", "items": [upd("vim", "2", security=True)], "total": 1500, "security_total": 40})
    data = await got(client, admin, agent["agent_id"])
    assert data["total"] == 1500 and data["security_total"] == 40 and data["truncated"] is True and len(data["items"]) == 1


async def test_the_same_package_twice_is_stored_once(client, db):
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    await send(client, agent, {"manager": "apt", "items": [upd("vim", "2"), upd("vim", "2")]})
    assert await count(db) == 1


@pytest.mark.parametrize(
    "bad",
    [
        {"manager": "pacman", "items": []},
        {"manager": "apt", "items": [{"name": "", "available_version": "1"}]},
        {"manager": "apt", "items": [{"name": "vim", "available_version": ""}]},
        {"manager": "apt", "items": [{"name": "x" * 201, "available_version": "1"}]},
        {"manager": "apt", "items": [{"name": "vim", "available_version": "1"}] * 1001},
        {"manager": "apt", "items": [], "total": -1},
        {"manager": "apt", "items": [{"name": "vim", "available_version": "1", "security": "perhaps"}]},
    ],
)
async def test_nonsense_is_refused(client, db, bad):
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    assert (await send(client, agent, bad)).status_code == 422


async def test_text_from_a_machine_loses_its_control_characters(client, db):
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    await send(client, agent, {"manager": "apt", "items": [upd("vim\x1b[31m", "2\n", repo="evil\x00")]})
    item = (await got(client, admin, agent["agent_id"]))["items"][0]
    assert item["name"] == "vim[31m" and item["available_version"] == "2" and item["repo"] == "evil"


# ------------------------------------------------------------------ linking updates to findings


async def test_an_update_that_reaches_the_vendors_fixed_version_clears_the_finding(client, db):
    await add_cve(db, "CVE-2099-0801", "haxx", "curl", "8.0")
    await add_cve(db, "CVE-2099-0802", "haxx", "curl", "8.0")
    await add_cve(db, "CVE-2099-0803", "haxx", "curl", "8.0")
    await add_fixes(db, "ubuntu", [
        ("curl", "CVE-2099-0801", "22.04=7.81.0-1ubuntu1.19"),  # the waiting update reaches this fix
        ("curl", "CVE-2099-0802", "22.04=7.81.0-1ubuntu1.99"),  # the waiting update stops short of this one
    ])  # fmt: skip
    admin = await onboard(client)
    agent = await register_machine(client, admin, os_version="Ubuntu 22.04.4 LTS")
    await submit(client, agent, [pkg("curl", "7.81.0-1ubuntu1.18")])
    await send(client, agent, {"manager": "apt", "items": [upd("curl", "7.81.0-1ubuntu1.19", "7.81.0-1ubuntu1.18", security=True)]},
               packages=[pkg("curl", "7.81.0-1ubuntu1.18")])  # fmt: skip
    item = (await got(client, admin, agent["agent_id"]))["items"][0]
    assert [c["cve_id"] for c in item["clears"]] == ["CVE-2099-0801"]
    assert item["clears"][0]["severity"] in ("CRITICAL", "HIGH")
    assert item["related"] == 2  # 0802 (fix is newer) and 0803 (no fix data): touched, not provably fixed


async def test_an_update_to_a_package_with_no_findings_clears_nothing(client, db):
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    await send(client, agent, {"manager": "apt", "items": [upd("vim", "2")]})
    item = (await got(client, admin, agent["agent_id"]))["items"][0]
    assert item["clears"] == [] and item["related"] == 0


async def test_updates_that_clear_more_come_first_among_security_updates(client, db):
    await add_cve(db, "CVE-2099-0811", "haxx", "curl", "8.0")
    await add_fixes(db, "ubuntu", [("curl", "CVE-2099-0811", "22.04=7.81.0-1ubuntu1.19")])
    admin = await onboard(client)
    agent = await register_machine(client, admin, os_version="Ubuntu 22.04.4 LTS")
    pk = [pkg("curl", "7.81.0-1ubuntu1.18"), pkg("aaa", "1.0")]
    items = [upd("aaa", "1.1", security=True), upd("curl", "7.81.0-1ubuntu1.19", security=True), upd("zzz", "2", security=False)]
    await send(client, agent, {"manager": "apt", "items": items}, packages=pk)
    assert [i["name"] for i in (await got(client, admin, agent["agent_id"]))["items"]] == ["curl", "aaa", "zzz"]


async def test_installed_version_is_filled_from_the_inventory_when_the_agent_cannot_say(client, db):
    """dnf check-update prints only the new version."""
    admin = await onboard(client)
    agent = await register_machine(client, admin, os_version="Rocky Linux 9.4")
    await send(client, agent, {"manager": "dnf", "items": [upd("openssl", "1:3.0.7-28.el9_4", None, arch="x86_64")]},
               packages=[pkg("openssl", "1:3.0.7-27.el9", "rpm")])  # fmt: skip
    assert (await got(client, admin, agent["agent_id"]))["items"][0]["installed_version"] == "1:3.0.7-27.el9"


def test_the_link_rule_never_trusts_upstream_numbers():
    class Row:
        def __init__(self, fix, source):
            self.fixed_version, self.fix_source = fix, source

    clears, related = updates_service.link("3.0.14-1", [Row("3.0.14", "upstream"), Row("3.0.2-0ubuntu1.19", "distro"), Row(None, None)])
    assert len(clears) == 1 and related == 2  # only the vendor's own number counts as proof


def test_the_digest_ignores_order():
    a = UpdatesIn(manager="apt", items=[upd("a", "1"), upd("b", "2")])
    b = UpdatesIn(manager="apt", items=[upd("b", "2"), upd("a", "1")])
    c = UpdatesIn(manager="apt", items=[upd("a", "1"), upd("b", "3")])
    assert updates_service.digest(a) == updates_service.digest(b) != updates_service.digest(c)


# ------------------------------------------------------------------ who can see it


async def test_updates_are_private_to_the_organization_and_go_with_it(client, db):
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    await send(client, agent, {"manager": "apt", "items": [upd("vim", "2", "1")]})
    viewer = await add_member(db, admin.org_id, "viewer", "v@example.com")
    assert (await got(client, viewer, agent["agent_id"]))["items"][0]["name"] == "vim"
    other = await onboard(client, "Other")
    await got(client, other, agent["agent_id"], expect=404)
    await call(client, admin, "GET", "/machines/00000000-0000-0000-0000-000000000000/updates", 404)
    export = await call(client, admin, "GET", "/org/export", 200)
    assert export["pending_updates"][0]["name"] == "vim"
    await call(client, admin, "DELETE", f"/machines/{agent['agent_id']}", 204)
    assert await count(db) == 0 and await count(db, "machine_update_checks") == 0


async def test_the_database_refuses_updates_for_another_organizations_machine(client, db):
    a, b = await onboard(client, "A"), await onboard(client, "B")
    agent = await register_machine(client, a)
    with pytest.raises(Exception, match="foreign key"):
        async with db.begin() as conn:
            await conn.execute(
                text("INSERT INTO pending_updates (agent_id, org_id, name, available_version) VALUES (:a, :o, 'x', '1')"),
                {"a": agent["agent_id"], "o": b.org_id},
            )


# ------------------------------------------------------------------ report


async def test_the_missing_updates_report_downloads_as_csv(client, db):
    await add_cve(db, "CVE-2099-0821", "haxx", "curl", "8.0")
    await add_fixes(db, "ubuntu", [("curl", "CVE-2099-0821", "22.04=7.81.0-1ubuntu1.19")])
    admin = await onboard(client)
    web = await register_machine(client, admin, "web-01", os_version="Ubuntu 22.04.4 LTS")
    quiet = await register_machine(client, admin, "quiet", os_version="Ubuntu 22.04.4 LTS")
    legacy = await register_machine(client, admin, "legacy")
    await send(client, web, {"manager": "apt", "items": [upd("curl", "7.81.0-1ubuntu1.19", "7.81.0-1ubuntu1.18", True, "jammy-security"),
                                                          upd("=cmd", "1", "0")]},
               packages=[pkg("curl", "7.81.0-1ubuntu1.18")])  # fmt: skip
    await send(client, quiet, {"manager": "apt", "items": []})
    await send(client, legacy)
    resp = await client.get(f"{API}/reports/download?report_type=updates", headers=admin.h)
    assert resp.status_code == 200
    head, *rows = list(csv.reader(io.StringIO(resp.content.decode("utf-8-sig"))))
    recs = [dict(zip(head, r)) for r in rows]
    assert [r["machine"] for r in recs] == ["web-01", "web-01"]  # machines with nothing pending add no rows
    curl = next(r for r in recs if r["package"] == "curl")
    assert curl["security_update"] == "yes" and curl["findings_cleared"] == "1" and curl["cves_cleared"] == "CVE-2099-0821"
    assert curl["installed_version"] == "7.81.0-1ubuntu1.18" and curl["source"] == "jammy-security"
    assert any(r["package"] == "'=cmd" for r in recs)  # formula-looking text is quoted


async def test_the_report_can_be_limited_to_a_group(client, db):
    admin = await onboard(client)
    a = await register_machine(client, admin, "in-group")
    b = await register_machine(client, admin, "outside")
    for ag in (a, b):
        await send(client, ag, {"manager": "apt", "items": [upd("vim", "2")]})
    grp = await call(client, admin, "POST", "/groups", 201, json={"name": "Prod"})
    await call(client, admin, "PUT", f"/groups/{grp['id']}/machines", 200, json={"agent_ids": [a["agent_id"]]})
    resp = await client.get(f"{API}/reports/download?report_type=updates&group_id={grp['id']}", headers=admin.h)
    head, *rows = list(csv.reader(io.StringIO(resp.content.decode("utf-8-sig"))))
    assert [dict(zip(head, r))["machine"] for r in rows] == ["in-group"]


async def test_a_missing_updates_report_can_be_saved_and_scheduled(client, db):
    admin = await onboard(client)
    made = await call(client, admin, "POST", "/saved-reports", 201,
                      json={"name": "Patch Tuesday", "report_type": "updates", "frequency": "weekly", "weekday": 2,
                            "recipients": ["admin@example.com"]})  # fmt: skip
    assert made["report_type"] == "updates"
