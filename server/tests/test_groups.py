"""Machine groups: managing them, and filtering every list by group."""

from sqlalchemy import text

from tests.helpers import add_member, onboard, pkg, register_machine, submit
from tests.test_distro_pipeline import add_cve

API = "/api/v1"
MISSING = "00000000-0000-0000-0000-000000000000"


async def call(client, user, method, path, expect, **kw):
    resp = await client.request(method, f"{API}{path}", headers=user.h, **kw)
    assert resp.status_code == expect, resp.text
    return resp.json() if resp.content else None


async def fleet(client, db):
    """web-01 (has a vulnerable curl), web-02 (has a fixed curl), win-01. Groups: Prod = web-01 + win-01."""
    await add_cve(db, "CVE-2099-0701", "curl", "curl", "8.0.0")
    admin = await onboard(client)
    web1 = await register_machine(client, admin, "web-01", os_version="Ubuntu 22.04")
    web2 = await register_machine(client, admin, "web-02", os_version="Ubuntu 22.04")
    win = await register_machine(client, admin, "win-01", os_type="windows", os_version="Windows 11")
    await submit(client, web1, [pkg("curl", "7.81.0"), pkg("openssl", "3.0.2")])
    await submit(client, web2, [pkg("curl", "8.5.0")])
    await submit(client, win, [pkg("7-Zip", "23.01", source="registry")])
    return admin, web1["agent_id"], web2["agent_id"], win["agent_id"]


async def make_group(client, admin, name, agent_ids=()):
    g = await call(client, admin, "POST", "/groups", 201, json={"name": name})
    if agent_ids:
        g = await call(client, admin, "PUT", f"/groups/{g['id']}/machines", 200, json={"agent_ids": list(agent_ids)})
    return g


# ------------------------------------------------------------------ managing groups


async def test_create_rename_list_and_delete(client, db):
    admin, web1, web2, win = await fleet(client, db)
    prod = await make_group(client, admin, "Production", [web1, win])
    assert prod["name"] == "Production" and prod["machine_count"] == 2
    await make_group(client, admin, "alpha lab")
    listed = await call(client, admin, "GET", "/groups", 200)
    assert [(g["name"], g["machine_count"]) for g in listed] == [("alpha lab", 0), ("Production", 2)]  # by name, any case

    renamed = await call(client, admin, "PATCH", f"/groups/{prod['id']}", 200, json={"name": "  Prod  "})
    assert renamed["name"] == "Prod" and renamed["machine_count"] == 2  # trimmed, members kept

    await call(client, admin, "DELETE", f"/groups/{prod['id']}", 204)
    assert [g["name"] for g in await call(client, admin, "GET", "/groups", 200)] == ["alpha lab"]
    machines = (await call(client, admin, "GET", "/machines", 200))["items"]
    assert len(machines) == 3  # deleting a group never deletes machines
    await call(client, admin, "DELETE", f"/groups/{prod['id']}", 404)


async def test_names_are_unique_per_organization_ignoring_case_and_validated(client, db):
    admin, *_ = await fleet(client, db)
    a = await make_group(client, admin, "Servers")
    assert (await call(client, admin, "POST", "/groups", 409, json={"name": "SERVERS"}))["code"] == "GROUP_EXISTS"
    other = await make_group(client, admin, "Desktops")
    assert (await call(client, admin, "PATCH", f"/groups/{other['id']}", 409, json={"name": "servers"}))["code"] == "GROUP_EXISTS"
    await call(client, admin, "PATCH", f"/groups/{a['id']}", 200, json={"name": "SERVERS"})  # same group, new case: fine
    for bad in ("", "   ", "x" * 41):
        await call(client, admin, "POST", "/groups", 422, json={"name": bad})
    await call(client, await onboard(client, "Other org"), "POST", "/groups", 201, json={"name": "Servers"})  # other org may reuse it


async def test_an_organization_has_at_most_50_groups(client, db, monkeypatch):
    from app.services import groups

    monkeypatch.setattr(groups, "MAX_GROUPS", 2)
    import app.routers.groups as router

    monkeypatch.setattr(router, "MAX_GROUPS", 2)
    admin, *_ = await fleet(client, db)
    await make_group(client, admin, "one")
    await make_group(client, admin, "two")
    assert (await call(client, admin, "POST", "/groups", 409, json={"name": "three"}))["code"] == "GROUP_LIMIT"


async def test_membership_is_replaced_not_added_to(client, db):
    admin, web1, web2, win = await fleet(client, db)
    g = await make_group(client, admin, "G", [web1, web2])
    assert g["machine_count"] == 2
    g = await call(client, admin, "PUT", f"/groups/{g['id']}/machines", 200, json={"agent_ids": [win, win]})
    assert g["machine_count"] == 1  # a repeated id counts once
    in_group = (await call(client, admin, "GET", "/machines", 200, params={"group_id": g["id"]}))["items"]
    assert [m["hostname"] for m in in_group] == ["win-01"]
    g = await call(client, admin, "PUT", f"/groups/{g['id']}/machines", 200, json={"agent_ids": []})
    assert g["machine_count"] == 0


async def test_machines_show_their_groups_and_one_machine_can_be_in_several(client, db):
    admin, web1, web2, win = await fleet(client, db)
    await make_group(client, admin, "Prod", [web1, win])
    await make_group(client, admin, "Ubuntu", [web1, web2])
    items = {m["hostname"]: [g["name"] for g in m["groups"]] for m in (await call(client, admin, "GET", "/machines", 200))["items"]}
    assert items == {"web-01": ["Prod", "Ubuntu"], "web-02": ["Ubuntu"], "win-01": ["Prod"]}


async def test_removing_a_machine_removes_it_from_its_groups(client, db):
    admin, web1, web2, win = await fleet(client, db)
    g = await make_group(client, admin, "G", [web1, web2])
    await call(client, admin, "DELETE", f"/machines/{web1}", 204)
    assert (await call(client, admin, "GET", "/groups", 200))[0]["machine_count"] == 1
    assert g["machine_count"] == 2


async def test_only_admins_change_groups_but_everyone_can_read_them(client, db):
    admin, web1, *_ = await fleet(client, db)
    g = await make_group(client, admin, "G", [web1])
    for role in ("analyst", "viewer"):
        user = await add_member(db, admin.org_id, role, f"{role}@example.com")
        assert len(await call(client, user, "GET", "/groups", 200)) == 1
        await call(client, user, "POST", "/groups", 403, json={"name": "nope"})
        await call(client, user, "PATCH", f"/groups/{g['id']}", 403, json={"name": "nope"})
        await call(client, user, "PUT", f"/groups/{g['id']}/machines", 403, json={"agent_ids": []})
        await call(client, user, "DELETE", f"/groups/{g['id']}", 403)
    assert (await client.get(f"{API}/groups")).status_code in (401, 403)


async def test_another_organization_cannot_see_or_touch_my_groups_or_machines(client, db):
    admin, web1, *_ = await fleet(client, db)
    g = await make_group(client, admin, "Mine", [web1])
    other = await onboard(client, "Other")
    their_machine = await register_machine(client, other, "their-box")
    assert await call(client, other, "GET", "/groups", 200) == []
    await call(client, other, "PATCH", f"/groups/{g['id']}", 404, json={"name": "x"})
    await call(client, other, "DELETE", f"/groups/{g['id']}", 404)
    await call(client, other, "PUT", f"/groups/{g['id']}/machines", 404, json={"agent_ids": []})
    mine = await make_group(client, other, "Theirs")
    # a group cannot hold a machine from another organization
    assert (await call(client, other, "PUT", f"/groups/{mine['id']}/machines", 404, json={"agent_ids": [web1]}))["code"] == "MACHINE_NOT_FOUND"
    assert (await call(client, other, "PUT", f"/groups/{mine['id']}/machines", 404, json={"agent_ids": [their_machine["agent_id"], MISSING]}))["code"] == "MACHINE_NOT_FOUND"
    # ...and another organization's group id gives 404 on every filtered list
    for path in ("/risks", "/machines", "/actions", "/software", "/software/export", "/dashboard/summary"):
        assert (await call(client, other, "GET", path, 404, params={"group_id": g["id"]}))["code"] == "GROUP_NOT_FOUND", path


async def test_the_database_itself_refuses_cross_organization_membership(client, db):
    admin, web1, *_ = await fleet(client, db)
    g = await make_group(client, admin, "Mine")
    other = await onboard(client, "Other")
    try:
        async with db.begin() as conn:
            await conn.execute(
                text("INSERT INTO machine_group_members (group_id, agent_id, org_id) VALUES (:g, :a, :o)"),
                {"g": g["id"], "a": web1, "o": other.org_id},
            )
    except Exception as exc:  # noqa: BLE001
        assert "foreign key" in str(exc).lower()
    else:
        raise AssertionError("cross-organization membership was accepted")


# ------------------------------------------------------------------ filters


async def test_risks_machines_and_summary_can_be_limited_to_a_group(client, db):
    admin, web1, web2, win = await fleet(client, db)
    prod = await make_group(client, admin, "Prod", [web1, win])
    quiet = await make_group(client, admin, "Quiet", [web2])
    everything = await call(client, admin, "GET", "/risks", 200)
    assert everything["total"] == 1
    assert (await call(client, admin, "GET", "/risks", 200, params={"group_id": prod["id"]}))["total"] == 1
    assert (await call(client, admin, "GET", "/risks", 200, params={"group_id": quiet["id"]}))["total"] == 0

    summary = await call(client, admin, "GET", "/dashboard/summary", 200)
    in_prod = await call(client, admin, "GET", "/dashboard/summary", 200, params={"group_id": prod["id"]})
    in_quiet = await call(client, admin, "GET", "/dashboard/summary", 200, params={"group_id": quiet["id"]})
    assert summary["total_machines"] == 3 and in_prod["total_machines"] == 2 and in_quiet["total_machines"] == 1
    assert sum(in_prod["open_risks"].values()) == 1 and sum(in_quiet["open_risks"].values()) == 0
    assert [t["cve_id"] for t in in_prod["top_cves"]] == ["CVE-2099-0701"] and in_quiet["top_cves"] == []
    assert in_prod["risk_trend"] == []  # the daily trend is only kept for the whole organization

    machines = await call(client, admin, "GET", "/machines", 200, params={"group_id": prod["id"]})
    assert sorted(m["hostname"] for m in machines["items"]) == ["web-01", "win-01"] and machines["total"] == 2


async def test_group_filter_combines_with_the_other_filters(client, db):
    admin, web1, web2, win = await fleet(client, db)
    prod = await make_group(client, admin, "Prod", [web1, win])
    both = {"group_id": prod["id"], "os": "windows"}
    assert (await call(client, admin, "GET", "/risks", 200, params=both))["total"] == 0
    ubuntu = await call(client, admin, "GET", "/software", 200, params={"group_id": prod["id"], "os": "ubuntu"})
    assert {i["name"] for i in ubuntu["items"]} == {"curl", "openssl"}


async def test_actions_can_be_limited_to_a_group(client, db):
    admin, web1, web2, win = await fleet(client, db)
    prod = await make_group(client, admin, "Prod", [web1])
    quiet = await make_group(client, admin, "Quiet", [web2, win])
    assert (await call(client, admin, "GET", "/actions", 200))["open_findings"] == 1
    in_prod = await call(client, admin, "GET", "/actions", 200, params={"group_id": prod["id"]})
    assert in_prod["open_findings"] == 1 and len(in_prod["actions"]) + len(in_prod["no_fix"]) == 1
    in_quiet = await call(client, admin, "GET", "/actions", 200, params={"group_id": quiet["id"]})
    assert in_quiet["open_findings"] == 0 and in_quiet["actions"] == []


async def test_software_list_machines_and_export_follow_the_group(client, db):
    admin, web1, web2, win = await fleet(client, db)
    prod = await make_group(client, admin, "Prod", [web1, win])
    q = {"group_id": prod["id"]}
    listed = await call(client, admin, "GET", "/software", 200, params=q)
    assert {(i["name"], i["version"]) for i in listed["items"]} == {("curl", "7.81.0"), ("openssl", "3.0.2"), ("7-Zip", "23.01")}
    assert (await call(client, admin, "GET", "/software", 200))["total"] == 4  # curl 8.5.0 is on web-02 only
    exported = await call(client, admin, "GET", "/software/export", 200, params=q)
    assert sorted(r["hostname"] for r in exported["items"]) == ["web-01", "web-01", "win-01"]
    on = {"name": "curl", "version": "8.5.0", "install_source": "dpkg"}
    assert len((await call(client, admin, "GET", "/software/machines", 200, params=on))["machines"]) == 1
    assert (await call(client, admin, "GET", "/software/machines", 200, params={**on, **q}))["machines"] == []


async def test_a_bad_group_id_is_rejected(client, db):
    admin, *_ = await fleet(client, db)
    assert (await client.get(f"{API}/risks", params={"group_id": "nope"}, headers=admin.h)).status_code == 422
    assert (await call(client, admin, "GET", "/risks", 404, params={"group_id": MISSING}))["code"] == "GROUP_NOT_FOUND"


# ------------------------------------------------------------------ audit and export


async def test_group_changes_are_audited_and_exported(client, db):
    admin, web1, *_ = await fleet(client, db)
    g = await make_group(client, admin, "Prod", [web1])
    await call(client, admin, "PATCH", f"/groups/{g['id']}", 200, json={"name": "Production"})
    audit = await call(client, admin, "GET", "/org/audit", 200)
    actions = [e["action"] for e in audit["items"]]
    for expected in ("group.create", "group.rename", "group.members"):
        assert expected in actions
    export = await call(client, admin, "GET", "/org/export", 200)
    assert export["groups"] == [{"name": "Production", "machine_ids": [web1]}]
    await call(client, admin, "DELETE", f"/groups/{g['id']}", 204)
    assert "group.delete" in [e["action"] for e in (await call(client, admin, "GET", "/org/audit", 200))["items"]]


async def test_deleting_the_organization_removes_its_groups(client, db):
    admin, web1, *_ = await fleet(client, db)
    await make_group(client, admin, "Prod", [web1])
    await call(client, admin, "DELETE", "/org", 204, json={"confirm_name": "Acme Corp"})
    async with db.connect() as conn:
        left = (await conn.execute(text("SELECT (SELECT count(*) FROM machine_groups) + (SELECT count(*) FROM machine_group_members)"))).scalar_one()
    assert left == 0
