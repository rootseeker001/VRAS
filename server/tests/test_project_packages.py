"""Project dependencies (9e): what agent 0.13.0 reads from the folders its owner chose, kept apart from installed software."""

import json

from sqlalchemy import text

from app.services import osv, packages, webhooks
from app.services.pipeline import MAX_FOLDERS_KEPT
from tests.helpers import onboard, pkg, register_machine, submit
from tests.test_groups import call, make_group
from tests.test_packages import ADVISORIES, HITS, FakeOsv

GO_ADV = {
    "id": "GO-2099-0001",
    "aliases": ["CVE-2099-1111"],
    "summary": "mux path traversal",
    "database_specific": {"severity": "HIGH"},
    "affected": [{"package": {"ecosystem": "Go", "name": "github.com/gorilla/mux"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.8.1"}]}]}],
}
LOG4J_ADV = {
    "id": "GHSA-jfh8-c2jp-5v3q",
    "aliases": ["CVE-2021-44228"],
    "summary": "Log4Shell",
    "database_specific": {"severity": "CRITICAL"},
    "affected": [{"package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0"}, {"fixed": "2.15.0"}]}]}],
}
SERDE_ADV = {
    "id": "RUSTSEC-2099-0001",
    "summary": "serde thing",
    "database_specific": {"severity": "LOW"},
    "affected": [{"package": {"ecosystem": "crates.io", "name": "serde"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.200"}]}]}],
}
EXTRA_ADVISORIES = {**ADVISORIES, **{a["id"]: a for a in (GO_ADV, LOG4J_ADV, SERDE_ADV)}}
EXTRA_HITS = {
    **HITS,
    ("github.com/gorilla/mux", "1.8.0"): ["GO-2099-0001"],
    ("org.apache.logging.log4j:log4j-core", "2.14.1"): ["GHSA-jfh8-c2jp-5v3q"],
    ("serde", "1.0.190"): ["RUSTSEC-2099-0001"],
    ("left-pad", "1.3.0"): [],
}


def item(eco, name, version, folder="/srv/app"):
    return {"ecosystem": eco, "name": name, "version": version, "folder": folder}


async def send(client, agent, projects, packages_=None):
    resp = await client.post(
        "/api/v1/inventory", json={"packages": packages_ or [pkg("curl", "7.81.0")], "projects": projects}, headers=agent["h"]
    )
    assert resp.status_code == 202, resp.text


def block(items, files=1, truncated=False, skipped=0):
    return {"items": items, "files": files, "truncated": truncated, "skipped": skipped}


async def fleet(client):
    admin = await onboard(client)
    web1 = await register_machine(client, admin, "web-01", os_version="Ubuntu 22.04")
    web2 = await register_machine(client, admin, "web-02", os_version="Ubuntu 22.04")
    return admin, web1, web2


async def with_projects(client, monkeypatch):
    admin, web1, web2 = await fleet(client)
    await send(
        client, web1,
        block([
            item("PyPI", "Requests", "2.19.0", "/srv/api"),
            item("Go", "github.com/gorilla/mux", "1.8.0", "/srv/go"),
            item("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1", "/srv/java"),
            item("crates.io", "serde", "1.0.190", "/srv/rust"),
            item("npm", "left-pad", "1.3.0", "/srv/web"),
        ], files=5),
        [pkg("curl", "7.81.0"), pkg("requests", "2.19.0", "pip")],
    )
    await send(client, web2, block([item("npm", "left-pad", "1.3.0", "/home/x/site")]))
    FakeOsv(monkeypatch, hits=EXTRA_HITS, advisories=EXTRA_ADVISORIES)
    return admin, web1, web2


# ------------------------------------------------------------------ taking the data in


async def test_projects_are_stored_apart_and_never_become_findings(client, db):
    admin, web1, _ = await fleet(client)
    await send(client, web1, block([item("PyPI", "Requests", "2.19.0"), item("Go", "github.com/gorilla/mux", "1.8.0")], files=2))
    async with db.begin() as conn:
        rows = (await conn.execute(text("SELECT ecosystem, name, version, folders FROM project_packages ORDER BY name"))).all()
        installed = (await conn.execute(text("SELECT name FROM installed_packages ORDER BY name"))).scalars().all()
        risks = (await conn.execute(text("SELECT count(*) FROM risk_scores"))).scalar_one()
        scan = (await conn.execute(text("SELECT files, libraries, truncated, skipped FROM project_scans"))).one()
    assert [(r.ecosystem, r.name, r.version, r.folders) for r in rows] == [
        ("Go", "github.com/gorilla/mux", "1.8.0", ["/srv/app"]),
        ("PyPI", "requests", "2.19.0", ["/srv/app"]),  # PyPI names are stored the way OSV spells them
    ]
    assert installed == ["curl"] and risks == 0
    assert tuple(scan) == (2, 2, False, 0)


async def test_a_library_found_in_many_folders_is_one_row_with_a_few_folders(client, db):
    _, web1, _ = await fleet(client)
    items = [item("npm", "left-pad", "1.3.0", f"/srv/app{i}") for i in range(6)] + [item("npm", "left-pad", "1.3.0", "/srv/app0")]
    await send(client, web1, block(items, files=7))
    async with db.begin() as conn:
        rows = (await conn.execute(text("SELECT folders FROM project_packages"))).scalars().all()
    assert rows == [[f"/srv/app{i}" for i in range(MAX_FOLDERS_KEPT)]]


async def test_every_report_replaces_the_last_and_an_empty_one_clears_it(client, db):
    _, web1, _ = await fleet(client)
    await send(client, web1, block([item("npm", "a", "1.0.0"), item("npm", "b", "1.0.0")], files=1, truncated=True, skipped=2))
    await send(client, web1, block([item("npm", "b", "1.0.0")]))
    async with db.begin() as conn:
        names = (await conn.execute(text("SELECT name FROM project_packages"))).scalars().all()
        scan = (await conn.execute(text("SELECT libraries, truncated, skipped FROM project_scans"))).one()
    assert names == ["b"] and tuple(scan) == (1, False, 0)
    await send(client, web1, block([], files=0))  # the owner removed every folder
    async with db.begin() as conn:
        assert (await conn.execute(text("SELECT count(*) FROM project_packages"))).scalar_one() == 0
        assert (await conn.execute(text("SELECT count(*) FROM project_scans"))).scalar_one() == 0


async def test_an_older_agent_without_the_block_changes_nothing(client, db):
    _, web1, _ = await fleet(client)
    await send(client, web1, block([item("npm", "a", "1.0.0")]))
    await submit(client, web1, [pkg("curl", "7.81.0")])  # no "projects" key at all
    async with db.begin() as conn:
        assert (await conn.execute(text("SELECT count(*) FROM project_packages"))).scalar_one() == 1


async def test_hostile_or_oversized_blocks_are_refused(client):
    _, web1, _ = await fleet(client)
    bad = [
        block([item("Debian", "x", "1.0")]),
        block([item("npm", "x; DROP TABLE", "1.0")]),
        block([item("npm", "x", "1.0 && rm")]),
        block([item("npm", "", "1.0")]),
        block([item("npm", "x", "1.0", "/" + "a" * 400)]),
        block([item("npm", f"p{i}", "1.0") for i in range(3001)]),
    ]
    for projects in bad:
        resp = await client.post("/api/v1/inventory", json={"packages": [pkg("curl", "7.81.0")], "projects": projects}, headers=web1["h"])
        assert resp.status_code == 422, projects


async def test_deactivated_machines_and_gone_machines_take_their_libraries_along(client, db):
    admin, web1, _ = await fleet(client)
    await send(client, web1, block([item("npm", "a", "1.0.0")]))
    async with db.begin() as conn:
        await conn.execute(text("UPDATE agents SET is_active = false WHERE id = :a"), {"a": web1["agent_id"]})
        assert await osv.unchecked_versions(conn, None, 10) == []
        await conn.execute(text("UPDATE agents SET is_active = true WHERE id = :a"), {"a": web1["agent_id"]})
        assert await osv.unchecked_versions(conn, None, 10) == [("npm", "a", "1.0.0")]
        await conn.execute(text("DELETE FROM agents WHERE id = :a"), {"a": web1["agent_id"]})
        assert (await conn.execute(text("SELECT count(*) FROM project_packages"))).scalar_one() == 0
        assert (await conn.execute(text("SELECT count(*) FROM project_scans"))).scalar_one() == 0


# ------------------------------------------------------------------ checking them


def test_osv_reads_advisories_for_every_ecosystem():
    assert osv.parse_vuln(GO_ADV)["fixed"] == {"github.com/gorilla/mux": ["1.8.1"]}
    assert osv.parse_vuln(LOG4J_ADV)["fixed"] == {"org.apache.logging.log4j:log4j-core": ["2.15.0"]}
    assert osv.parse_vuln(SERDE_ADV)["severity"] == "LOW"
    other = {**GO_ADV, "affected": [{"package": {"ecosystem": "Debian", "name": "x"}, "ranges": [{"events": [{"fixed": "1"}]}]}]}
    assert osv.parse_vuln(other)["fixed"] == {}
    assert osv.normalize_name("Maven", "Org.Apache:Log4j") == "Org.Apache:Log4j"


async def test_check_now_asks_about_project_libraries_of_every_ecosystem(client, db, monkeypatch):
    admin, *_ = await with_projects(client, monkeypatch)
    out = await call(client, admin, "POST", "/packages/check", 200)
    assert out["asked"] == 5 and out["recorded"] == 5 and out["skipped"] == 0  # requests (shared with pip), mux, log4j, serde, left-pad
    async with db.begin() as conn:
        rows = (await conn.execute(text("SELECT ecosystem, name, version FROM osv_checks"))).all()
    # sorted here, not by the database: its collation (CI's en_US sorts "crates.io" before "Go") is not ours to rely on
    assert sorted(tuple(r) for r in rows) == [
        ("Go", "github.com/gorilla/mux", "1.8.0"),
        ("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1"),
        ("PyPI", "requests", "2.19.0"),
        ("crates.io", "serde", "1.0.190"),
        ("npm", "left-pad", "1.3.0"),
    ]
    again = await call(client, admin, "POST", "/packages/check", 200)
    assert again["asked"] == 0


async def test_the_daily_run_keeps_project_libraries_and_forgets_removed_ones(client, db, monkeypatch):
    admin, web1, _ = await with_projects(client, monkeypatch)
    await call(client, admin, "POST", "/packages/check", 200)
    await send(client, web1, block([]), [pkg("curl", "7.81.0")])  # web-01 drops every folder
    async with db.begin() as conn:
        await osv.prune(conn)
        names = (await conn.execute(text("SELECT name FROM osv_checks ORDER BY name"))).scalars().all()
    assert names == ["left-pad"]  # still on web-02; everything else was only in web-01's folders or installed


# ------------------------------------------------------------------ the Packages page


async def test_page_shows_where_each_library_came_from(client, db, monkeypatch):
    admin, web1, web2 = await with_projects(client, monkeypatch)
    await call(client, admin, "POST", "/packages/check", 200)
    out = await call(client, admin, "GET", "/packages?status=all", 200)
    by_name = {i["name"]: i for i in out["items"]}
    assert len(out["items"]) == 5 and "github.com/gorilla/mux" in by_name
    mux = next(i for i in out["items"] if i["name"] == "github.com/gorilla/mux")
    assert mux["ecosystem"] == "Go" and mux["origins"] == ["project"] and mux["fix_version"] == "1.8.1"
    assert mux["projects"] == [{"agent_id": web1["agent_id"], "hostname": "web-01", "folder": "/srv/go"}]
    req = next(i for i in out["items"] if i["ecosystem"] == "PyPI")
    assert req["origins"] == ["installed", "project"] and req["machine_count"] == 1  # installed and in a folder on the same machine
    pad = next(i for i in out["items"] if i["name"] == "left-pad")
    assert pad["machine_count"] == 2 and {p["folder"] for p in pad["projects"]} == {"/srv/web", "/home/x/site"}
    assert out["summary"]["project_machines"] == 2 and out["summary"]["project_truncated"] == 0
    assert out["summary"]["vulnerable"] == 4  # requests, mux, log4j, serde


async def test_origin_and_ecosystem_filters_and_folder_search(client, db, monkeypatch):
    admin, *_ = await with_projects(client, monkeypatch)
    await call(client, admin, "POST", "/packages/check", 200)
    only_installed = await call(client, admin, "GET", "/packages?status=all&origin=installed", 200)
    assert [i["name"] for i in only_installed["items"]] == ["requests"] and only_installed["items"][0]["origins"] == ["installed"]
    only_projects = await call(client, admin, "GET", "/packages?status=all&origin=project", 200)
    assert len(only_projects["items"]) == 5 and all("project" in i["origins"] for i in only_projects["items"])
    go = await call(client, admin, "GET", "/packages?status=all&ecosystem=Go", 200)
    assert [i["name"] for i in go["items"]] == ["github.com/gorilla/mux"]
    by_folder = await call(client, admin, "GET", "/packages?status=all&search=/srv/java", 200)
    assert [i["ecosystem"] for i in by_folder["items"]] == ["Maven"]
    await call(client, admin, "GET", "/packages?origin=nope", 422)
    await call(client, admin, "GET", "/packages?ecosystem=Debian", 422)


async def test_a_cut_list_is_reported_and_scope_by_machine_and_group_works(client, db, monkeypatch):
    admin, web1, web2 = await with_projects(client, monkeypatch)
    await send(client, web2, block([item("npm", "left-pad", "1.3.0", "/home/x/site")], truncated=True))
    one = await call(client, admin, "GET", f"/packages?status=all&agent_id={web2['agent_id']}", 200)
    assert [i["name"] for i in one["items"]] == ["left-pad"] and one["summary"]["project_truncated"] == 1
    gid = (await make_group(client, admin, "Web", [web1["agent_id"]]))["id"]
    grouped = await call(client, admin, "GET", f"/packages?status=all&group_id={gid}", 200)
    assert len(grouped["items"]) == 5 and grouped["summary"]["project_machines"] == 1


async def test_other_organizations_do_not_see_these_folders(client, db, monkeypatch):
    admin, *_ = await with_projects(client, monkeypatch)
    other = await onboard(client, "Other Org")
    out = await call(client, other, "GET", "/packages?status=all", 200)
    assert out["items"] == [] and out["summary"]["project_machines"] == 0


# ------------------------------------------------------------------ package URLs and the SBOM


def test_package_urls_for_every_ecosystem():
    assert packages.purl_for_ecosystem("Go", "github.com/gorilla/mux", "1.8.0") == "pkg:golang/github.com/gorilla/mux@v1.8.0"
    assert packages.purl_for_ecosystem("Go", "golang.org/x/net", "v0.17.0") == "pkg:golang/golang.org/x/net@v0.17.0"
    assert packages.purl_for_ecosystem("Go", "foo", "1.0.0") == "pkg:golang/foo@v1.0.0"
    assert packages.purl_for_ecosystem("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1") == "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
    assert packages.purl_for_ecosystem("Maven", "no-colon", "1.0") is None
    assert packages.purl_for_ecosystem("crates.io", "serde", "1.0.190") == "pkg:cargo/serde@1.0.190"
    assert packages.purl_for_ecosystem("Elm", "x", "1") is None
    assert packages.purl_for("pip", "PyYAML", "5.3") == "pkg:pypi/pyyaml@5.3"


async def test_sbom_lists_project_libraries_with_their_advisories(client, db, monkeypatch):
    admin, web1, web2 = await with_projects(client, monkeypatch)
    await call(client, admin, "POST", "/packages/check", 200)
    resp = await client.get("/api/v1/sbom", headers=admin.h)
    assert resp.status_code == 200
    doc = json.loads(resp.content)
    by_ref = {c["bom-ref"]: c for c in doc["components"]}
    assert len(by_ref) == len(doc["components"])
    mux = by_ref["pkg:golang/github.com/gorilla/mux@v1.8.0"]
    assert mux["type"] == "library" and {"name": "vras:source", "value": "project"} in mux["properties"]
    assert "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" in by_ref and "pkg:cargo/serde@1.0.190" in by_ref
    pad = by_ref["pkg:npm/left-pad@1.3.0"]
    assert {"name": "vras:machines", "value": "2"} in pad["properties"]
    req = by_ref["pkg:pypi/requests@2.19.0"]  # installed AND in a folder: one component, both origins
    assert [p["value"] for p in req["properties"] if p["name"] == "vras:source"] == ["pip", "project"]
    vulns = {v["id"]: v for v in doc["vulnerabilities"]}
    assert {"GO-2099-0001", "GHSA-jfh8-c2jp-5v3q", "RUSTSEC-2099-0001", "GHSA-aaaa-bbbb-cccc"} <= set(vulns)
    assert vulns["GO-2099-0001"]["affects"][0]["ref"] == "pkg:golang/github.com/gorilla/mux@v1.8.0"
    assert vulns["GO-2099-0001"]["recommendation"] == "Upgrade to 1.8.1 or later."
    one = json.loads((await client.get(f"/api/v1/sbom?agent_id={web2['agent_id']}", headers=admin.h)).content)
    assert [c["name"] for c in one["components"] if c["type"] == "library"] == ["curl", "left-pad"]


async def test_nothing_leaves_the_server_except_names_and_versions(client, db, monkeypatch):
    admin, *_ = await with_projects(client, monkeypatch)
    fake = webhooks.request_json
    await call(client, admin, "POST", "/packages/check", 200)
    sent = json.dumps([c[2] for c in fake.calls])
    assert "/srv" not in sent and "web-01" not in sent
