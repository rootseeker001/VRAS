"""Language-package scanning with OSV.dev (9d): the checker, the Packages page and the CycloneDX SBOM."""

import json

from sqlalchemy import text

from app.deps import API_KEY_ROUTES
from app.services import osv, packages, webhooks
from tests.helpers import add_member, onboard, pkg, register_machine, submit
from tests.test_distro_pipeline import add_cve
from tests.test_groups import call, make_group

REQ_ADV = {
    "id": "GHSA-aaaa-bbbb-cccc",
    "aliases": ["CVE-2018-18074"],
    "summary": "Requests leaks credentials on redirect",
    "database_specific": {"severity": "MODERATE"},
    "published": "2018-10-29T00:00:00Z",
    "affected": [{"package": {"ecosystem": "PyPI", "name": "requests"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.20.0"}]}]}],
}
YAML_ADV = {
    "id": "PYSEC-2099-1",
    "aliases": ["CVE-2099-0001"],
    "details": "PyYAML runs code when it loads a crafted file.\nMore text.",
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
    "affected": [
        {"package": {"ecosystem": "PyPI", "name": "PyYAML"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.4"}, {"fixed": "6.0"}]}]}
    ],
}
NOSEV_ADV = {"id": "GHSA-dddd-eeee-ffff", "aliases": ["CVE-2099-0701"], "summary": "No label here", "affected": []}

ADVISORIES = {a["id"]: a for a in (REQ_ADV, YAML_ADV, NOSEV_ADV)}
HITS = {
    ("requests", "2.19.0"): ["GHSA-aaaa-bbbb-cccc"],
    ("pyyaml", "5.3"): ["PYSEC-2099-1", "GHSA-dddd-eeee-ffff"],
    ("flask", "3.0.0"): [],
}


class FakeOsv:
    """Stands in for api.osv.dev: answers the batch query and the advisory lookups."""

    def __init__(self, monkeypatch, *, hits=None, advisories=None, batch_ok=True, bad_ids=()):
        self.hits = HITS if hits is None else hits
        self.advisories = ADVISORIES if advisories is None else advisories
        self.batch_ok, self.bad_ids = batch_ok, set(bad_ids)
        self.calls: list[tuple[str, str, object]] = []
        monkeypatch.setattr(webhooks, "request_json", self)

    async def __call__(self, method, url, payload=None, **kw):
        self.calls.append((method, url, payload))
        assert url.startswith("https://api.osv.dev/"), url
        if url.endswith("/v1/querybatch"):
            if not self.batch_ok:
                return webhooks.HttpResult(status=503, body=b"")
            results = []
            for q in payload["queries"]:
                assert q["package"]["ecosystem"] in ("PyPI", "npm", "Go", "Maven", "crates.io")
                ids = self.hits.get((q["package"]["name"], q["version"]), [])
                results.append({"vulns": [{"id": i, "modified": "2024-01-01T00:00:00Z"} for i in ids]} if ids else {})
            return webhooks.HttpResult(status=200, body=json.dumps({"results": results}).encode())
        osv_id = url.rsplit("/", 1)[1]
        if osv_id in self.bad_ids or osv_id not in self.advisories:
            return webhooks.HttpResult(status=404, body=b"{}")
        return webhooks.HttpResult(status=200, body=json.dumps(self.advisories[osv_id]).encode())

    def fetches(self):
        return [u for _, u, _ in self.calls if "/v1/vulns/" in u]


async def python_fleet(client, db):
    """web-01 has requests 2.19.0, PyYAML 5.3, Flask 3.0.0 and curl; web-02 has requests 2.19.0 and a clean newer PyYAML."""
    await add_cve(db, "CVE-2099-0701", "curl", "curl", "8.0.0")
    admin = await onboard(client)
    web1 = await register_machine(client, admin, "web-01", os_version="Ubuntu 22.04")
    web2 = await register_machine(client, admin, "web-02", os_version="Ubuntu 22.04")
    await submit(client, web1, [pkg("curl", "7.81.0"), pkg("requests", "2.19.0", "pip"), pkg("PyYAML", "5.3", "pip"), pkg("Flask", "3.0.0", "pip")])
    await submit(client, web2, [pkg("requests", "2.19.0", "pip"), pkg("PyYAML", "6.0.1", "pip")])
    return admin, web1["agent_id"], web2["agent_id"]


# ------------------------------------------------------------------ pure helpers


def test_names_are_normalised_the_way_pypi_does():
    assert osv.normalize_name("PyPI", "Foo_Bar.baz--Qux") == "foo-bar-baz-qux"
    assert osv.normalize_name("npm", "@Scope/Pkg") == "@Scope/Pkg"


def test_cvss3_scores_match_the_published_examples():
    assert osv.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert osv.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0
    assert osv.cvss3_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N") == 5.5
    assert osv.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0
    assert osv.cvss3_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N") is None
    assert osv.cvss3_score("garbage") is None
    assert osv.cvss3_score(None) is None
    assert osv.label_for_score(9.8) == "CRITICAL" and osv.label_for_score(7.0) == "HIGH" and osv.label_for_score(4.0) == "MEDIUM"


def test_parse_vuln_keeps_what_vulnra_needs_and_drops_the_rest():
    v = osv.parse_vuln(YAML_ADV)
    assert v["severity"] == "CRITICAL" and v["summary"] == "PyYAML runs code when it loads a crafted file."
    assert v["fixed"] == {"pyyaml": ["5.4", "6.0"]} and v["aliases"] == ["CVE-2099-0001"]
    assert osv.parse_vuln(REQ_ADV)["severity"] == "MEDIUM"  # GitHub's "MODERATE"
    assert osv.parse_vuln({**REQ_ADV, "withdrawn": "2024-01-01T00:00:00Z"}) is None
    assert osv.parse_vuln({"id": "x"}) is None
    assert osv.parse_vuln({"summary": "no id"}) is None
    long = osv.parse_vuln({**REQ_ADV, "summary": "x " * 600})
    assert len(long["summary"]) <= 500


def test_pick_fix_is_the_smallest_upgrade_that_helps():
    assert osv.pick_fix(["6.0", "5.4"], "5.3") == "5.4"
    assert osv.pick_fix(["5.4", "6.0"], "5.4") == "6.0"
    assert osv.pick_fix(["5.4"], "6.1") is None
    assert osv.pick_fix(None, "1.0") is None


def test_package_urls():
    assert packages.purl_for("pip", "PyYAML", "5.3") == "pkg:pypi/pyyaml@5.3"
    assert packages.purl_for("npm", "@angular/core", "17.0.0") == "pkg:npm/%40angular/core@17.0.0"
    assert packages.purl_for("npm", "left-pad", "1.3.0") == "pkg:npm/left-pad@1.3.0"
    assert packages.purl_for("dpkg", "curl", "1:7.81.0-1ubuntu1+esm1", "Ubuntu 22.04") == "pkg:deb/ubuntu/curl@1%3A7.81.0-1ubuntu1%2Besm1"
    assert packages.purl_for("dpkg", "curl", "7.88", "Debian GNU/Linux 12") == "pkg:deb/debian/curl@7.88"
    assert packages.purl_for("rpm", "bash", "5.1", "AlmaLinux 9.3") == "pkg:rpm/almalinux/bash@5.1"
    assert packages.purl_for("rpm", "bash", "5.1", "Red Hat Enterprise Linux 9") == "pkg:rpm/redhat/bash@5.1"
    assert packages.purl_for("registry", "7-Zip", "23.01") is None


# ------------------------------------------------------------------ the checker


async def test_check_now_stores_answers_once_and_asks_only_about_new_versions(client, db, monkeypatch):
    admin, *_ = await python_fleet(client, db)
    fake = FakeOsv(monkeypatch)
    out = await call(client, admin, "POST", "/packages/check", 200)
    assert out == {"asked": 4, "recorded": 4, "skipped": 0, "advisories_found": 3, "more_to_check": False, "notes": []}
    batch = [c for c in fake.calls if c[1].endswith("querybatch")]
    assert len(batch) == 1
    assert {(q["package"]["name"], q["version"]) for q in batch[0][2]["queries"]} == {
        ("requests", "2.19.0"), ("pyyaml", "5.3"), ("pyyaml", "6.0.1"), ("flask", "3.0.0"),
    }
    async with db.begin() as conn:
        assert (await conn.execute(text("SELECT count(*) FROM osv_checks"))).scalar_one() == 4
        assert (await conn.execute(text("SELECT count(*) FROM osv_hits"))).scalar_one() == 3
        sev = dict((await conn.execute(text("SELECT osv_id, severity FROM osv_vulns"))).all())
    # YAML is critical from its CVSS vector; the third advisory has no label so it borrows the severity of its CVE alias
    assert sev == {"GHSA-aaaa-bbbb-cccc": "MEDIUM", "PYSEC-2099-1": "CRITICAL", "GHSA-dddd-eeee-ffff": "CRITICAL"}

    again = await call(client, admin, "POST", "/packages/check", 200)  # nothing new: no request leaves the server
    assert again["asked"] == 0 and len(fake.calls) == 4
    audit = await call(client, admin, "GET", "/org/audit", 200)
    assert any(e["action"] == "packages.check" for e in audit["items"])


async def test_an_outage_records_nothing_so_nothing_is_called_clean(client, db, monkeypatch):
    admin, *_ = await python_fleet(client, db)
    FakeOsv(monkeypatch, batch_ok=False)
    out = await call(client, admin, "POST", "/packages/check", 200)
    assert out["recorded"] == 0 and out["skipped"] == 4 and out["notes"]
    page = await call(client, admin, "GET", "/packages?status=all", 200)
    assert page["summary"]["unchecked"] == 4 and page["summary"]["vulnerable"] == 0
    assert all(not i["checked"] for i in page["items"])
    FakeOsv(monkeypatch)  # next try works
    assert (await call(client, admin, "POST", "/packages/check", 200))["recorded"] == 4


async def test_an_advisory_that_cannot_be_read_leaves_its_package_for_next_time(client, db, monkeypatch):
    admin, *_ = await python_fleet(client, db)
    FakeOsv(monkeypatch, bad_ids={"PYSEC-2099-1"})
    out = await call(client, admin, "POST", "/packages/check", 200)
    assert out["recorded"] == 3 and out["skipped"] == 1  # PyYAML 5.3 waits; the other three are stored
    page = await call(client, admin, "GET", "/packages?status=unchecked", 200)
    assert [(i["name"], i["version"]) for i in page["items"]] == [("PyYAML", "5.3")]


async def test_one_press_asks_about_at_most_the_limit_and_says_so(client, db, monkeypatch):
    admin, *_ = await python_fleet(client, db)
    fake = FakeOsv(monkeypatch)
    monkeypatch.setattr(osv, "MAX_CHECK_NOW", 2)
    out = await call(client, admin, "POST", "/packages/check", 200)
    assert out["asked"] == 2 and out["more_to_check"] is True
    assert (await call(client, admin, "POST", "/packages/check", 200))["more_to_check"] is False
    assert fake  # used


async def test_pages_of_one_package_with_very_many_advisories_are_followed(monkeypatch):
    calls = []

    async def fake(method, url, payload=None, **kw):
        calls.append(payload)
        if url.endswith("querybatch"):
            return webhooks.HttpResult(status=200, body=json.dumps({"results": [{"vulns": [{"id": "A-1"}], "next_page_token": "t1"}]}).encode())
        assert payload["page_token"] == "t1"
        return webhooks.HttpResult(status=200, body=json.dumps({"vulns": [{"id": "A-2"}]}).encode())

    monkeypatch.setattr(webhooks, "request_json", fake)
    assert await osv.query_batch([("PyPI", "x", "1")]) == [["A-1", "A-2"]]


async def test_daily_run_forgets_versions_nobody_has_and_unreferenced_advisories(client, db, monkeypatch):
    admin, web1, web2 = await python_fleet(client, db)
    FakeOsv(monkeypatch)
    await call(client, admin, "POST", "/packages/check", 200)
    async with db.begin() as conn:
        await conn.execute(text("DELETE FROM installed_packages WHERE name = 'PyYAML' AND version = '5.3'"))
        removed = await osv.prune(conn)
        left = (await conn.execute(text("SELECT osv_id FROM osv_vulns ORDER BY 1"))).scalars().all()
    assert removed >= 2 and left == ["GHSA-aaaa-bbbb-cccc"]  # PYSEC and the borrowed-severity one are gone with PyYAML 5.3


async def test_old_advisories_are_read_again(client, db, monkeypatch):
    admin, *_ = await python_fleet(client, db)
    fake = FakeOsv(monkeypatch)
    await call(client, admin, "POST", "/packages/check", 200)
    async with db.begin() as conn:
        assert await osv.refresh_old_vulns(conn) == 0  # all fresh
        await conn.execute(text("UPDATE osv_vulns SET fetched_at = now() - interval '30 days', summary = 'stale'"))
        fake.advisories = {**ADVISORIES, "GHSA-aaaa-bbbb-cccc": {**REQ_ADV, "summary": "Updated text"}}
        assert await osv.refresh_old_vulns(conn) == 3
        s = (await conn.execute(text("SELECT summary FROM osv_vulns WHERE osv_id = 'GHSA-aaaa-bbbb-cccc'"))).scalar_one()
    assert s == "Updated text"


# ------------------------------------------------------------------ the Packages page


async def checked_fleet(client, db, monkeypatch):
    admin, web1, web2 = await python_fleet(client, db)
    FakeOsv(monkeypatch)
    await call(client, admin, "POST", "/packages/check", 200)
    async with db.begin() as conn:
        await conn.execute(text("INSERT INTO kev_catalog (cve_id) VALUES ('CVE-2099-0001')"))
    return admin, web1, web2


async def test_page_lists_vulnerable_packages_worst_first_with_fixes(client, db, monkeypatch):
    admin, web1, web2 = await checked_fleet(client, db, monkeypatch)
    page = await call(client, admin, "GET", "/packages", 200)
    assert page["summary"] == {
        "packages": 4, "checked": 4, "unchecked": 0, "vulnerable": 2, "advisories": 3, "exploited": 1, "machines_affected": 2,
        "by_severity": {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 1, "LOW": 0, "UNKNOWN": 0}, "last_checked_at": page["summary"]["last_checked_at"], "project_machines": 0, "project_truncated": 0,
    }
    assert page["summary"]["last_checked_at"]
    assert page["total"] == 2
    yaml, req = page["items"]
    assert (yaml["name"], yaml["version"], yaml["top_severity"], yaml["known_exploited"]) == ("PyYAML", "5.3", "CRITICAL", True)
    assert yaml["machine_count"] == 1 and yaml["machines"][0]["hostname"] == "web-01"
    ids = [a["id"] for a in yaml["advisories"]]
    assert ids == ["PYSEC-2099-1", "GHSA-dddd-eeee-ffff"]  # both critical; the exploited one first
    assert yaml["advisories"][0]["url"] == "https://osv.dev/vulnerability/PYSEC-2099-1" and yaml["advisories"][0]["known_exploited"] is True
    assert yaml["advisories"][0]["fixed_version"] == "5.4" and yaml["advisories"][1]["fixed_version"] is None
    assert yaml["fix_version"] is None  # one advisory has no fix, so no single upgrade is promised to clear everything
    assert (req["name"], req["top_severity"], req["fix_version"], req["machine_count"]) == ("requests", "MEDIUM", "2.20.0", 2)
    assert req["advisories"][0]["aliases"] == ["CVE-2018-18074"]


async def test_filters_search_and_paging(client, db, monkeypatch):
    admin, web1, web2 = await checked_fleet(client, db, monkeypatch)
    clean = await call(client, admin, "GET", "/packages?status=clean", 200)
    assert sorted(i["name"] for i in clean["items"]) == ["Flask", "PyYAML"] and clean["total"] == 2  # PyYAML 6.0.1 and Flask
    allp = await call(client, admin, "GET", "/packages?status=all", 200)
    assert allp["total"] == 4 and [i["name"] for i in allp["items"][:2]] == ["PyYAML", "requests"]
    assert (await call(client, admin, "GET", "/packages?status=all&search=yaml%205.3", 200))["total"] == 1
    assert (await call(client, admin, "GET", "/packages?status=all&search=CVE-2018", 200))["total"] == 1  # finds an alias
    paged = await call(client, admin, "GET", "/packages?status=all&limit=1&offset=1", 200)
    assert paged["total"] == 4 and len(paged["items"]) == 1 and paged["items"][0]["name"] == "requests"
    await call(client, admin, "GET", "/packages?status=bogus", 422)
    await call(client, admin, "GET", "/packages?limit=500", 422)


async def test_scope_by_machine_and_group(client, db, monkeypatch):
    admin, web1, web2 = await checked_fleet(client, db, monkeypatch)
    only2 = await call(client, admin, "GET", f"/packages?agent_id={web2}&status=all", 200)
    assert sorted((i["name"], i["version"]) for i in only2["items"]) == [("PyYAML", "6.0.1"), ("requests", "2.19.0")]
    assert only2["summary"]["vulnerable"] == 1 and only2["summary"]["machines_affected"] == 1
    grp = await make_group(client, admin, "Just web-01", [web1])
    in_group = await call(client, admin, "GET", f"/packages?group_id={grp['id']}", 200)
    assert in_group["total"] == 2 and in_group["items"][0]["machine_count"] == 1
    await call(client, admin, "GET", "/packages?agent_id=00000000-0000-0000-0000-000000000000", 404)
    await call(client, admin, "GET", "/packages?group_id=00000000-0000-0000-0000-000000000000", 404)


async def test_other_organizations_never_see_these_machines_but_share_the_answers(client, db, monkeypatch):
    admin, *_ = await checked_fleet(client, db, monkeypatch)
    other = await onboard(client, "Other Inc")
    assert (await call(client, other, "GET", "/packages?status=all", 200))["total"] == 0
    box = await register_machine(client, other, "their-box")
    await submit(client, box, [pkg("requests", "2.19.0", "pip")])
    fake = FakeOsv(monkeypatch)
    page = await call(client, other, "GET", "/packages", 200)
    assert page["total"] == 1 and page["items"][0]["machine_count"] == 1 and page["items"][0]["checked"] is True
    assert fake.calls == []  # the answer for requests 2.19.0 was already stored; nothing asked again
    await call(client, other, "GET", f"/packages?agent_id={box['agent_id']}&group_id=00000000-0000-0000-0000-000000000000", 404)


async def test_roles_and_api_keys(client, db, monkeypatch):
    admin, *_ = await python_fleet(client, db)
    FakeOsv(monkeypatch)
    org_id = admin.org_id
    viewer = await add_member(db, org_id, "viewer", "v@example.com")
    analyst = await add_member(db, org_id, "analyst", "a@example.com")
    await call(client, viewer, "GET", "/packages", 200)
    await call(client, viewer, "POST", "/packages/check", 403)
    await call(client, analyst, "POST", "/packages/check", 403)
    await call(client, viewer, "GET", "/sbom", 403)
    await call(client, analyst, "GET", "/sbom", 200)
    assert "/packages" not in API_KEY_ROUTES and "/sbom" not in API_KEY_ROUTES and "/packages/check" not in API_KEY_ROUTES


# ------------------------------------------------------------------ the SBOM


async def get_sbom(client, user, query=""):
    resp = await client.get(f"/api/v1/sbom{query}", headers=user.h)
    assert resp.status_code == 200, resp.text
    return resp, resp.json()


async def test_sbom_for_the_whole_organization(client, db, monkeypatch):
    admin, web1, web2 = await checked_fleet(client, db, monkeypatch)
    resp, doc = await get_sbom(client, admin)
    assert resp.headers["content-type"].startswith("application/vnd.cyclonedx+json")
    assert resp.headers["content-disposition"].startswith('attachment; filename="vras-sbom-all-machines-') and resp.headers["content-disposition"].endswith('.cdx.json"')
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.5" and doc["serialNumber"].startswith("urn:uuid:") and doc["version"] == 1
    assert doc["metadata"]["component"]["name"] == "Acme Corp" and doc["metadata"]["timestamp"].endswith("Z")
    by_ref = {c["bom-ref"]: c for c in doc["components"]}
    assert len(by_ref) == len(doc["components"])  # references are unique
    req = by_ref["pkg:pypi/requests@2.19.0"]
    assert (req["type"], req["name"], req["version"], req["purl"]) == ("library", "requests", "2.19.0", "pkg:pypi/requests@2.19.0")
    assert {"name": "vras:machines", "value": "2"} in req["properties"]  # on both machines, listed once
    assert by_ref["pkg:deb/ubuntu/curl@7.81.0"]["purl"] == "pkg:deb/ubuntu/curl@7.81.0"
    assert by_ref["os:linux:Ubuntu 22.04"]["type"] == "operating-system"
    assert by_ref["os:linux:Ubuntu 22.04"]["version"] == "22.04"  # every component says what version it is
    meta = doc["metadata"]
    assert meta["authors"] == [{"name": "Acme Corp"}] and meta["lifecycles"] == [{"phase": "operations"}]
    assert meta["tools"]["components"][0]["version"] and meta["component"]["version"]
    assert {"name": "vras:machines", "value": "2"} in by_ref["os:linux:Ubuntu 22.04"]["properties"]
    vulns = {v["id"]: v for v in doc["vulnerabilities"]}
    # OSV advisories for the Python packages, VRAS findings for everything else
    assert set(vulns) == {"GHSA-aaaa-bbbb-cccc", "PYSEC-2099-1", "GHSA-dddd-eeee-ffff", "CVE-2099-0701"}
    y = vulns["PYSEC-2099-1"]
    assert y["source"]["name"] == "OSV" and y["recommendation"] == "Upgrade to 5.4 or later."
    assert y["ratings"] == [{"source": {"name": "OSV"}, "severity": "critical", "method": "other"}]
    assert y["affects"] == [{"ref": "pkg:pypi/pyyaml@5.3", "versions": [{"version": "5.3", "status": "affected"}]}]
    assert {"name": "vras:known-exploited", "value": "true"} in y["properties"]
    assert y["references"][0]["id"] == "CVE-2099-0001"
    assert [a["ref"] for a in vulns["GHSA-aaaa-bbbb-cccc"]["affects"]] == ["pkg:pypi/requests@2.19.0"]
    curl = vulns["CVE-2099-0701"]
    assert curl["source"]["name"] == "NVD" and curl["affects"][0]["ref"] == "pkg:deb/ubuntu/curl@7.81.0"
    assert curl["ratings"][0]["source"]["name"] == "VRAS" and curl["ratings"][0]["score"] > 0 and curl["recommendation"].startswith("Upgrade to")
    audit = await call(client, admin, "GET", "/org/audit", 200)
    assert any(e["action"] == "sbom.export" for e in audit["items"])


async def test_sbom_for_one_machine_or_group(client, db, monkeypatch):
    admin, web1, web2 = await checked_fleet(client, db, monkeypatch)
    resp, doc = await get_sbom(client, admin, f"?agent_id={web2}")
    assert 'vras-sbom-web-02-' in resp.headers["content-disposition"]
    subject = doc["metadata"]["component"]
    assert (subject["type"], subject["name"], subject["bom-ref"]) == ("device", "web-02", "vras:subject") and subject["version"]
    names = {c["name"] for c in doc["components"]}
    assert "requests" in names and "curl" not in names and "Flask" not in names
    assert {v["id"] for v in doc["vulnerabilities"]} == {"GHSA-aaaa-bbbb-cccc"}
    grp = await make_group(client, admin, "Web Tier", [web1])
    resp, doc = await get_sbom(client, admin, f"?group_id={grp['id']}")
    assert "vras-sbom-group-web-tier-" in resp.headers["content-disposition"]
    assert doc["metadata"]["component"]["name"] == "Acme Corp - group Web Tier"
    assert "Flask" in {c["name"] for c in doc["components"]}
    await call(client, admin, "GET", "/sbom?agent_id=00000000-0000-0000-0000-000000000000", 404)
    await call(client, admin, "GET", "/sbom?group_id=00000000-0000-0000-0000-000000000000", 404)


async def test_sbom_of_an_organization_with_no_machines_is_a_clear_error(client, db):
    admin = await onboard(client)
    assert (await call(client, admin, "GET", "/sbom", 404))["code"] == "SBOM_NO_MACHINES"


async def test_unchecked_python_packages_show_in_the_sbom_without_advisories(client, db, monkeypatch):
    admin, *_ = await python_fleet(client, db)  # never checked
    _, doc = await get_sbom(client, admin)
    assert any(c.get("purl") == "pkg:pypi/pyyaml@5.3" for c in doc["components"])
    assert {v["id"] for v in doc["vulnerabilities"]} == {"CVE-2099-0701"}  # only the open finding on curl


async def test_windows_programs_have_no_purl_but_are_listed(client, db):
    admin = await onboard(client)
    win = await register_machine(client, admin, "win-01", os_type="windows", os_version="Windows 11")
    await submit(client, win, [pkg("7-Zip", "23.01", source="registry", vendor="Igor Pavlov")])
    _, doc = await get_sbom(client, admin)
    z = next(c for c in doc["components"] if c["name"] == "7-Zip")
    assert "purl" not in z and z["type"] == "application" and z["publisher"] == "Igor Pavlov" and z["bom-ref"] == "registry:7-Zip@23.01"


# ------------------------------------------------------------------ one vulnerability, several ids


def _adv(osv_id, aliases, severity="HIGH", fix=None, exploited=False):
    return {"id": osv_id, "summary": osv_id, "severity": severity, "aliases": aliases, "fixed_version": fix, "known_exploited": exploited, "url": ""}


def test_the_same_vulnerability_under_several_ids_is_listed_once():
    from app.services.packages import _merge_duplicates

    merged = _merge_duplicates(
        [
            _adv("GHSA-aaaa", ["CVE-2026-1", "PYSEC-2026-1"], "MEDIUM", "1.2"),
            _adv("PYSEC-2026-1", ["CVE-2026-1", "GHSA-aaaa"], "CRITICAL", "1.2.1", True),
            _adv("GHSA-other", [], "LOW", "2.0"),
        ]
    )
    assert len(merged) == 2
    one = next(m for m in merged if m["id"] == "PYSEC-2026-1")  # led by the most severe entry
    assert one["severity"] == "CRITICAL" and one["known_exploited"] is True and one["fixed_version"] == "1.2.1"
    assert one["aliases"] == ["CVE-2026-1", "GHSA-aaaa"]  # CVE first, nothing lost
    assert next(m for m in merged if m["id"] == "GHSA-other")["fixed_version"] == "2.0"
    assert _merge_duplicates([]) == []


def test_an_operating_system_entry_gets_a_version():
    from app.services.packages import _os_version

    assert _os_version("Windows 11 Pro", "10.0.26100.9711", "Windows 10 (10.0.26100)") == "10.0.26100.9711"
    assert _os_version("Windows 10", None, "Windows 10 (10.0.19045)") == "10.0.19045"
    assert _os_version("Ubuntu 22.04.5 LTS", None, "Ubuntu 22.04.5 LTS") == "22.04.5"
    assert _os_version("Kali GNU/Linux Rolling", None, "Kali GNU/Linux Rolling") == "rolling"
    assert _os_version("Something odd", None, None) is None
