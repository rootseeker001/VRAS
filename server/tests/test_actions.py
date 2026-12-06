"""The Actions page: findings grouped into updates, most urgent first."""

from datetime import date, timedelta

from sqlalchemy import text

from app.services.actions import MAX_MACHINES, FindingRow, build_actions
from app.services.feeds import kev
from tests.helpers import add_member, onboard, pkg, register_machine, submit
from tests.test_distro_pipeline import add_cve, risks

# ------------------------------------------------------------------ grouping rules (no database)


def f(cve="CVE-1", host="a", agent=None, score=50.0, fixed="2.0", source="upstream", name="widget",
      installed="1.0", install_source="rpm", kev=False, due=None, severity="HIGH", ransomware=False):  # fmt: skip
    return FindingRow(agent or host, host, cve, score, severity, fixed, source if fixed else None, name, None,
                      installed, None, install_source, "linux", kev, due, ransomware)  # fmt: skip


def test_the_target_is_the_highest_fixed_version_so_nothing_is_left_open():
    out = build_actions(
        [f("CVE-1", fixed="2.1"), f("CVE-2", fixed="2.10"), f("CVE-3", fixed="2.9")]
    )
    (action,) = out["actions"]
    assert action["target_version"] == "2.10"  # numeric, not alphabetical
    assert action["findings_cleared"] == 3
    assert action["findings_remaining"] == 0


def test_findings_with_no_known_fix_are_not_counted_as_cleared():
    out = build_actions([f("CVE-1", fixed="2.1"), f("CVE-2", fixed=None, score=90)])
    (action,) = out["actions"]
    assert (action["findings_cleared"], action["findings_remaining"]) == (1, 1)
    assert out["no_fix"] == []  # the package has a fix for one CVE, so it is an action


def test_a_package_where_nothing_has_a_fix_is_listed_separately():
    out = build_actions([f("CVE-1", fixed=None), f("CVE-2", fixed=None)])
    assert out["actions"] == []
    (item,) = out["no_fix"]
    assert (
        item["target_version"] is None
        and item["findings_cleared"] == 0
        and item["findings_remaining"] == 2
    )


def test_distro_and_upstream_versions_are_never_compared_with_each_other():
    """3.0.14 (upstream) and 3.0.2-0ubuntu1.18 (distro) are different schemes: the distro one wins."""
    rows = [
        f("CVE-1", fixed="3.0.2-0ubuntu1.18", source="distro", install_source="dpkg"),
        f("CVE-2", fixed="3.0.14", source="upstream", install_source="dpkg"),
    ]
    (action,) = build_actions(rows)["actions"]
    assert action["target_version"] == "3.0.2-0ubuntu1.18"
    assert action["fix_source"] == "distro"
    assert (action["findings_cleared"], action["findings_remaining"]) == (1, 1)


def test_the_same_package_in_two_versions_is_two_actions_and_machines_are_counted_once():
    rows = [f("CVE-1", host="a", installed="1.0"), f("CVE-2", host="a", installed="1.0"), f("CVE-1", host="b", installed="1.0"),
            f("CVE-1", host="a", installed="1.1", fixed="2.0")]  # fmt: skip
    out = build_actions(rows)["actions"]
    assert sorted(a["installed_version"] for a in out) == ["1.0", "1.1"]
    old = next(a for a in out if a["installed_version"] == "1.0")
    assert old["machine_count"] == 2 and old["findings_cleared"] == 3


def test_cisa_deadlines_come_first_earliest_due_date_first():
    soon, later = date(2026, 12, 10), date(2027, 1, 10)
    rows = [f(name="big", score=99, severity="CRITICAL"),
            f("CVE-9", name="b-kev-late", score=20, kev=True, due=later),
            f("CVE-8", name="a-kev-soon", score=10, kev=True, due=soon, ransomware=True)]  # fmt: skip
    out = build_actions(rows)["actions"]
    assert [a["package_name"] for a in out] == ["a-kev-soon", "b-kev-late", "big"]
    assert (
        out[0]["kev_due"] == soon
        and out[0]["ransomware"] is True
        and out[0]["kev_count"] == 1
    )


def test_risk_removed_is_the_share_of_the_total_open_score():
    rows = [
        f("CVE-1", name="a", score=60),
        f("CVE-2", name="b", score=30),
        f("CVE-3", name="c", score=10, fixed=None),
    ]
    out = build_actions(rows)
    by_name = {a["package_name"]: a for a in out["actions"]}
    assert by_name["a"]["risk_removed_pct"] == 60.0
    assert by_name["b"]["risk_removed_pct"] == 30.0
    assert (
        out["top_actions_pct"] == 90.0 and out["top_actions_count"] == 2
    )  # the unfixable 10 stays


def test_a_long_machine_list_is_cut_but_the_count_is_exact():
    rows = [f("CVE-1", host=f"host-{i:03}") for i in range(MAX_MACHINES + 10)]
    (action,) = build_actions(rows)["actions"]
    assert action["machine_count"] == MAX_MACHINES + 10
    assert len(action["machines"]) == MAX_MACHINES


def test_the_command_names_the_package_like_its_source():
    rows = [
        FindingRow("a", "a", "CVE-1", 50, "HIGH", None, None, "libssl3t64", "openssl", "3.0.2", None, "dpkg", "linux", False, None, False),
        FindingRow("a", "a", "CVE-1", 50, "HIGH", None, None, "openssl", "openssl", "3.0.2", None, "dpkg", "linux", False, None, False),
    ]  # fmt: skip
    (item,) = build_actions(rows)["no_fix"]
    assert (
        item["fix_command"]
        == "sudo apt-get update && sudo apt-get install --only-upgrade openssl"
    )


def test_limit_applies_to_each_list():
    rows = [f(f"CVE-{i}", name=f"pkg{i}") for i in range(7)]
    assert len(build_actions(rows, limit=3)["actions"]) == 3


# ------------------------------------------------------------------ KEV catalog


async def test_kev_catalog_keeps_due_dates_and_is_replaced_by_each_sync(db):
    doc = {"vulnerabilities": [{"cveID": "CVE-2099-0001", "vulnerabilityName": "Bad bug", "dateAdded": "2026-12-01",
                                "dueDate": "2026-12-22", "knownRansomwareCampaignUse": "Known"},
                               {"cveID": "CVE-2099-0002", "dueDate": "not a date"}]}  # fmt: skip
    entries = kev.parse_kev(doc)
    assert entries[0].due_date == date(2026, 12, 22) and entries[1].due_date is None
    async with db.begin() as conn:
        await kev.store_kev(conn, entries)
    async with db.begin() as conn:
        await kev.store_kev(
            conn, entries[:1]
        )  # a later catalog no longer lists the second one
    async with db.begin() as conn:
        rows = (
            await conn.execute(
                text("SELECT cve_id, due_date, ransomware FROM kev_catalog")
            )
        ).all()
    assert [(r.cve_id, r.due_date, r.ransomware) for r in rows] == [
        ("CVE-2099-0001", date(2026, 12, 22), True)
    ]


# ------------------------------------------------------------------ through the real API and database


async def actions(client, admin, **params):
    resp = await client.get("/api/v1/actions", params=params, headers=admin.h)
    assert resp.status_code == 200, resp.text
    return resp.json()


async def test_two_machines_one_action_and_cisa_deadlines_rank_first(client, db):
    await add_cve(db, "CVE-2099-0201", "haxx", "curl", "8.0.0")
    await add_cve(db, "CVE-2099-0202", "haxx", "curl", "8.5.0")
    await add_cve(db, "CVE-2099-0203", "acme", "widget", "3.0", cvss=5.0)
    due = date.today() + timedelta(days=3)
    async with db.begin() as conn:
        await kev.store_kev(
            conn, [kev.KevEntry("CVE-2099-0203", "Widget RCE", True, date.today(), due)]
        )
    admin = await onboard(client)
    for host in ("web-01", "web-02"):
        agent = await register_machine(
            client, admin, hostname=host, os_version="CentOS Linux 7"
        )
        await submit(
            client,
            agent,
            [
                pkg("curl", "7.5.0-1", source="rpm"),
                pkg("widget", "1.0-1", source="rpm"),
            ],
        )

    out = await actions(client, admin)
    assert out["open_findings"] == 6
    first, second = out["actions"]
    assert (
        first["package_name"] == "widget"
    )  # lower score, but CISA wants it fixed by a date
    assert (
        first["kev_count"] == 1
        and first["kev_due"] == due.isoformat()
        and first["ransomware"] is True
    )
    assert second["package_name"] == "curl"
    assert second["target_version"] == "8.5.0"  # the highest of the two CVEs' fixes
    assert second["machine_count"] == 2 and second["findings_cleared"] == 4
    assert second["fix_command"] == "sudo dnf upgrade curl"
    assert sorted(m["hostname"] for m in second["machines"]) == ["web-01", "web-02"]
    assert out["top_actions_pct"] == 100.0 and out["no_fix"] == []


async def test_a_package_without_a_known_fix_goes_to_the_no_fix_list(client, db):
    async with db.begin() as conn:
        await conn.execute(
            text(
                "INSERT INTO cves (cve_id, description, cvss_v3_score, severity) VALUES ('CVE-2099-0211', 'x', 7.5, 'HIGH')"
            )
        )
        await conn.execute(text("""INSERT INTO cpe_matches (cve_id, cpe23uri, version_end_including, cpe_part, cpe_vendor, cpe_product)
                                   VALUES ('CVE-2099-0211', 'cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*', '5.0', 'a', 'acme', 'widget')"""))  # fmt: skip
    admin = await onboard(client)
    agent = await register_machine(client, admin, os_version="CentOS Linux 7")
    await submit(client, agent, [pkg("widget", "1.0-1", source="rpm")])
    out = await actions(client, admin)
    assert out["actions"] == []
    assert (
        out["no_fix"][0]["package_name"] == "widget"
        and out["no_fix"][0]["findings_remaining"] == 1
    )


async def test_only_open_findings_count(client, db):
    await add_cve(db, "CVE-2099-0221", "acme", "widget", "3.0")
    admin = await onboard(client)
    agent = await register_machine(client, admin, os_version="CentOS Linux 7")
    await submit(client, agent, [pkg("widget", "1.0-1", source="rpm")])
    item = (await risks(client, admin))["items"][0]
    assert (await actions(client, admin))["open_findings"] == 1
    for status in ("acknowledged", "false_positive", "resolved"):
        await client.patch(
            f"/api/v1/risks/{item['id']}", json={"status": status}, headers=admin.h
        )
        assert (await actions(client, admin))["open_findings"] == 0, status
    await client.patch(
        f"/api/v1/risks/{item['id']}", json={"status": "open"}, headers=admin.h
    )
    assert (await actions(client, admin))["open_findings"] == 1


async def test_organizations_only_see_their_own_actions_and_viewers_can_read(
    client, db, engine=None
):
    await add_cve(db, "CVE-2099-0231", "acme", "widget", "3.0")
    mine = await onboard(client, "Mine")
    other = await onboard(client, "Other")
    agent = await register_machine(client, mine, os_version="CentOS Linux 7")
    await submit(client, agent, [pkg("widget", "1.0-1", source="rpm")])
    assert (await actions(client, other))["open_findings"] == 0
    viewer = await add_member(db, mine.org_id, "viewer", "v@example.com")
    assert (await actions(client, viewer))["open_findings"] == 1


async def test_limit_is_validated(client):
    admin = await onboard(client)
    for bad in (0, 201):
        resp = await client.get(
            "/api/v1/actions", params={"limit": bad}, headers=admin.h
        )
        assert resp.status_code == 422
    assert (await client.get("/api/v1/actions")).status_code in (401, 403)
