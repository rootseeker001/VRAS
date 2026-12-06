"""Red Hat family fix data (RHEL, AlmaLinux, Rocky Linux, CentOS Stream): version order, errata parsing, matching."""

import json
import zipfile
from pathlib import Path

import pytest
from sqlalchemy import text

from app.config import Settings
from app.services import sync
from app.services.distro import Distro, drop_fixed, find_entry, fixed_version, is_fixed, lookup_names, parse_distro
from app.services.feeds import rhel_osv
from app.services.matcher import PackageRef
from app.services.versions import rpm_compare, rpmvercmp
from tests.helpers import onboard, pkg, register_machine, submit
from tests.test_distro_pipeline import add_cve, add_fixes, risks
from tests.test_groups import call

FIXTURES = Path(__file__).parent / "fixtures"
RHEL9 = "Rocky Linux 9.4 (Blue Onyx)"


# ------------------------------------------------------------------ version order (rpm's own rules)


@pytest.mark.parametrize(
    "a,b,expected",
    [
        ("1.0", "1.0", 0), ("1.0", "2.0", -1), ("2.0", "1.0", 1), ("2.0", "2.0.1", -1), ("2.0.1", "2.0", 1),
        ("5.5p1", "5.5p2", -1), ("5.5p10", "5.5p1", 1), ("10xyz", "10.1xyz", -1), ("xyz.4", "8", -1),
        ("1.0~rc1", "1.0", -1), ("1.0", "1.0~rc1", 1), ("1.0~rc1~git123", "1.0~rc1", -1),
        ("1.0^", "1.0", 1), ("1.0^git1", "1.0^git2", -1), ("1.0^git1", "1.01", -1),
        ("1.0a", "1.0", 1), ("a", "1", -1), ("1", "a", 1), ("007", "7", 0), ("3.0.7", "3.0.10", -1),
        ("27.el9", "27.el9_4", -1), ("28.el9", "27.el9_4", 1), ("1.module+el8.9.0+1111+aaaa", "1.module+el8.10.0+1616+bbbb", -1),
    ],
)  # fmt: skip
def test_rpmvercmp_matches_rpm(a, b, expected):
    assert rpmvercmp(a, b) == expected
    assert rpmvercmp(b, a) == -expected


def test_epochs_count_only_when_both_sides_have_one():
    assert rpm_compare("3.0.7-27.el9", "1:3.0.7-28.el9") == -1  # the agent reports no epoch: compare the rest
    assert rpm_compare("3.0.7-28.el9", "1:3.0.7-28.el9") == 0
    assert rpm_compare("0:9.9-1", "1:1.0-1") == -1  # both have one: the epoch decides
    assert rpm_compare("2:1.0-1", "1:9.0-1") == 1
    assert rpm_compare("3.0.7-27.el9_4", "3.0.7-27.el9") == 1


# ------------------------------------------------------------------ which machines are covered


@pytest.mark.parametrize(
    "pretty,expected",
    [
        ("Rocky Linux 9.4 (Blue Onyx)", "9"), ("AlmaLinux 8.10 (Cerulean Leopard)", "8"),
        ("Red Hat Enterprise Linux 9.3 (Plow)", "9"), ("Red Hat Enterprise Linux 10.0 (Coughlan)", "10"),
        ("CentOS Stream 9", "9"), ("CentOS Linux 7 (Core)", "7"), ("Alma Linux 9.2", "9"),
    ],
)  # fmt: skip
def test_red_hat_family_machines_are_recognised(pretty, expected):
    assert parse_distro(pretty) == Distro("rhel", (expected,), "rpm")


@pytest.mark.parametrize("pretty", ["Fedora Linux 40", "Oracle Linux Server 9.3", "Amazon Linux 2023", "Ubuntu 22.04.3 LTS", None, ""])
def test_other_systems_are_not_red_hat_family(pretty):
    d = parse_distro(pretty)
    assert d is None or d.id != "rhel"


# ------------------------------------------------------------------ reading the errata


def test_one_erratum_becomes_one_row_per_root_package_cve_and_release():
    doc = json.loads(zipfile.ZipFile(FIXTURES / "rhel_osv/Rocky_Linux.zip").read("RLSA-2024:1001.json"))
    rows = rhel_osv.build_rows(rhel_osv.parse_record(doc, 2023))
    assert [(r.source_package, r.cve_id, r.fixes) for r in rows] == [
        ("openssl", "CVE-2099-1001", "8=1:1.1.1k-12.el8_9|9=1:3.0.7-28.el9_4")
    ]  # openssl-libs and openssl-devel fold into "openssl"; each release keeps its own fix


def test_cves_older_than_the_window_are_ignored_and_year_filter_applies():
    doc = json.loads(zipfile.ZipFile(FIXTURES / "rhel_osv/Rocky_Linux.zip").read("RLSA-2024:1002.json"))
    assert {r.cve_id for r in rhel_osv.build_rows(rhel_osv.parse_record(doc, 2023))} == {"CVE-2099-1002"}
    assert {r.cve_id for r in rhel_osv.build_rows(rhel_osv.parse_record(doc, 2000))} == {"CVE-2019-9999", "CVE-2099-1002"}


def test_vendor_tags_are_cut_so_all_distributions_compare_the_same_way():
    assert rhel_osv.clean_version("1:3.0.7-28.el9_4.alma.1") == "1:3.0.7-28.el9_4"
    assert rhel_osv.clean_version("0:8.7p1-38.el9_4.4.rocky.0.1") == "0:8.7p1-38.el9_4.4"
    assert rhel_osv.clean_version("5.14.0-362.8.1.el9_3.alma_altarch") == "5.14.0-362.8.1.el9_3"
    assert rhel_osv.clean_version("1:3.0.7-28.el9") == "1:3.0.7-28.el9"


def test_the_zip_reader_merges_both_distributions_and_every_stream():
    rows = {(r.source_package, r.cve_id): r.fixes for r in rhel_osv.iter_rows(FIXTURES / "rhel_osv", 2023)}
    # Rocky's and Alma's records of one erratum agree once the vendor tag is cut: one version, not two
    assert rows[("openssl", "CVE-2099-1001")] == "8=1:1.1.1k-12.el8_9|9=1:3.0.7-28.el9_4"
    # two module streams fixing one CVE keep both fixes, oldest first
    assert rows[("nodejs", "CVE-2099-1002")] == "8=1:18.19.1-1.module+el8.9.0+1111+aaaa;1:20.11.1-1.module+el8.9.0+2222+bbbb"
    assert ("tzdata", "CVE-2099-1001") not in rows and not any(k[0] == "tzdata" for k in rows)  # bug-fix advisory: no CVEs
    assert not any(k[1] == "CVE-2099-1004" for k in rows)  # no fix released: nothing to say


def test_loose_json_files_work_too_and_a_missing_folder_is_explained(tmp_path):
    (tmp_path / "x.json").write_text(json.dumps({"id": "A", "upstream": ["CVE-2024-0001"], "affected": [
        {"package": {"name": "vim", "ecosystem": "AlmaLinux:9"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2:8.2-1.el9"}]}]}]}))
    (tmp_path / "broken.json").write_text("{not json")
    assert [r.fixes for r in rhel_osv.iter_rows(tmp_path, 2023)] == ["9=2:8.2-1.el9"]
    with pytest.raises(FileNotFoundError, match="OSV exports"):
        rhel_osv.iter_rows(tmp_path / "nope", 2023)


def test_complex_ranges_and_foreign_ecosystems_are_left_alone():
    def doc(eco, events):
        return {"id": "X", "upstream": ["CVE-2024-0001"], "affected": [
            {"package": {"name": "vim", "ecosystem": eco}, "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}  # fmt: skip

    ok = [{"introduced": "0"}, {"fixed": "1-1.el9"}]
    assert list(rhel_osv.parse_record(doc("AlmaLinux:9", ok)))
    assert not list(rhel_osv.parse_record(doc("Debian:12", ok)))
    assert not list(rhel_osv.parse_record(doc("AlmaLinux:9", [{"introduced": "0"}])))
    assert not list(rhel_osv.parse_record(doc("AlmaLinux:9", ok + [{"introduced": "5"}, {"fixed": "6"}])))


def test_at_most_twelve_fixes_are_kept_newest_first_in_the_list():
    recs = [("pkg", "CVE-2024-0001", "9", {f"1.{n}-1.el9"}) for n in range(1, 20)]
    (row,) = rhel_osv.build_rows(recs)
    kept = row.fixes.removeprefix("9=").split(";")
    assert len(kept) == 12 and kept[-1] == "1.19-1.el9" and kept[0] == "1.8-1.el9"


# ------------------------------------------------------------------ is this machine patched?


def test_a_machine_is_patched_at_or_above_the_fix():
    fixes = "9=1:3.0.7-28.el9_4"
    assert is_fixed("3.0.7-28.el9_4", fixes, ("9",), "rpm")
    assert is_fixed("3.0.7-29.el9_4", fixes, ("9",), "rpm")
    assert not is_fixed("3.0.7-27.el9_4", fixes, ("9",), "rpm")
    assert not is_fixed("3.0.7-28.el9_4", fixes, ("8",), "rpm")  # another release: no data, so keep the finding
    assert not is_fixed("3.0.7-28.el9_4", "", ("9",), "rpm")


def test_a_fix_for_another_module_stream_never_clears_a_machine():
    fixes = "8=1:18.19.1-1.module+el8.9.0+1111+aaaa;1:20.11.1-1.module+el8.9.0+2222+bbbb"
    assert is_fixed("20.12.0-1.module+el8.9.0+3333+cccc", fixes, ("8",), "rpm")  # past the stream-20 fix
    assert not is_fixed("20.5.0-1.module+el8.9.0+3333+cccc", fixes, ("8",), "rpm")  # the 18 fix is not its fix
    assert is_fixed("18.20.0-1.module+el8.9.0+3333+cccc", fixes, ("8",), "rpm")
    assert not is_fixed("16.1.0-1.module+el8.9.0+3333+cccc", fixes, ("8",), "rpm")  # a stream with no fix at all


def test_the_fixed_version_shown_is_the_next_fix_of_the_machines_own_stream():
    fixes = "8=1:18.19.1-1.module+el8.9.0+1111+aaaa;1:20.11.1-1.module+el8.9.0+2222+bbbb"
    assert fixed_version(fixes, ("8",), "20.5.0-1.module+el8.9.0+3333+cccc", "rpm") == "1:20.11.1-1.module+el8.9.0+2222+bbbb"
    assert fixed_version(fixes, ("8",), "16.1.0-1", "rpm") is None  # no fix for the 16 line
    assert fixed_version(fixes, ("8",), "20.12.0-1.module+el8.9.0+3333+cccc", "rpm") is None  # already past it
    assert fixed_version("9=1:3.0.7-28.el9", ("9",), "3.0.7-27.el9", "rpm") == "1:3.0.7-28.el9"


def test_debian_family_rules_are_unchanged():
    assert is_fixed("1.2-4", "bookworm=1.2-3", ("bookworm",))
    assert fixed_version("bookworm=1.2-3", ("bookworm",)) == "1.2-3"


def test_packages_are_looked_up_by_name_source_and_hyphen_prefixes():
    p = PackageRef(None, "openssh-server", "8.7p1-38.el9", "rpm", None, "openssh")
    assert lookup_names(p) == ["openssh-server", "openssh"]
    q = PackageRef(None, "java-17-openjdk-headless", "17.0.9-2.el9", "rpm", None, "java-17-openjdk")
    assert lookup_names(q) == ["java-17-openjdk-headless", "java-17-openjdk", "java-17", "java"]
    assert lookup_names(PackageRef(None, "Bash", "5.1-8.el9", "rpm")) == ["bash"]
    deb = PackageRef(None, "libssl3", "3.0.2-0ubuntu1", "dpkg", None, "openssl")
    assert lookup_names(deb) == ["openssl"]
    assert find_entry(p, "CVE-1", {("openssh", "CVE-1"): "9=1"}) == "9=1"
    assert find_entry(p, "CVE-2", {("openssh", "CVE-1"): "9=1"}) is None


def test_drop_fixed_only_touches_the_distros_own_package_format():
    distro = Distro("rhel", ("9",), "rpm")
    rpm_pkg = PackageRef(1, "openssl-libs", "3.0.7-28.el9_4", "rpm", None, "openssl")
    pip_pkg = PackageRef(2, "requests", "2.0", "pip")
    deb_pkg = PackageRef(3, "libssl3", "3.0.7-28.el9_4", "dpkg", None, "openssl")
    fixes = {("openssl", "CVE-1"): "9=1:3.0.7-28.el9_4", ("requests", "CVE-1"): "9=9", ("openssl", "CVE-2"): "9=1:3.0.7-30.el9_4"}
    matches = {1: {"CVE-1", "CVE-2"}, 2: {"CVE-1"}, 3: {"CVE-1"}}
    kept, removed = drop_fixed({1: rpm_pkg, 2: pip_pkg, 3: deb_pkg}, matches, fixes, distro)
    assert removed == 1 and kept == {1: {"CVE-2"}, 2: {"CVE-1"}, 3: {"CVE-1"}}


# ------------------------------------------------------------------ end to end through the API


def rpm(name, version, source=None):
    return pkg(name, version, "rpm", **({"source_package": source} if source else {}))


async def test_a_backported_fix_stops_the_finding_and_an_older_build_keeps_it_with_the_fixed_version(client, db):
    await add_cve(db, "CVE-2099-2001", "openssl", "openssl", "3.0.20")
    await add_fixes(db, "rhel", [("openssl", "CVE-2099-2001", "9=1:3.0.7-28.el9_4")])
    admin = await onboard(client)
    patched = await register_machine(client, admin, "patched", os_version=RHEL9)
    old = await register_machine(client, admin, "old", os_version=RHEL9)
    await submit(client, patched, [rpm("openssl-libs", "3.0.7-28.el9_4", "openssl")])
    await submit(client, old, [rpm("openssl-libs", "3.0.7-26.el9_4", "openssl")])
    items = (await risks(client, admin))["items"]
    assert [i["hostname"] for i in items] == ["old"]
    assert items[0]["fixed_version"] == "1:3.0.7-28.el9_4" and items[0]["fix_source"] == "distro"
    assert items[0]["fix_command"] == "sudo dnf upgrade openssl-libs"


async def test_the_same_data_serves_rhel_alma_rocky_and_centos_stream(client, db):
    await add_cve(db, "CVE-2099-2002", "openssl", "openssl", "3.0.20")
    await add_fixes(db, "rhel", [("openssl", "CVE-2099-2002", "9=1:3.0.7-28.el9_4")])
    admin = await onboard(client)
    for i, os_version in enumerate(["Red Hat Enterprise Linux 9.4 (Plow)", "AlmaLinux 9.4 (Seafoam Ocelot)", "CentOS Stream 9", RHEL9]):
        agent = await register_machine(client, admin, f"m{i}", os_version=os_version)
        await submit(client, agent, [rpm("openssl", "3.0.7-28.el9_4")])
    assert (await risks(client, admin))["total"] == 0


async def test_a_release_without_data_keeps_every_finding(client, db):
    await add_cve(db, "CVE-2099-2003", "openssl", "openssl", "3.0.20")
    await add_fixes(db, "rhel", [("openssl", "CVE-2099-2003", "9=1:3.0.7-28.el9_4")])
    admin = await onboard(client)
    el7 = await register_machine(client, admin, "el7", os_version="CentOS Linux 7 (Core)")
    unknown = await register_machine(client, admin, "unknown", os_version="Oracle Linux Server 9.3")
    await submit(client, el7, [rpm("openssl", "3.0.7-99.el7")])
    await submit(client, unknown, [rpm("openssl", "3.0.7-99.el9")])
    assert (await risks(client, admin))["total"] == 2


async def test_a_package_is_found_through_its_source_or_a_hyphen_prefix(client, db):
    await add_cve(db, "CVE-2099-2004", "openssh", "openssh", "9.9")
    await add_fixes(db, "rhel", [("openssh", "CVE-2099-2004", "9=0:8.7p1-38.el9_4.4")])
    admin = await onboard(client)
    a = await register_machine(client, admin, "a", os_version=RHEL9)
    b = await register_machine(client, admin, "b", os_version=RHEL9)
    await submit(client, a, [rpm("openssh-server", "8.7p1-38.el9_4.4", "openssh")])  # through its source package
    await submit(client, b, [rpm("openssh-clients", "8.7p1-38.el9_4.4")])  # no source reported: through the name prefix
    assert (await risks(client, admin))["total"] == 0


async def test_module_streams_do_not_clear_each_other(client, db):
    await add_cve(db, "CVE-2099-2005", "nodejs", "node.js", "99.0")
    await add_cve(db, "CVE-2099-2005b", "nodejs", "nodejs", "99.0")
    await add_fixes(db, "rhel", [("nodejs", "CVE-2099-2005b", "8=1:18.19.1-1.module+el8.9.0+1111+aaaa;1:20.11.1-1.module+el8.9.0+2222+bbbb")])
    admin = await onboard(client)
    agent = await register_machine(client, admin, "web", os_version="Rocky Linux 8.9 (Green Obsidian)")
    await submit(client, agent, [rpm("nodejs", "20.5.0-1.module+el8.9.0+3333+cccc")])
    items = [i for i in (await risks(client, admin))["items"] if i["cve_id"] == "CVE-2099-2005b"]
    assert len(items) == 1 and items[0]["fixed_version"] == "1:20.11.1-1.module+el8.9.0+2222+bbbb"
    await submit(client, agent, [rpm("nodejs", "20.12.0-1.module+el8.9.0+3333+cccc")])
    assert [i for i in (await risks(client, admin))["items"] if i["cve_id"] == "CVE-2099-2005b"] == []


async def test_a_waiting_dnf_update_clears_the_finding_when_it_reaches_the_fix(client, db):
    await add_cve(db, "CVE-2099-2006", "openssl", "openssl", "3.0.20")
    await add_fixes(db, "rhel", [("openssl", "CVE-2099-2006", "9=1:3.0.7-28.el9_4")])
    admin = await onboard(client)
    agent = await register_machine(client, admin, "rhel9", os_version=RHEL9)
    body = {"packages": [rpm("openssl", "3.0.7-26.el9_4")],
            "updates": {"manager": "dnf", "items": [
                {"name": "openssl", "arch": "x86_64", "available_version": "1:3.0.7-28.el9_4", "security": True, "repo": "baseos"}]}}  # fmt: skip
    assert (await client.post("/api/v1/inventory", json=body, headers=agent["h"])).status_code == 202
    data = await call(client, admin, "GET", f"/machines/{agent['agent_id']}/updates", 200)
    assert [c["cve_id"] for c in data["items"][0]["clears"]] == ["CVE-2099-2006"]
    body["updates"]["items"][0]["available_version"] = "1:3.0.7-27.el9_4"  # a build still short of the fix
    await client.post("/api/v1/inventory", json=body, headers=agent["h"])
    data = await call(client, admin, "GET", f"/machines/{agent['agent_id']}/updates", 200)
    assert data["items"][0]["clears"] == [] and data["items"][0]["related"] == 1


async def test_the_actions_page_targets_the_rpm_fix(client, db):
    await add_cve(db, "CVE-2099-2007", "openssl", "openssl", "3.0.20")
    await add_cve(db, "CVE-2099-2008", "openssl", "openssl", "3.0.20")
    await add_fixes(db, "rhel", [("openssl", "CVE-2099-2007", "9=1:3.0.7-28.el9_4"), ("openssl", "CVE-2099-2008", "9=1:3.0.7-31.el9_4")])
    admin = await onboard(client)
    agent = await register_machine(client, admin, "a", os_version=RHEL9)
    await submit(client, agent, [rpm("openssl-libs", "3.0.7-26.el9_4", "openssl")])
    data = await call(client, admin, "GET", "/actions", 200)
    (action,) = data["actions"]
    assert action["target_version"] == "1:3.0.7-31.el9_4" and action["findings_cleared"] == 2  # 31 beats 28 by rpm rules


# ------------------------------------------------------------------ the daily sync


async def test_the_sync_stores_only_rows_for_cves_nvd_knows(db):
    await add_cve(db, "CVE-2099-1001", "openssl", "openssl", "9.0")  # known to NVD; the others in the fixture are not
    settings = Settings(rhel_osv_dir=str(FIXTURES / "rhel_osv"), nvd_min_year=2023, db_size_limit_mb=0, database_url="")
    assert await sync.sync_rhel(db, settings) == 1
    async with db.begin() as conn:
        rows = (await conn.execute(text("SELECT distro, source_package, cve_id, fixes FROM distro_fixes"))).all()
        job = (await conn.execute(text("SELECT status FROM sync_jobs WHERE job_type = 'rhel'"))).scalar_one()
    assert [tuple(r) for r in rows] == [("rhel", "openssl", "CVE-2099-1001", "8=1:1.1.1k-12.el8_9|9=1:3.0.7-28.el9_4")]
    assert job == "success"


async def test_the_sync_fails_clearly_without_the_downloads(db, tmp_path):
    settings = Settings(rhel_osv_dir=str(tmp_path), database_url="")
    with pytest.raises(RuntimeError, match="No AlmaLinux or Rocky"):
        await sync.sync_rhel(db, settings)
    async with db.begin() as conn:
        assert (await conn.execute(text("SELECT status FROM sync_jobs WHERE job_type = 'rhel'"))).scalar_one() == "failed"
