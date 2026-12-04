"""Distro fixes, source grouping and CISA KEV, end to end through the real API and database."""

import json
from pathlib import Path

import httpx
from sqlalchemy import text

from app.config import Settings
from app.services import sync
from app.services.feeds import kev
from app.services.feeds.distrofixes import FixRow, replace_distro_fixes
from app.services.pipeline import rescore_all
from tests.helpers import onboard, pkg, register_machine, seed_threat_data, submit

FIXTURES = Path(__file__).parent / "fixtures"


async def add_cve(db, cve_id, vendor, product, end_excluding, cvss=9.8):
    """A CVE that affects every <product> version below end_excluding."""
    async with db.begin() as conn:
        await conn.execute(
            text("INSERT INTO cves (cve_id, description, cvss_v3_score, severity) VALUES (:c, :d, :s, 'CRITICAL')"),
            {"c": cve_id, "d": f"Test flaw in {product}", "s": cvss},
        )
        await conn.execute(
            text(
                """INSERT INTO cpe_matches (cve_id, cpe23uri, version_end_excluding, cpe_part, cpe_vendor, cpe_product)
                   VALUES (:c, :u, :e, 'a', :v, :p)"""
            ),
            {"c": cve_id, "u": f"cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*:*", "e": end_excluding, "v": vendor, "p": product},
        )


async def add_fixes(db, distro, rows):
    async with db.begin() as conn:
        await replace_distro_fixes(conn, distro, [FixRow(distro, s, c, f) for s, c, f in rows])


async def risks(client, admin, **params):
    return (await client.get("/api/v1/risks", params=params, headers=admin.h)).json()


# ------------------------------------------------------------------ grouping


async def test_twelve_sibling_packages_produce_one_finding_not_twelve(client, db):
    await add_cve(db, "CVE-2099-0001", "ffmpeg", "ffmpeg", "9.0")
    admin = await onboard(client)
    agent = await register_machine(client, admin, os_version="Kali GNU/Linux Rolling")
    libs = ["libavcodec62", "libavformat62", "libavutil60", "libavfilter11", "libswscale9", "libswresample6"]
    await submit(client, agent, [pkg(n, "7:8.1.2-2+b3", source_package="ffmpeg") for n in libs])

    data = await risks(client, admin)
    assert data["total"] == 1
    item = data["items"][0]
    assert item["cve_id"] == "CVE-2099-0001"
    assert item["package_name"] == "ffmpeg"  # shown by the project NVD talks about, not one arbitrary library


async def test_search_finds_a_finding_by_its_source_package(client, db):
    await add_cve(db, "CVE-2099-0001", "ffmpeg", "ffmpeg", "9.0")
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    await submit(client, agent, [pkg("libavcodec62", "7:8.1.2-2", source_package="ffmpeg")])
    assert (await risks(client, admin, search="ffmpeg"))["total"] == 1
    assert (await risks(client, admin, search="nothing-like-this"))["total"] == 0


async def test_each_installed_version_of_a_source_still_gets_its_own_finding(client, db):
    await add_cve(db, "CVE-2099-0001", "ffmpeg", "ffmpeg", "10.0")
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    await submit(client, agent, [pkg("libavcodec62", "7:8.1.2-2", source_package="ffmpeg"),
                                 pkg("libavcodec63", "7:9.0.2-3", source_package="ffmpeg")])  # fmt: skip
    assert (await risks(client, admin))["total"] == 2


async def test_a_binary_with_its_own_version_is_matched_on_the_source_version(client, db):
    """samba's python3-samba is versioned 2:1.4.15+samba4.25.1; the CVE is about samba 4.25.1."""
    await add_cve(db, "CVE-2099-0003", "samba", "samba", "4.17.10")
    admin = await onboard(client)
    agent = await register_machine(client, admin, os_version="Kali GNU/Linux Rolling")
    bad = pkg("python3-samba", "2:1.4.15+samba4.25.1+dfsg-1", source_package="samba")
    # an agent that does not report the source version is matched on the binary's (misleading) version
    await submit(client, agent, [bad])
    assert (await risks(client, admin))["total"] == 1

    await submit(client, agent, [{**bad, "source_version": "2:4.25.1+dfsg-1"}])
    assert (await risks(client, admin))["total"] == 0


async def test_the_source_version_is_what_the_dashboard_shows(client, db):
    await add_cve(db, "CVE-2099-0004", "samba", "samba", "9.0")
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    await submit(client, agent, [pkg("python3-samba", "2:1.4.15+samba4.25.1", source_package="samba",
                                     source_version="2:4.25.1+dfsg-1")])  # fmt: skip
    item = (await risks(client, admin))["items"][0]
    assert (item["package_name"], item["package_version"]) == ("samba", "2:4.25.1+dfsg-1")


async def test_the_distro_fix_is_compared_with_the_source_version(client, db):
    await add_cve(db, "CVE-2099-0005", "samba", "samba", "9.0")
    await add_fixes(db, "debian", [("samba", "CVE-2099-0005", "trixie=2:4.22.0+dfsg-1")])
    admin = await onboard(client)
    agent = await register_machine(client, admin, os_version="Debian GNU/Linux 13 (trixie)")
    await submit(client, agent, [pkg("python3-samba", "2:1.4.15+samba4.25.1", source_package="samba",
                                     source_version="2:4.25.1+dfsg-1")])  # fmt: skip
    assert (await risks(client, admin))["total"] == 0  # 4.25.1 is newer than the 4.22.0 fix


# ------------------------------------------------------------------ distro suppression


async def test_findings_the_distro_already_patched_are_dropped(client, db):
    for cve in ("CVE-2099-000A", "CVE-2099-000B", "CVE-2099-000C", "CVE-2099-000D"):
        await add_cve(db, cve, "haxx", "curl", "8.0")
    await add_fixes(db, "ubuntu", [
        ("curl", "CVE-2099-000A", "22.04=7.81.0-1ubuntu1.16|24.04=8.5.0-2ubuntu10.1"),  # fixed below what is installed
        ("curl", "CVE-2099-000B", "22.04=7.81.0-1ubuntu1.99"),  # fix is newer than installed: still vulnerable
        ("curl", "CVE-2099-000D", "20.04=1.0-1"),  # only another release has data: say nothing about 22.04
    ])  # fmt: skip
    admin = await onboard(client)
    agent = await register_machine(client, admin, os_version="Ubuntu 22.04.4 LTS")
    await submit(client, agent, [pkg("curl", "7.81.0-1ubuntu1.18")])

    ids = sorted(i["cve_id"] for i in (await risks(client, admin))["items"])
    assert ids == ["CVE-2099-000B", "CVE-2099-000C", "CVE-2099-000D"]  # A (patched) is gone


async def test_a_never_affected_release_drops_the_finding(client, db):
    await add_cve(db, "CVE-2099-0002", "haxx", "curl", "8.0")
    await add_fixes(db, "debian", [("curl", "CVE-2099-0002", "bookworm=0|sid=0")])
    admin = await onboard(client)
    kali = await register_machine(client, admin, hostname="kali", os_version="Kali GNU/Linux Rolling")
    await submit(client, kali, [pkg("curl", "7.88.1-10")])
    assert (await risks(client, admin))["total"] == 0


async def test_unsupported_distros_keep_every_finding(client, db):
    await add_cve(db, "CVE-2099-0003", "haxx", "curl", "8.0")
    await add_fixes(db, "ubuntu", [("curl", "CVE-2099-0003", "22.04=1.0-1")])
    admin = await onboard(client)
    agent = await register_machine(client, admin, os_version="Linux Mint 21")
    await submit(client, agent, [pkg("curl", "7.81.0-1ubuntu1.18")])
    assert (await risks(client, admin))["total"] == 1


async def test_fix_data_loaded_later_removes_findings_on_the_next_rescore(client, db):
    await add_cve(db, "CVE-2099-0004", "haxx", "curl", "8.0")
    admin = await onboard(client)
    agent = await register_machine(client, admin, os_version="Ubuntu 22.04")
    await submit(client, agent, [pkg("curl", "7.81.0-1ubuntu1.18")])
    assert (await risks(client, admin))["total"] == 1

    await add_fixes(db, "ubuntu", [("curl", "CVE-2099-0004", "22.04=7.81.0-1ubuntu1.16")])
    assert await rescore_all(db) == 1
    assert (await risks(client, admin))["total"] == 0


async def test_replacing_a_distros_data_removes_withdrawn_fixes(client, db):
    await add_cve(db, "CVE-2099-0005", "haxx", "curl", "8.0")
    await add_fixes(db, "ubuntu", [("curl", "CVE-2099-0005", "22.04=1.0-1")])
    await add_fixes(db, "ubuntu", [])  # a later sync no longer lists it
    async with db.begin() as conn:
        assert (await conn.execute(text("SELECT count(*) FROM distro_fixes"))).scalar_one() == 0


async def test_fixes_for_packages_nvd_never_names_are_not_stored(db):
    await add_cve(db, "CVE-2099-0008", "haxx", "curl", "8.0")
    async with db.begin() as conn:
        stored = await replace_distro_fixes(conn, "ubuntu", [
            FixRow("ubuntu", "curl", "CVE-2099-0008", "22.04=1-1"),
            FixRow("ubuntu", "linux-aws-5.4", "CVE-2099-0008", "22.04=1-1"),  # no NVD product by that name
            FixRow("ubuntu", "curl", "CVE-2099-0009", "22.04=1-1"),  # CVE unknown to NVD data
        ])  # fmt: skip
    assert stored == 1


async def test_only_cves_we_track_are_stored(db):
    await add_cve(db, "CVE-2099-0006", "haxx", "curl", "8.0")
    async with db.begin() as conn:
        stored = await replace_distro_fixes(conn, "debian", [
            FixRow("debian", "curl", "CVE-2099-0006", "sid=1-1"),
            FixRow("debian", "curl", "CVE-1999-9999", "sid=1-1"),  # not in our cves table
        ])  # fmt: skip
    assert stored == 1


# ------------------------------------------------------------------ CISA KEV


async def test_kev_marks_exploited_cves_and_raises_their_score(client, db):
    await seed_threat_data(db, with_exploits=False)  # vim CVE-2019-0001 (CVSS v2 5.0): no exploit yet
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    await submit(client, agent, [pkg("vim", "8.0-1")])
    before = (await risks(client, admin))["items"][0]
    assert before["has_exploit"] is False

    entries = kev.parse_kev({"vulnerabilities": [{"cveID": "CVE-2019-0001"}, {"cveID": "CVE-2030-0001"}]})
    async with db.begin() as conn:
        assert await kev.store_kev(conn, entries) == 1  # only the CVE we track is stored
    await rescore_all(db)
    after = (await risks(client, admin))["items"][0]
    assert after["has_exploit"] is True
    assert round(after["final_score"] - before["final_score"], 2) == 10.0  # the exploit bonus


async def test_kev_sync_replaces_the_previous_catalog(db):
    await seed_threat_data(db)

    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=json.loads((FIXTURES / "kev_sample.json").read_text()))

    settings = Settings(kev_urls="https://example.test/kev.json", database_url="")
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        assert await sync.sync_kev(db, settings, client) == 1  # Log4Shell is the one fixture CVE in the catalog
        assert await sync.sync_kev(db, settings, client) == 1  # running again does not duplicate
    async with db.begin() as conn:
        assert (await conn.execute(text("SELECT count(*) FROM exploit_references WHERE source='cisa_kev'"))).scalar_one() == 1
        job = (await conn.execute(text("SELECT status, records_synced FROM sync_jobs WHERE job_type='kev' ORDER BY started_at DESC LIMIT 1"))).one()
    assert tuple(job) == ("success", 1)


async def test_kev_download_falls_back_to_the_second_source():
    calls = []

    async def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        if "primary" in str(request.url):
            return httpx.Response(503)
        return httpx.Response(200, json={"vulnerabilities": [{"cveID": "CVE-2024-1234"}]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        doc = await kev.download(client, ["https://primary.test/k.json", "https://mirror.test/k.json"])
    assert doc["vulnerabilities"][0]["cveID"] == "CVE-2024-1234" and len(calls) == 2


# ------------------------------------------------------------------ the feed jobs


async def test_debian_and_ubuntu_syncs_store_fixes_and_log_jobs(db):
    await add_cve(db, "CVE-2099-0007", "haxx", "curl", "8.0")
    await add_cve(db, "CVE-2024-2398", "haxx", "curl", "8.7.0")
    tracker = {"curl": {"CVE-2099-0007": {"releases": {"bookworm": {"status": "resolved", "fixed_version": "7.88.1-10+deb12u5"}}}}}

    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=tracker)

    settings = Settings(ubuntu_osv_dir=str(FIXTURES / "ubuntu_osv"), nvd_min_year=2023, db_size_limit_mb=0, database_url="")
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        assert await sync.sync_debian(db, settings, client) == 1
    assert await sync.sync_ubuntu(db, settings) == 1
    async with db.begin() as conn:
        rows = (await conn.execute(text("SELECT distro, source_package, cve_id FROM distro_fixes ORDER BY distro"))).all()
        jobs = sorted(r.job_type for r in await conn.execute(text("SELECT job_type FROM sync_jobs WHERE status='success'")))
    assert [tuple(r) for r in rows] == [("debian", "curl", "CVE-2099-0007"), ("ubuntu", "curl", "CVE-2024-2398")]
    assert jobs == ["debian", "ubuntu"]


async def test_ubuntu_sync_fails_clearly_when_the_checkout_is_empty(db, tmp_path):
    settings = Settings(ubuntu_osv_dir=str(tmp_path), database_url="")
    try:
        await sync.sync_ubuntu(db, settings)
    except FileNotFoundError as exc:
        assert "ubuntu-security-notices" in str(exc)
    else:
        raise AssertionError("expected a FileNotFoundError")
    async with db.begin() as conn:
        status = (await conn.execute(text("SELECT status FROM sync_jobs WHERE job_type='ubuntu'"))).scalar_one()
    assert status == "failed"
