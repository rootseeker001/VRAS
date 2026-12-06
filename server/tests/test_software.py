"""Software inventory: what is installed where, across the organization."""

from app.routers import software
from tests.helpers import add_member, onboard, pkg, register_machine, submit
from tests.test_distro_pipeline import add_cve

API = "/api/v1"


async def get(client, user, path, **params):
    resp = await client.get(f"{API}{path}", params=params, headers=user.h)
    assert resp.status_code == 200, resp.text
    return resp.json()


async def fleet(client):
    """web-01 and web-02 (Ubuntu), win-01 (Windows)."""
    admin = await onboard(client)
    web1 = await register_machine(client, admin, "web-01", os_version="Ubuntu 22.04")
    web2 = await register_machine(client, admin, "web-02", os_version="Ubuntu 22.04")
    win = await register_machine(client, admin, "win-01", os_type="windows", os_version="Windows 11")
    await submit(client, web1, [pkg("openssl", "3.0.2-0ubuntu1", vendor="Ubuntu"), pkg("curl", "7.81.0"), pkg("requests", "2.31.0", source="pip")])
    await submit(client, web2, [pkg("openssl", "3.0.2-0ubuntu1"), pkg("curl", "8.5.0")])
    await submit(client, win, [pkg("OpenSSL Toolkit", "3.0.2", source="registry"), pkg("7-Zip", "23.01", source="registry")])
    return admin, web1, web2, win


def names(data):
    return [(i["name"], i["version"], i["machine_count"]) for i in data["items"]]


async def test_programs_are_grouped_by_name_version_and_source_with_machine_counts(client):
    admin, *_ = await fleet(client)
    data = await get(client, admin, "/software")
    assert data["total"] == 6
    first = data["items"][0]
    assert (first["name"], first["version"], first["machine_count"]) == ("openssl", "3.0.2-0ubuntu1", 2)  # most machines first
    assert ("curl", "7.81.0", 1) in names(data) and ("curl", "8.5.0", 1) in names(data)  # two versions, two rows
    assert first["vendor"] == "Ubuntu" and first["open_findings"] == 0 and first["worst_severity"] is None


async def test_search_matches_every_word_against_name_version_or_vendor(client):
    admin, *_ = await fleet(client)
    assert {n for n, *_ in names(await get(client, admin, "/software", search="openssl"))} == {"openssl", "OpenSSL Toolkit"}
    where = names(await get(client, admin, "/software", search="openssl 3.0.2"))
    assert ("openssl", "3.0.2-0ubuntu1", 2) in where and ("OpenSSL Toolkit", "3.0.2", 1) in where
    assert names(await get(client, admin, "/software", search="curl 8.5")) == [("curl", "8.5.0", 1)]
    assert (await get(client, admin, "/software", search="ubuntu"))["total"] == 1  # vendor
    assert (await get(client, admin, "/software", search="nothing here"))["total"] == 0


async def test_search_treats_percent_and_underscore_literally(client):
    admin, *_ = await fleet(client)
    assert (await get(client, admin, "/software", search="%"))["total"] == 0
    assert (await get(client, admin, "/software", search="_"))["total"] == 0


async def test_filters_by_os_family_install_source_and_machine(client):
    admin, web1, web2, win = await fleet(client)
    assert {n for n, *_ in names(await get(client, admin, "/software", os="windows"))} == {"OpenSSL Toolkit", "7-Zip"}
    assert (await get(client, admin, "/software", os="ubuntu"))["total"] == 4
    assert (await get(client, admin, "/software", os="macos"))["total"] == 0  # a family nobody has
    assert names(await get(client, admin, "/software", install_source="pip")) == [("requests", "2.31.0", 1)]
    machines = (await get(client, admin, "/machines"))["items"]
    web2_id = next(m["agent_id"] for m in machines if m["hostname"] == "web-02")
    assert {n for n, *_ in names(await get(client, admin, "/software", agent_id=web2_id))} == {"openssl", "curl"}


async def test_pagination(client):
    admin, *_ = await fleet(client)
    page1 = await get(client, admin, "/software", page_size=10)
    assert page1["total"] == 6 and len(page1["items"]) == 6
    resp = await client.get(f"{API}/software", params={"page_size": 5}, headers=admin.h)
    assert resp.status_code == 422  # below the allowed minimum, like the Risks list
    empty = await get(client, admin, "/software", page=2, page_size=10)
    assert empty["items"] == [] and empty["total"] == 6


async def test_open_findings_and_worst_severity_come_from_the_findings_on_that_program(client, db):
    await add_cve(db, "CVE-2099-0501", "curl", "curl", "8.0.0")
    admin, *_ = await fleet(client)
    data = await get(client, admin, "/software", search="curl")
    old = next(i for i in data["items"] if i["version"] == "7.81.0")
    new = next(i for i in data["items"] if i["version"] == "8.5.0")
    assert (old["open_findings"], old["worst_severity"]) == (1, "HIGH")
    assert (new["open_findings"], new["worst_severity"]) == (0, None)


async def test_machines_listing_for_one_exact_program_version(client, db):
    await add_cve(db, "CVE-2099-0502", "curl", "curl", "8.0.0")
    admin, *_ = await fleet(client)
    both = await get(client, admin, "/software/machines", name="openssl", version="3.0.2-0ubuntu1", install_source="dpkg")
    assert [m["hostname"] for m in both["machines"]] == ["web-01", "web-02"]
    one = await get(client, admin, "/software/machines", name="curl", version="7.81.0", install_source="dpkg")
    assert [(m["hostname"], m["open_findings"]) for m in one["machines"]] == [("web-01", 1)]
    other_version = await get(client, admin, "/software/machines", name="openssl", version="1.0", install_source="dpkg")
    assert other_version["machines"] == []


async def test_export_has_one_row_per_machine_and_program_with_the_same_filters(client):
    admin, *_ = await fleet(client)
    data = await get(client, admin, "/software/export", search="openssl")
    assert data["truncated"] is False
    assert sorted((r["hostname"], r["name"]) for r in data["items"]) == [
        ("web-01", "openssl"), ("web-02", "openssl"), ("win-01", "OpenSSL Toolkit")]  # fmt: skip
    assert (await get(client, admin, "/software/export", os="windows"))["items"][0]["os_type"] == "windows"
    assert (await get(client, admin, "/software/export", os="macos"))["items"] == []


async def test_export_says_when_it_was_cut_short(client, monkeypatch):
    monkeypatch.setattr(software, "EXPORT_LIMIT", 3)
    admin, *_ = await fleet(client)
    data = await get(client, admin, "/software/export")
    assert len(data["items"]) == 3 and data["truncated"] is True


async def test_a_machine_keeps_only_its_current_software(client):
    admin, web1, *_ = await fleet(client)
    await submit(client, web1, [pkg("openssl", "3.0.13-0ubuntu1")])  # upgraded, everything else removed
    data = await get(client, admin, "/software", search="openssl")
    assert ("openssl", "3.0.13-0ubuntu1", 1) in names(data) and ("openssl", "3.0.2-0ubuntu1", 1) in names(data)
    assert (await get(client, admin, "/software", search="requests"))["total"] == 0


async def test_organizations_only_see_their_own_software_and_viewers_can_read(client, db):
    admin, *_ = await fleet(client)
    other = await onboard(client, "Other")
    assert (await get(client, other, "/software"))["total"] == 0
    assert (await get(client, other, "/software/export"))["items"] == []
    mine = await get(client, admin, "/software/machines", name="openssl", version="3.0.2-0ubuntu1", install_source="dpkg")
    assert len(mine["machines"]) == 2
    assert (await get(client, other, "/software/machines", name="openssl", version="3.0.2-0ubuntu1", install_source="dpkg"))["machines"] == []
    viewer = await add_member(db, admin.org_id, "viewer", "v@example.com")
    assert (await get(client, viewer, "/software"))["total"] == 6


async def test_login_is_required_and_bad_filters_are_rejected(client):
    assert (await client.get(f"{API}/software")).status_code in (401, 403)
    admin = await onboard(client)
    for params in ({"os": "beos"}, {"install_source": "snap"}, {"agent_id": "nope"}):
        assert (await client.get(f"{API}/software", params=params, headers=admin.h)).status_code == 422
