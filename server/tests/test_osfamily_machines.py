"""OS families, the OS filter on /risks, and naming machines (hostnames are not unique)."""

import pytest

from app.services.osfamily import families
from tests.helpers import add_member, onboard, pkg, register_machine, submit
from tests.test_distro_pipeline import add_cve

API = "/api/v1"


@pytest.mark.parametrize(
    ("os_type", "os_version", "expected"),
    [
        ("windows", "Windows 11 Pro 23H2", ["windows"]),
        ("linux", "Kali GNU/Linux Rolling", ["linux", "debian_based", "kali"]),
        ("linux", "Ubuntu 22.04.4 LTS", ["linux", "debian_based", "ubuntu"]),
        ("linux", "Debian GNU/Linux 12 (bookworm)", ["linux", "debian_based", "debian"]),
        ("linux", "Rocky Linux 9.3 (Blue Onyx)", ["linux", "redhat"]),
        ("linux", "Red Hat Enterprise Linux 9.2", ["linux", "redhat"]),
        ("linux", None, ["linux"]),
        ("macos", "14.2", ["macos"]),
        (None, None, []),
    ],
)
def test_families(os_type, os_version, expected):
    assert families(os_type, os_version) == expected


async def test_machines_list_reports_os_families_and_display_name(client):
    admin = await onboard(client)
    await register_machine(client, admin, "kali", os_version="Kali GNU/Linux Rolling")
    item = (await client.get(f"{API}/machines", headers=admin.h)).json()["items"][0]
    assert item["os_families"] == ["linux", "debian_based", "kali"]
    assert item["display_name"] is None


async def test_risks_can_be_filtered_by_os_family(client, db):
    await add_cve(db, "CVE-2099-0101", "haxx", "curl", "9.0")
    admin = await onboard(client)
    kali = await register_machine(client, admin, "kali", os_version="Kali GNU/Linux Rolling")
    win = await register_machine(client, admin, "desk-1", os_type="windows", os_version="Windows 11")
    await submit(client, kali, [pkg("curl", "7.0.0")])
    await submit(client, win, [pkg("curl", "7.0.0", source="manual")])

    async def hosts(**params):
        data = (await client.get(f"{API}/risks", params=params, headers=admin.h)).json()
        return sorted({i["hostname"] for i in data["items"]})

    assert await hosts() == ["desk-1", "kali"]
    assert await hosts(os="debian_based") == ["kali"]
    assert await hosts(os="kali") == ["kali"]
    assert await hosts(os="windows") == ["desk-1"]
    assert await hosts(os="linux") == ["kali"]
    assert await hosts(os="redhat") == []  # no such machine: empty, not an error
    bad = await client.get(f"{API}/risks", params={"os": "beos"}, headers=admin.h)
    assert bad.status_code == 422


async def test_an_admin_can_name_and_unname_a_machine(client):
    admin = await onboard(client)
    a = await register_machine(client, admin, "kali")
    b = await register_machine(client, admin, "kali")
    renamed = await client.patch(f"{API}/machines/{a['agent_id']}", json={"display_name": "  Lab VM 1 "}, headers=admin.h)
    assert renamed.status_code == 200
    assert renamed.json()["display_name"] == "Lab VM 1" and renamed.json()["hostname"] == "kali"
    items = (await client.get(f"{API}/machines", headers=admin.h)).json()["items"]
    assert {m["agent_id"]: m["display_name"] for m in items} == {a["agent_id"]: "Lab VM 1", b["agent_id"]: None}

    cleared = await client.patch(f"{API}/machines/{a['agent_id']}", json={"display_name": ""}, headers=admin.h)
    assert cleared.json()["display_name"] is None
    too_long = await client.patch(f"{API}/machines/{a['agent_id']}", json={"display_name": "x" * 61}, headers=admin.h)
    assert too_long.status_code == 422


async def test_the_display_name_is_what_findings_show(client, db):
    await add_cve(db, "CVE-2099-0102", "haxx", "curl", "9.0")
    admin = await onboard(client)
    agent = await register_machine(client, admin, "kali")
    await submit(client, agent, [pkg("curl", "7.0.0")])
    await client.patch(f"{API}/machines/{agent['agent_id']}", json={"display_name": "Nadia's lab"}, headers=admin.h)
    item = (await client.get(f"{API}/risks", headers=admin.h)).json()["items"][0]
    assert item["hostname"] == "Nadia's lab"


async def test_only_admins_can_rename_and_other_orgs_cannot(client, db):
    admin = await onboard(client)
    analyst = await add_member(db, admin.org_id, "analyst")
    agent = await register_machine(client, admin, "kali")
    url = f"{API}/machines/{agent['agent_id']}"
    assert (await client.patch(url, json={"display_name": "x"}, headers=analyst.h)).status_code == 403
    assert (await client.patch(url, json={"display_name": "x"})).status_code in (401, 403)
    other = await onboard(client, "Other Inc")
    assert (await client.patch(url, json={"display_name": "mine"}, headers=other.h)).status_code == 404
