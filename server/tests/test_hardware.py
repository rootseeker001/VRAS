"""System and hardware details: what the agent sends, what is stored, and the end-of-support check."""

import csv
import io
from datetime import date

import pytest
from sqlalchemy import text

from app.services import lifecycle
from tests.helpers import add_member, onboard, pkg, register_machine
from tests.test_groups import call

API = "/api/v1"
TODAY = date(2026, 12, 6)

SYSTEM = {
    "os_name": "Ubuntu 22.04.5 LTS",
    "os_build": "5.15.0-130-generic",
    "manufacturer": "Dell Inc.",
    "model": "Latitude 5420",
    "serial_number": "ABC1234",
    "cpu_model": "11th Gen Intel(R) Core(TM) i5-1145G7",
    "cpu_cores": 8,
    "ram_mb": 15880,
    "disks": [{"name": "/", "total_gb": 234.5, "free_gb": 120.25}, {"name": "/boot", "total_gb": 0.9, "free_gb": 0.5}],
    "mac_addresses": ["aa:bb:cc:dd:ee:01"],
    "uptime_seconds": 90061,
    "reboot_required": True,
}


async def send(client, agent, system=None, packages=None):
    body = {"packages": packages or [pkg("bash", "5.0")]}
    if system is not None:
        body["system"] = system
    return await client.post(f"{API}/inventory", json=body, headers=agent["h"])


async def hw(client, user, agent_id, expect=200):
    return await call(client, user, "GET", f"/machines/{agent_id}/hardware", expect)


# ------------------------------------------------------------------ end-of-support table (no database)


@pytest.mark.parametrize(
    "os_type, version, kwargs, name, ends, status",
    [
        ("linux", "Ubuntu 22.04.5 LTS", {}, "Ubuntu 22.04 LTS", "2027-06-01", "ending_soon"),
        ("linux", "Ubuntu 24.04.1 LTS", {}, "Ubuntu 24.04 LTS", "2029-05-31", "supported"),
        ("linux", "Ubuntu 20.04.6 LTS", {}, "Ubuntu 20.04 LTS", "2025-05-31", "ended"),
        ("linux", "Ubuntu 16.04.7 LTS", {}, "Ubuntu 16.04", None, "ended"),  # older than the table
        ("linux", "Debian GNU/Linux 12 (bookworm)", {}, "Debian 12", "2028-06-30", "supported"),
        ("linux", "Debian GNU/Linux 11 (bullseye)", {}, "Debian 11", "2026-08-31", "ended"),
        ("linux", "Debian GNU/Linux 8 (jessie)", {}, "Debian 8", None, "ended"),
        ("linux", "CentOS Linux 7 (Core)", {}, "CentOS Linux 7", "2024-06-30", "ended"),
        ("linux", "CentOS Stream 9", {}, "CentOS Stream 9", "2027-05-31", "ending_soon"),
        ("linux", "Red Hat Enterprise Linux 9.4 (Plow)", {}, "Red Hat Enterprise Linux 9", "2032-05-31", "supported"),
        ("linux", "Red Hat Enterprise Linux Server 7.9 (Maipo)", {}, "Red Hat Enterprise Linux 7", "2024-06-30", "ended"),
        ("linux", "Rocky Linux 8.10 (Green Obsidian)", {}, "Rocky Linux 8", "2029-05-31", "supported"),
        ("linux", "AlmaLinux 9.4 (Seafoam Ocelot)", {}, "AlmaLinux 9", "2032-05-31", "supported"),
        ("windows", "Windows 2019Server (10.0.17763)", {}, "Windows Server 2019", "2029-01-09", "supported"),
        ("windows", "Windows 10 (10.0.20348)", {"os_name": "Microsoft Windows Server 2022 Standard"}, "Windows Server 2022", "2031-10-14", "supported"),
        ("windows", "Windows 10 (10.0.14393)", {"os_name": "Microsoft Windows Server 2016 Datacenter"}, "Windows Server 2016", "2027-01-12", "ending_soon"),
        ("windows", "Windows 10 (10.0.19045)", {}, "Windows 10", "2025-10-14", "ended"),
        ("windows", "Windows 11 (10.0.22631)", {"os_edition": "Professional"}, "Windows 11 23H2", "2025-11-11", "ended"),
        ("windows", "Windows 11 (10.0.22631)", {"os_edition": "Enterprise"}, "Windows 11 23H2", "2026-11-10", "ended"),
        ("windows", "Windows 11 (10.0.26100)", {"os_edition": "Core"}, "Windows 11 24H2", "2026-10-13", "ended"),
        ("windows", "Windows 11 (10.0.26100)", {"os_edition": "Enterprise"}, "Windows 11 24H2", "2027-10-12", "supported"),
        ("windows", "Windows 11 (10.0.26200)", {"os_edition": "Professional"}, "Windows 11 25H2", "2027-10-12", "supported"),
        ("macos", "macOS 15.1", {}, "macOS 15", "2027-09-15", "supported"),
        ("macos", "macOS 14.7.2", {}, "macOS 14", "2026-09-14", "ended"),
        ("macos", "macOS 26.0.1", {}, "macOS 26", "2028-09-15", "supported"),
        ("macos", "macOS 12.7", {}, "macOS 12", "2024-09-16", "ended"),
        ("macos", "macOS 10.15.7", {}, "macOS 10", None, "ended"),  # Catalina and older
        ("macos", "macOS 14.1", {"os_name": "macOS 15.2"}, "macOS 15", "2027-09-15", "supported"),  # upgraded since sign-up
    ],
)  # fmt: skip
def test_support_dates(os_type, version, kwargs, name, ends, status):
    got = lifecycle.check(os_type, version, today=TODAY, **kwargs)
    assert got == {"name": name, "ends_on": date.fromisoformat(ends) if ends else None, "status": status}


def test_a_release_ending_within_six_months_is_flagged_as_ending_soon():
    got = lifecycle.check("linux", "Ubuntu 22.04.5 LTS", today=date(2027, 3, 1))
    assert got["status"] == "ending_soon"
    assert lifecycle.check("linux", "Ubuntu 22.04.5 LTS", today=date(2027, 6, 1))["status"] == "ending_soon"  # last day
    assert lifecycle.check("linux", "Ubuntu 22.04.5 LTS", today=date(2027, 6, 2))["status"] == "ended"


@pytest.mark.parametrize(
    "os_type, version, kwargs",
    [
        ("linux", "Kali GNU/Linux Rolling", {}),
        ("linux", "Arch Linux", {}),
        ("linux", "Ubuntu 25.10", {}),  # interim release: not in the table, so we stay quiet
        ("linux", "Debian GNU/Linux 99", {}),  # newer than the table
        ("linux", "", {}),
        ("windows", "Windows 11 (10.0.26100)", {"os_edition": "EnterpriseS"}),  # long-term servicing
        ("windows", "Windows 10 (10.0.19044)", {"os_edition": "IoTEnterpriseS"}),
        ("windows", "Windows 11 (10.0.99999)", {}),  # newer than the table
        ("windows", "Windows 10", {}),  # no build number
        ("macos", "macOS 99.1", {}),  # newer than the table
        ("macos", "macOS", {}),  # no version number
    ],
)
def test_unknown_systems_get_no_verdict(os_type, version, kwargs):
    assert lifecycle.check(os_type, version, today=TODAY, **kwargs) is None


# ------------------------------------------------------------------ what the agent sends


async def test_hardware_is_stored_and_shown(client, db):
    admin = await onboard(client)
    agent = await register_machine(client, admin, "laptop-1")
    assert await hw(client, admin, agent["agent_id"]) is None  # nothing reported yet
    assert (await send(client, agent, SYSTEM)).status_code == 202
    got = await hw(client, admin, agent["agent_id"])
    assert got["manufacturer"] == "Dell Inc." and got["model"] == "Latitude 5420" and got["serial_number"] == "ABC1234"
    assert (got["cpu_cores"], got["ram_mb"], got["uptime_seconds"], got["reboot_required"]) == (8, 15880, 90061, True)
    assert got["disks"][0] == {"name": "/", "total_gb": 234.5, "free_gb": 120.25}
    assert got["mac_addresses"] == ["aa:bb:cc:dd:ee:01"]


def test_the_os_shown_in_lists_prefers_what_the_machine_reports_now():
    from app.services.hardware import display_os

    assert display_os("Windows 10 (10.0.26100)", "Microsoft Windows 11 Pro") == "Windows 11 Pro"
    assert display_os("Kali GNU/Linux Rolling", None) == "Kali GNU/Linux Rolling"
    assert display_os("Windows 10 (10.0.19045)", "  ") == "Windows 10 (10.0.19045)"
    assert display_os(None, "macOS 15.1") == "macOS 15.1"
    assert display_os(None, None) is None


async def test_the_machines_list_shows_windows_11_once_the_machine_has_reported_it(client, db):
    admin = await onboard(client)
    agent = await register_machine(client, admin, "pc-1")
    before = (await call(client, admin, "GET", "/machines", 200))["items"][0]["os_version"]
    system = {**SYSTEM, "os_name": "Microsoft Windows 11 Pro", "os_build": "10.0.26100.9711"}
    assert (await send(client, agent, system)).status_code == 202
    got = (await call(client, admin, "GET", "/machines", 200))["items"][0]
    assert got["os_version"] == "Windows 11 Pro" and before != got["os_version"]


async def test_agents_before_0_3_send_no_system_block_and_nothing_breaks(client, db):
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    assert (await send(client, agent)).status_code == 202
    assert await hw(client, admin, agent["agent_id"]) is None


async def test_a_field_the_agent_could_not_read_keeps_its_last_value(client, db):
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    await send(client, agent, SYSTEM)
    await send(client, agent, {"uptime_seconds": 5, "reboot_required": False, "serial_number": None, "ram_mb": 32000})
    got = await hw(client, admin, agent["agent_id"])
    assert got["serial_number"] == "ABC1234" and got["model"] == "Latitude 5420"  # kept
    assert (got["uptime_seconds"], got["reboot_required"], got["ram_mb"]) == (5, False, 32000)  # replaced


async def test_an_empty_system_block_is_accepted(client, db):
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    assert (await send(client, agent, {})).status_code == 202


@pytest.mark.parametrize(
    "bad",
    [
        {"cpu_cores": 0}, {"cpu_cores": 100000}, {"ram_mb": -1}, {"uptime_seconds": -5},
        {"mac_addresses": ["not-a-mac"]}, {"mac_addresses": ["AA:BB:CC:DD:EE:01"]},  # must be lower case
        {"mac_addresses": ["aa:bb:cc:dd:ee:01"] * 17},
        {"disks": [{"name": "/", "total_gb": -1, "free_gb": 0}]},
        {"disks": [{"name": "/", "total_gb": 1, "free_gb": 0}] * 33},
        {"model": "x" * 121}, {"reboot_required": "maybe"},
    ],
)  # fmt: skip
async def test_nonsense_is_refused_without_losing_the_inventory(client, db, bad):
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    resp = await send(client, agent, bad)
    assert resp.status_code == 422, bad


async def test_text_from_a_machine_loses_its_control_characters(client, db):
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    await send(client, agent, {"model": "Evil\x1b[31m\nModel\t", "serial_number": "   ", "cpu_model": "\x00"})
    got = await hw(client, admin, agent["agent_id"])
    assert got["model"] == "Evil[31mModel" and got["serial_number"] is None and got["cpu_model"] is None


# ------------------------------------------------------------------ who can see it


async def test_hardware_is_private_to_the_organization_and_goes_with_it(client, db):
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    await send(client, agent, SYSTEM)
    viewer = await add_member(db, admin.org_id, "viewer", "v@example.com")
    assert (await hw(client, viewer, agent["agent_id"]))["serial_number"] == "ABC1234"
    other = await onboard(client, "Other")
    await hw(client, other, agent["agent_id"], expect=404)
    await call(client, admin, "GET", "/machines/00000000-0000-0000-0000-000000000000/hardware", 404)
    export = await call(client, admin, "GET", "/org/export", 200)
    assert export["hardware"][0]["serial_number"] == "ABC1234"
    await call(client, admin, "DELETE", f"/machines/{agent['agent_id']}", 204)
    async with db.connect() as conn:
        assert (await conn.execute(text("SELECT count(*) FROM machine_hardware"))).scalar_one() == 0


async def test_the_database_refuses_hardware_for_another_organizations_machine(client, db):
    a, b = await onboard(client, "A"), await onboard(client, "B")
    agent = await register_machine(client, a)
    with pytest.raises(Exception, match="foreign key"):
        async with db.begin() as conn:
            await conn.execute(
                text("INSERT INTO machine_hardware (agent_id, org_id) VALUES (:a, :o)"), {"a": agent["agent_id"], "o": b.org_id}
            )


# ------------------------------------------------------------------ machines list and reports


async def test_the_machine_list_says_whether_the_os_is_still_supported(client, db):
    admin = await onboard(client)
    old = await register_machine(client, admin, "old-box", os_version="CentOS Linux 7 (Core)")
    await send(client, old, None)
    modern = await register_machine(client, admin, "modern", os_type="windows", os_version="Windows 11 (10.0.26100)")
    await send(client, modern, {"os_edition": "Enterprise"}, packages=[pkg("7-Zip", "23.01", "registry")])
    rolling = await register_machine(client, admin, "kali", os_version="Kali GNU/Linux Rolling")
    await send(client, rolling, None)
    by = {m["hostname"]: m for m in (await call(client, admin, "GET", "/machines", 200))["items"]}
    assert by["old-box"]["lifecycle"]["status"] == "ended" and by["old-box"]["lifecycle"]["name"] == "CentOS Linux 7"
    assert by["modern"]["lifecycle"]["name"] == "Windows 11 24H2" and by["modern"]["lifecycle"]["ends_on"] == "2027-10-12"
    assert by["kali"]["lifecycle"] is None


async def test_the_hardware_report_downloads_as_csv(client, db):
    admin = await onboard(client)
    agent = await register_machine(client, admin, "laptop-1", os_version="Ubuntu 22.04.5 LTS")
    bare = await register_machine(client, admin, "no-data", os_version="Ubuntu 22.04.5 LTS")
    await send(client, agent, SYSTEM)
    await send(client, bare, None)
    resp = await client.get(f"{API}/reports/download?report_type=hardware", headers=admin.h)
    assert resp.status_code == 200
    head, *rows = list(csv.reader(io.StringIO(resp.content.decode("utf-8-sig"))))
    by = {dict(zip(head, r))["machine"]: dict(zip(head, r)) for r in rows}
    full, empty = by["laptop-1"], by["no-data"]
    assert full["model"] == "Latitude 5420" and full["ram_gb"] == "15.5" and full["cpu_cores"] == "8"
    assert full["disk_total_gb"] == "235.4" and full["disk_free_gb"] == "120.8"  # sums, one decimal
    assert full["uptime_days"] == "1.0" and full["reboot_required"] == "yes"
    assert full["support_release"] == "Ubuntu 22.04 LTS" and full["support_status"] in ("supported", "ending soon", "ended")
    assert empty["model"] == "" and empty["operating_system"] == "Ubuntu 22.04.5 LTS"  # old agent: falls back


async def test_a_hardware_report_can_be_saved_and_scheduled(client, db):
    admin = await onboard(client)
    made = await call(client, admin, "POST", "/saved-reports", 201,
                      json={"name": "Assets", "report_type": "hardware", "frequency": "monthly", "day_of_month": 1,
                            "recipients": ["admin@example.com"]})  # fmt: skip
    assert made["report_type"] == "hardware"
