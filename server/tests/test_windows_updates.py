"""Windows updates (agent 0.5.0): KB and title instead of a version, Microsoft's CVE list, and what an update clears."""

import csv
import io

import pytest
from sqlalchemy import text

from tests.helpers import onboard, pkg, register_machine
from tests.test_distro_pipeline import add_cve
from tests.test_groups import call

API = "/api/v1"


def wu(kb, title=None, security=True, severity="Critical", cves=(), reboot=True):
    return {"name": kb, "available_version": kb, "security": security, "title": title or f"Cumulative Update ({kb})",
            "severity": severity, "cve_ids": list(cves), "reboot": reboot}  # fmt: skip


async def send(client, agent, updates=None, packages=None):
    body = {"packages": packages or [pkg("Some Tool", "1.0", "registry")]}
    if updates is not None:
        body["updates"] = updates
    return await client.post(f"{API}/inventory", json=body, headers=agent["h"])


async def got(client, user, agent_id):
    return await call(client, user, "GET", f"/machines/{agent_id}/updates", 200)


async def win(client, admin, name="desk-1"):
    return await register_machine(client, admin, name, os_type="windows", os_version="Windows 11 Pro 23H2")


async def test_windows_updates_are_stored_with_title_severity_cves_and_restart(client, db):
    admin = await onboard(client)
    agent = await win(client, admin)
    items = [wu("KB5037771", cves=["CVE-2024-30051", "CVE-2024-30040"]),
             wu("KB890830", "Malicious Software Removal Tool", security=False, severity=None, reboot=False)]  # fmt: skip
    assert (await send(client, agent, {"manager": "wua", "items": items})).status_code == 202
    data = await got(client, admin, agent["agent_id"])
    assert data["manager"] == "wua" and data["total"] == 2 and data["security_total"] == 1
    first, second = data["items"]
    assert first["name"] == "KB5037771" and first["security"] and first["severity"] == "Critical"
    assert first["title"].endswith("(KB5037771)") and first["reboot_required"] is True
    assert first["cve_ids"] == ["CVE-2024-30040", "CVE-2024-30051"]
    assert second["name"] == "KB890830" and second["severity"] is None and second["reboot_required"] is False
    summary = (await call(client, admin, "GET", "/machines", 200))["items"][0]["updates"]
    assert summary["manager"] == "wua" and summary["total"] == 2 and summary["security"] == 1


async def test_an_update_clears_a_finding_only_when_microsoft_lists_that_cve(client, db):
    await add_cve(db, "CVE-2099-0901", "haxx", "curl", "8.0")
    await add_cve(db, "CVE-2099-0902", "haxx", "curl", "8.0")
    admin = await onboard(client)
    agent = await win(client, admin)
    items = [wu("KB1000001", cves=["CVE-2099-0901"]), wu("KB1000002", cves=["CVE-2099-7777"]), wu("KB1000003")]
    await send(client, agent, {"manager": "wua", "items": items}, packages=[pkg("curl", "7.0", "registry")])
    by = {i["name"]: i for i in (await got(client, admin, agent["agent_id"]))["items"]}
    assert [c["cve_id"] for c in by["KB1000001"]["clears"]] == ["CVE-2099-0901"]
    assert by["KB1000001"]["related"] == 0
    assert by["KB1000002"]["clears"] == []  # lists a CVE this machine does not have open
    assert by["KB1000003"]["clears"] == []  # no CVE list: nothing is guessed from names or dates
    order = [i["name"] for i in (await got(client, admin, agent["agent_id"]))["items"]]
    assert order[0] == "KB1000001"  # the one that clears a finding comes first


async def test_a_finding_on_another_machine_is_not_cleared_by_this_machines_update(client, db):
    await add_cve(db, "CVE-2099-0911", "haxx", "curl", "8.0")
    admin = await onboard(client)
    a, b = await win(client, admin, "a"), await win(client, admin, "b")
    await send(client, a, {"manager": "wua", "items": [wu("KB1", cves=["CVE-2099-0911"])]}, packages=[pkg("Other", "1", "registry")])
    await send(client, b, {"manager": "wua", "items": []}, packages=[pkg("curl", "7.0", "registry")])
    assert (await got(client, admin, a["agent_id"]))["items"][0]["clears"] == []


async def test_a_resolved_finding_is_no_longer_listed_as_cleared(client, db):
    await add_cve(db, "CVE-2099-0921", "haxx", "curl", "8.0")
    admin = await onboard(client)
    agent = await win(client, admin)
    await send(client, agent, {"manager": "wua", "items": [wu("KB2", cves=["CVE-2099-0921"])]}, packages=[pkg("curl", "7.0", "registry")])
    assert len((await got(client, admin, agent["agent_id"]))["items"][0]["clears"]) == 1
    async with db.begin() as conn:
        await conn.execute(text("UPDATE risk_scores SET status = 'resolved'"))
    assert (await got(client, admin, agent["agent_id"]))["items"][0]["clears"] == []


async def test_a_changed_cve_list_is_stored_even_when_names_stay_the_same(client, db):
    admin = await onboard(client)
    agent = await win(client, admin)
    await send(client, agent, {"manager": "wua", "items": [wu("KB3", cves=["CVE-2024-1111"])]})
    await send(client, agent, {"manager": "wua", "items": [wu("KB3", cves=["CVE-2024-1111", "CVE-2024-2222"])]})
    assert (await got(client, admin, agent["agent_id"]))["items"][0]["cve_ids"] == ["CVE-2024-1111", "CVE-2024-2222"]


@pytest.mark.parametrize(
    "bad",
    [
        {"name": "KB1", "available_version": "KB1", "severity": "Catastrophic"},
        {"name": "KB1", "available_version": "KB1", "cve_ids": ["not-a-cve"]},
        {"name": "KB1", "available_version": "KB1", "cve_ids": ["CVE-2024-1111"] * 51},
        {"name": "KB1", "available_version": "KB1", "title": "t" * 301},
    ],
)
async def test_bad_windows_fields_are_refused(client, db, bad):
    admin = await onboard(client)
    agent = await win(client, admin)
    assert (await send(client, agent, {"manager": "wua", "items": [bad]})).status_code == 422


async def test_the_missing_updates_report_covers_windows_machines(client, db):
    await add_cve(db, "CVE-2099-0931", "haxx", "curl", "8.0")
    admin = await onboard(client)
    agent = await win(client, admin)
    await send(client, agent, {"manager": "wua", "items": [wu("KB4", title="=HYPERLINK(1) Update", cves=["CVE-2099-0931"])]},
               packages=[pkg("curl", "7.0", "registry")])  # fmt: skip
    resp = await client.get(f"{API}/reports/download?report_type=updates", headers=admin.h)
    head, *rows = list(csv.reader(io.StringIO(resp.content.decode("utf-8-sig"))))
    rec = dict(zip(head, rows[0]))
    assert rec["machine"] == "desk-1" and rec["package"] == "KB4" and rec["microsoft_severity"] == "Critical"
    assert rec["restart_needed"] == "yes" and rec["security_update"] == "yes"
    assert rec["findings_cleared"] == "1" and rec["cves_cleared"] == "CVE-2099-0931"
    assert rec["title"] == "'=HYPERLINK(1) Update"  # formula-looking text is quoted


async def test_the_download_my_data_export_includes_the_windows_fields(client, db):
    admin = await onboard(client)
    agent = await win(client, admin)
    await send(client, agent, {"manager": "wua", "items": [wu("KB5", cves=["CVE-2024-1111"])]})
    export = await call(client, admin, "GET", "/org/export", 200)
    row = export["pending_updates"][0]
    assert row["title"].endswith("(KB5)") and row["severity"] == "Critical" and row["cve_ids"] == ["CVE-2024-1111"]
    assert row["reboot_required"] is True


async def test_linux_machines_are_unaffected(client, db):
    admin = await onboard(client)
    agent = await register_machine(client, admin, os_version="Ubuntu 22.04.4 LTS")
    await send(client, agent, {"manager": "apt", "items": [{"name": "vim", "available_version": "2", "security": True}]},
               packages=[pkg("vim", "1")])  # fmt: skip
    item = (await got(client, admin, agent["agent_id"]))["items"][0]
    assert item["title"] is None and item["severity"] is None and item["cve_ids"] == [] and item["reboot_required"] is None
