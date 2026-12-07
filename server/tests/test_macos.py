"""macOS machines: Homebrew and app inventory, Software Update lists, and the end-of-support label."""

from tests.helpers import onboard, pkg, register_machine
from tests.test_groups import call

API = "/api/v1"


async def mac(client, admin):
    return await register_machine(client, admin, "macbook-1", os_type="macos", os_version="macOS 15.1")


async def test_homebrew_and_app_packages_are_stored_with_their_sources(client, db):
    admin = await onboard(client)
    agent = await mac(client, admin)
    packages = [pkg("openssl@3", "3.3.1", "brew"), pkg("firefox", "128.0", "brew"),
                pkg("Slack", "4.38.1", "app", vendor="Slack Technologies")]  # fmt: skip
    resp = await client.post(f"{API}/inventory", json={"packages": packages}, headers=agent["h"])
    assert resp.status_code == 202, resp.text
    brew = await call(client, admin, "GET", f"/software?agent_id={agent['agent_id']}&install_source=brew", 200)
    assert sorted(p["name"] for p in brew["items"]) == ["firefox", "openssl@3"]
    apps = await call(client, admin, "GET", f"/software?agent_id={agent['agent_id']}&install_source=app", 200)
    assert [p["name"] for p in apps["items"]] == ["Slack"]


async def test_an_unknown_source_is_still_refused(client, db):
    admin = await onboard(client)
    agent = await mac(client, admin)
    resp = await client.post(f"{API}/inventory", json={"packages": [pkg("x", "1", "macports")]}, headers=agent["h"])
    assert resp.status_code == 422


async def test_software_update_and_homebrew_updates_are_stored_together(client, db):
    admin = await onboard(client)
    agent = await mac(client, admin)
    items = [
        {"name": "macOS Sequoia 15.2", "available_version": "15.2", "installed_version": "15.1", "security": False,
         "repo": "softwareupdate", "title": "macOS Sequoia 15.2", "reboot": True},
        {"name": "openssl@3", "available_version": "3.3.2", "installed_version": "3.3.1", "security": False,
         "repo": "brew"},
    ]  # fmt: skip
    body = {"packages": [pkg("openssl@3", "3.3.1", "brew")],
            "updates": {"manager": "softwareupdate", "items": items, "security_known": False}}  # fmt: skip
    resp = await client.post(f"{API}/inventory", json=body, headers=agent["h"])
    assert resp.status_code == 202, resp.text
    data = await call(client, admin, "GET", f"/machines/{agent['agent_id']}/updates", 200)
    assert data["manager"] == "softwareupdate" and data["total"] == 2 and data["security_known"] is False
    assert {i["repo"] for i in data["items"]} == {"softwareupdate", "brew"}


async def test_the_machine_list_shows_the_macos_support_label(client, db):
    admin = await onboard(client)
    agent = await mac(client, admin)
    await client.post(f"{API}/inventory", json={"packages": [pkg("wget", "1.24.5", "brew")]}, headers=agent["h"])
    row = (await call(client, admin, "GET", "/machines", 200))["items"][0]
    assert row["os_type"] == "macos" and row["lifecycle"]["name"] == "macOS 15"
    assert row["lifecycle"]["status"] in ("supported", "ending_soon", "ended")
