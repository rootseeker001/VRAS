"""Update now for Macs (roadmap item 19, second half): Homebrew upgrades and Apple Software Update installs."""

import base64
import json

from tests.helpers import onboard, pkg, register_machine
from tests.test_groups import call
from tests.test_jobs import API, ask_kind, linux_machine, public_key, windows_machine
from tests.test_maintenance import sql
from tests.test_scripts import BASH, approved, level4, run
from tests.test_software import add_item, deploy, level3

SAFARI = "Safari18.2SequoiaAuto-18.2"
MACOS = "macOS Sequoia 15.2-24C101"
ITEMS = [
    {"name": MACOS, "available_version": "15.2", "installed_version": "15.1", "security": False, "repo": "softwareupdate",
     "title": "macOS Sequoia 15.2", "reboot": True},
    {"name": SAFARI, "available_version": "18.2", "security": False, "repo": "softwareupdate", "title": "Safari", "reboot": False},
    {"name": "wget", "available_version": "1.24.5", "installed_version": "1.24.4", "security": False, "repo": "brew"},
    {"name": "openssl@3", "available_version": "3.3.2", "installed_version": "3.3.1", "security": False, "repo": "brew"},
]  # fmt: skip


async def mac_machine(client, db, admin, name="macbook-1", level=5, enabled=True, reboot=False):
    agent = await register_machine(client, admin, name, os_type="macos", os_version="macOS 15.1")
    body = {
        "packages": [pkg("wget", "1.24.4", "brew")],
        "updates": {"manager": "softwareupdate", "items": ITEMS, "security_known": False},
        "jobs_enabled": enabled,
        "reboot_enabled": reboot,
    }  # fmt: skip
    r = await client.post(f"{API}/inventory", json=body, headers=agent["h"])
    assert r.status_code == 202, r.text
    await sql(db, "UPDATE agents SET job_level = :l WHERE id = CAST(:a AS uuid)", l=level, a=agent["agent_id"])
    return agent


async def test_a_mac_can_be_asked_to_upgrade_homebrew_packages_and_the_name_is_signed(client, db):
    admin = await onboard(client)
    mac = await mac_machine(client, db, admin)
    job = await ask_kind(client, admin, mac, "brew_upgrade", ["wget", "openssl@3"])
    assert job["kind"] == "brew_upgrade" and job["packages"] == ["wget", "openssl@3"]
    await call(client, admin, "POST", f"/jobs/{job['id']}/approve", 200)
    r = await client.post(f"{API}/agents/jobs/claim", json={"enabled": True, "job_level": 5}, headers=mac["h"])
    handed = r.json()["job"]
    (await public_key(client, mac)).verify(base64.b64decode(handed["signature"]), handed["payload"].encode())
    body = json.loads(handed["payload"])
    assert body["kind"] == "brew_upgrade" and body["params"] == {"dry_run": False, "packages": ["wget", "openssl@3"]}


async def test_apple_updates_are_named_by_their_labels_which_may_contain_spaces(client, db):
    admin = await onboard(client)
    mac = await mac_machine(client, db, admin)
    job = await ask_kind(client, admin, mac, "install_apple_updates", [SAFARI, MACOS], dry_run=True)
    assert job["kind"] == "install_apple_updates" and job["packages"] == [SAFARI, MACOS] and job["dry_run"] is True


async def test_each_kind_may_only_name_its_own_kind_of_waiting_item(client, db):
    admin = await onboard(client)
    mac = await mac_machine(client, db, admin)
    assert (await ask_kind(client, admin, mac, "brew_upgrade", ["jq"], expect=422))["code"] == "PACKAGE_NOT_PENDING"  # nothing waits for it
    assert (await ask_kind(client, admin, mac, "install_apple_updates", ["wget"], expect=422))["code"] == "PACKAGE_NOT_PENDING"  # a brew package is not an Apple update
    assert (await ask_kind(client, admin, mac, "brew_upgrade", [SAFARI], expect=422))["code"] in ("PACKAGE_NOT_PENDING", "VALIDATION_ERROR")  # nor is a label a brew name
    assert (await ask_kind(client, admin, mac, "install_apple_updates", ["Safari;reboot"], expect=422))["code"] == "VALIDATION_ERROR"
    assert (await ask_kind(client, admin, mac, "brew_upgrade", ["--force"], expect=422))["code"] == "VALIDATION_ERROR"


async def test_a_mac_refuses_the_other_oss_kinds_and_other_oss_refuse_mac_kinds(client, db):
    admin = await onboard(client)
    mac = await mac_machine(client, db, admin)
    lin = await linux_machine(client, admin)
    win = await windows_machine(client, admin)
    for kind, names in (("upgrade_packages", ["wget"]), ("install_windows_updates", ["KB5037771"]), ("winget_upgrade", ["Mozilla.Firefox"])):
        assert (await ask_kind(client, admin, mac, kind, names, expect=409))["code"] == "JOBS_WRONG_KIND"
    for machine in (lin, win):
        assert (await ask_kind(client, admin, machine, "brew_upgrade", ["wget"], expect=409))["code"] == "JOBS_WRONG_KIND"
        assert (await ask_kind(client, admin, machine, "install_apple_updates", [SAFARI], expect=409))["code"] == "JOBS_WRONG_KIND"


async def test_installing_software_and_scripts_are_not_available_for_macs_yet(client, db):
    admin = await onboard(client)
    mac = await mac_machine(client, db, admin)
    item = await add_item(client, admin)
    await level3(db, mac)
    skipped = (await deploy(client, admin, item, agent_ids=[mac["agent_id"]]))["skipped"]
    assert skipped[0]["code"] == "NO_PACKAGE_FOR_MACHINE"
    await level4(db, mac)
    script = await approved(client, admin, **BASH)
    out = await run(client, admin, script, agent_ids=[mac["agent_id"]])
    assert out["created"] == [] and out["skipped"][0]["code"] == "WRONG_SHELL"


async def test_an_agent_older_than_0_12_cannot_be_asked(client, db):
    admin = await onboard(client)
    mac = await mac_machine(client, db, admin, level=4)
    got = await ask_kind(client, admin, mac, "brew_upgrade", ["wget"], expect=409)
    assert got["code"] == "AGENT_TOO_OLD" and "0.12.0" in got["detail"]


async def test_the_owner_must_have_switched_update_now_on(client, db):
    admin = await onboard(client)
    mac = await mac_machine(client, db, admin, enabled=False)
    got = await ask_kind(client, admin, mac, "brew_upgrade", ["wget"], expect=409)
    assert got["code"] == "JOBS_NOT_ENABLED" and "/usr/local/bin/vras-agent allow-jobs" in got["detail"]


async def test_a_restart_needs_the_owners_opt_in_and_a_preview_never_restarts(client, db):
    admin = await onboard(client)
    mac = await mac_machine(client, db, admin)
    body = {"agent_id": mac["agent_id"], "kind": "install_apple_updates", "packages": [MACOS], "dry_run": False, "reboot": "if_needed"}
    got = await call(client, admin, "POST", "/jobs", 409, json=body)
    assert got["code"] == "REBOOT_NOT_ENABLED" and "allow-reboot" in got["detail"]
    job = await call(client, admin, "POST", "/jobs", 201, json={**body, "dry_run": True})
    assert job["reboot"] == "never"
    allowed = await mac_machine(client, db, admin, name="macbook-2", reboot=True)
    ok = await call(client, admin, "POST", "/jobs", 201, json={**body, "agent_id": allowed["agent_id"]})
    assert ok["reboot"] == "if_needed"


async def test_a_mac_shows_up_in_the_job_list_with_its_kind(client, db):
    admin = await onboard(client)
    mac = await mac_machine(client, db, admin)
    job = await ask_kind(client, admin, mac, "brew_upgrade", ["wget"])
    listed = await call(client, admin, "GET", "/jobs", 200)
    assert [(j["id"], j["kind"]) for j in listed["items"]] == [(job["id"], "brew_upgrade")]
