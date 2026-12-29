"""Update-now jobs: who may ask, who may approve, what gets signed, and what the agent can and cannot do with it."""

import asyncio
import base64
import json

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import text

from app.config import get_settings
from tests.helpers import add_member, onboard, pkg, register_machine
from tests.test_groups import call

API = "/api/v1"


async def linux_machine(client, admin, name="web-01", enabled=True, updates=("openssl", "curl")):
    agent = await register_machine(client, admin, name, os_version="Ubuntu 22.04")
    body = {
        "packages": [pkg("openssl", "3.0.2"), pkg("curl", "7.81.0")],
        "updates": {"manager": "apt", "items": [
            {"name": n, "installed_version": "1.0", "available_version": "2.0", "security": True} for n in updates
        ]},
    }  # fmt: skip
    if enabled is not None:
        body["jobs_enabled"] = enabled
    r = await client.post(f"{API}/inventory", json=body, headers=agent["h"])
    assert r.status_code == 202, r.text
    return agent


async def ask(client, user, agent, packages=("openssl",), dry_run=False, expect=201):
    return await call(client, user, "POST", "/jobs", expect,
                      json={"agent_id": agent["agent_id"], "packages": list(packages), "dry_run": dry_run})  # fmt: skip


async def claim(client, agent, enabled=True):
    r = await client.post(f"{API}/agents/jobs/claim", json={"enabled": enabled}, headers=agent["h"])
    assert r.status_code == 200, r.text
    return r.json()["job"]


async def public_key(client, agent):
    r = await client.get(f"{API}/agents/jobs/key", headers=agent["h"])
    assert r.status_code == 200, r.text
    return Ed25519PublicKey.from_public_bytes(base64.b64decode(r.json()["public_key"]))


async def approved_job(client, db, admin, agent, packages=("openssl",)):
    job = await ask(client, admin, agent, packages)
    return await call(client, admin, "POST", f"/jobs/{job['id']}/approve", 200)


# ------------------------------------------------------------------ asking


async def test_only_admins_can_use_the_job_routes(client, db):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    for role in ("viewer", "analyst"):
        user = await add_member(db, admin.org_id, role)
        await call(client, user, "GET", "/jobs", 403)
        await ask(client, user, agent, expect=403)
    job = await ask(client, admin, agent)
    analyst = await add_member(db, admin.org_id, "analyst")
    for action in ("approve", "reject", "cancel"):
        await call(client, analyst, "POST", f"/jobs/{job['id']}/{action}", 403)


async def test_without_a_signing_key_jobs_are_off(client, db, monkeypatch):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    monkeypatch.setattr(get_settings(), "job_signing_key", "")
    r = await call(client, admin, "POST", "/jobs", 503, json={"agent_id": agent["agent_id"], "packages": ["openssl"]})
    assert r["code"] == "JOBS_NOT_CONFIGURED"
    assert (await call(client, admin, "GET", "/jobs", 200))["jobs_configured"] is False


async def test_a_machine_must_have_opted_in_and_be_linux_and_recent(client, db):
    admin = await onboard(client)
    off = await linux_machine(client, admin, "off", enabled=False)
    r = await ask(client, admin, off, expect=409)
    assert r["code"] == "JOBS_NOT_ENABLED"
    old = await linux_machine(client, admin, "old")
    await db_exec(db, "UPDATE agents SET last_seen_at = now() - interval '3 days' WHERE id = :a", a=old["agent_id"])
    assert (await ask(client, admin, old, expect=409))["code"] == "MACHINE_STALE"
    mac = await register_machine(client, admin, "mbp", os_type="macos", os_version="macOS 14")
    assert (await ask(client, admin, mac, expect=409))["code"] == "JOBS_WRONG_KIND"  # the default kind is the Linux one
    gone = {"agent_id": "00000000-0000-0000-0000-000000000000"}
    await call(client, admin, "POST", "/jobs", 404, json={**gone, "packages": ["openssl"]})


async def db_exec(db, sql, **params):
    async with db.begin() as conn:
        await conn.execute(text(sql), params)


@pytest.mark.parametrize(
    "bad", ["curl; rm -rf /", "-oFoo=bar", "../etc/passwd", "a b", "", "x" * 101, "$(id)", "--allow-downgrades", "pkg\nname"]
)
async def test_package_names_are_checked(client, db, bad):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    await call(client, admin, "POST", "/jobs", 422, json={"agent_id": agent["agent_id"], "packages": [bad]})


async def test_only_packages_with_a_waiting_update_can_be_named(client, db):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    r = await ask(client, admin, agent, ["openssl", "nginx"], expect=422)
    assert r["code"] == "PACKAGE_NOT_PENDING" and "nginx" in r["detail"]
    await call(client, admin, "POST", "/jobs", 422, json={"agent_id": agent["agent_id"], "packages": []})


async def test_at_most_twenty_packages(client, db):
    admin = await onboard(client)
    names = [f"pkg{i}" for i in range(21)]
    agent = await linux_machine(client, admin, updates=names)
    await call(client, admin, "POST", "/jobs", 422, json={"agent_id": agent["agent_id"], "packages": names})
    await ask(client, admin, agent, names[:20])


async def test_a_machine_has_one_live_job_at_a_time(client, db):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    first = await ask(client, admin, agent)
    assert (await ask(client, admin, agent, ["curl"], expect=409))["code"] == "JOB_ACTIVE"
    await call(client, admin, "POST", f"/jobs/{first['id']}/cancel", 200)
    await ask(client, admin, agent, ["curl"])


# ------------------------------------------------------------------ approving


async def test_with_two_admins_someone_else_must_approve(client, db):
    admin = await onboard(client)
    second = await add_member(db, admin.org_id, "admin", "second@example.com")
    agent = await linux_machine(client, admin)
    job = await ask(client, admin, agent)
    assert job["status"] == "pending_approval" and job["can_approve"] is False
    r = await call(client, admin, "POST", f"/jobs/{job['id']}/approve", 403)
    assert r["code"] == "SECOND_ADMIN_REQUIRED"
    seen = (await call(client, second, "GET", "/jobs", 200))["items"][0]
    assert seen["can_approve"] is True
    done = await call(client, second, "POST", f"/jobs/{job['id']}/approve", 200)
    assert done["status"] == "approved" and done["approved_by_email"] == second.email and done["expires_at"]


async def test_a_single_admin_approves_their_own_request(client, db):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    job = await ask(client, admin, agent)
    assert job["can_approve"] is True
    assert (await call(client, admin, "POST", f"/jobs/{job['id']}/approve", 200))["status"] == "approved"


async def test_a_preview_is_approved_at_once_and_signed(client, db):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    job = await ask(client, admin, agent, dry_run=True)
    assert job["status"] == "approved" and job["dry_run"] is True
    handed = await claim(client, agent)
    assert json.loads(handed["payload"])["params"] == {"dry_run": True, "packages": ["openssl"]}


async def test_reject_and_cancel(client, db):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    job = await ask(client, admin, agent)
    assert (await call(client, admin, "POST", f"/jobs/{job['id']}/reject", 200))["status"] == "rejected"
    r = await call(client, admin, "POST", f"/jobs/{job['id']}/approve", 409)
    assert r["code"] == "JOB_NOT_PENDING"
    job2 = await approved_job(client, db, admin, agent)
    assert (await call(client, admin, "POST", f"/jobs/{job2['id']}/cancel", 200))["status"] == "cancelled"
    assert await claim(client, agent) is None  # a cancelled job is never handed out


async def test_a_running_job_cannot_be_cancelled(client, db):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    job = await approved_job(client, db, admin, agent)
    await claim(client, agent)
    r = await call(client, admin, "POST", f"/jobs/{job['id']}/cancel", 409)
    assert r["code"] == "JOB_NOT_CANCELLABLE"


async def test_an_admin_can_stop_waiting_for_a_job_that_outlived_the_agents_limit(client, db):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    job = await approved_job(client, db, admin, agent)
    await claim(client, agent)
    await db_exec(db, "UPDATE jobs SET started_at = now() - interval '20 minutes' WHERE id = :i", i=job["id"])
    item = (await call(client, admin, "GET", "/jobs", 200))["items"][0]
    assert item["status"] == "running" and item["can_stop_waiting"] is False
    assert (await call(client, admin, "POST", f"/jobs/{job['id']}/cancel", 409))["code"] == "JOB_NOT_CANCELLABLE"
    await db_exec(db, "UPDATE jobs SET started_at = now() - interval '50 minutes' WHERE id = :i", i=job["id"])
    item = (await call(client, admin, "GET", "/jobs", 200))["items"][0]
    assert item["status"] == "running" and item["can_stop_waiting"] is True
    stopped = await call(client, admin, "POST", f"/jobs/{job['id']}/cancel", 200)
    assert stopped["status"] == "failed" and "stopped waiting" in stopped["result"]["summary"]
    assert stopped["can_stop_waiting"] is False
    # the page needs every part of a result, also when only the server wrote a summary (this once blanked the page)
    assert stopped["result"]["packages"] == [] and stopped["result"]["output"] == ""
    assert stopped["result"]["reboot_required"] is None
    late = await client.post(f"{API}/agents/jobs/{job['id']}/result", json={"status": "succeeded", "summary": "late"}, headers=agent["h"])
    assert late.status_code == 409  # a report that arrives after that is refused; nothing else changes
    await approved_job(client, db, admin, agent)  # and the machine is free for a new request
    audit = (await call(client, admin, "GET", "/org/audit", 200))["items"]
    assert any(a["action"] == "job.stop_waiting" for a in audit)


def test_a_windows_update_gets_longer_before_an_admin_may_stop_waiting():
    """A cumulative update can take most of an hour on a slow machine (agent 0.14.6 allows it 55 minutes)."""
    from datetime import UTC, datetime, timedelta
    from types import SimpleNamespace

    from app.services import agent_jobs

    def row(kind, minutes):
        return SimpleNamespace(status="running", kind=kind, started_at=datetime.now(UTC) - timedelta(minutes=minutes))

    assert agent_jobs._can_stop_waiting(row("upgrade_packages", 50)) is True
    assert agent_jobs._can_stop_waiting(row("install_windows_updates", 50)) is False
    assert agent_jobs._can_stop_waiting(row("install_windows_updates", 80)) is True


async def test_unapproved_requests_expire_after_a_day(client, db):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    job = await ask(client, admin, agent)
    await db_exec(db, "UPDATE jobs SET created_at = now() - interval '25 hours' WHERE id = :i", i=job["id"])
    assert (await call(client, admin, "GET", "/jobs", 200))["items"][0]["status"] == "expired"
    r = await call(client, admin, "POST", f"/jobs/{job['id']}/approve", 409)
    assert r["code"] == "JOB_NOT_PENDING"
    await ask(client, admin, agent)  # and the machine is free again


async def test_the_number_of_waiting_requests_is_limited(client, db, monkeypatch):
    from app.services import agent_jobs

    monkeypatch.setattr(agent_jobs, "MAX_PENDING_PER_ORG", 1)
    admin = await onboard(client)
    a = await linux_machine(client, admin, "a")
    b = await linux_machine(client, admin, "b")
    await ask(client, admin, a)
    assert (await ask(client, admin, b, expect=409))["code"] == "TOO_MANY_PENDING"


# ------------------------------------------------------------------ the signature


async def test_the_signature_covers_the_exact_text_and_names_the_machine(client, db):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    await approved_job(client, db, admin, agent, ["openssl", "curl"])
    handed = await claim(client, agent)
    key = await public_key(client, agent)
    sig = base64.b64decode(handed["signature"])
    key.verify(sig, handed["payload"].encode())  # raises if wrong
    body = json.loads(handed["payload"])
    assert body["agent_id"] == agent["agent_id"] and body["org_id"] == admin.org_id and body["job_id"] == handed["id"]
    assert body["kind"] == "upgrade_packages" and body["params"] == {"dry_run": False, "packages": ["openssl", "curl"]}
    assert body["expires_at"] > body["approved_at"] and len(body["nonce"]) == 16
    for tampered in (handed["payload"].replace("openssl", "bash"), handed["payload"] + " ", handed["payload"].replace('"v":1', '"v":2')):
        with pytest.raises(InvalidSignature):
            key.verify(sig, tampered.encode())


async def test_a_job_is_not_signed_until_it_is_approved(client, db):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    job = await ask(client, admin, agent)
    async with db.connect() as conn:
        row = (await conn.execute(text("SELECT payload, signature FROM jobs WHERE id = :i"), {"i": job["id"]})).one()
    assert row.payload is None and row.signature is None
    assert await claim(client, agent) is None


async def test_an_expired_approval_is_not_handed_out(client, db):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    job = await approved_job(client, db, admin, agent)
    await db_exec(db, "UPDATE jobs SET expires_at = now() - interval '1 minute' WHERE id = :i", i=job["id"])
    assert await claim(client, agent) is None
    assert (await call(client, admin, "GET", "/jobs", 200))["items"][0]["status"] == "expired"


# ------------------------------------------------------------------ the agent's side


async def test_claim_hands_a_job_out_exactly_once_even_when_asked_together(client, db):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    await approved_job(client, db, admin, agent)
    got = await asyncio.gather(*(claim(client, agent) for _ in range(6)))
    assert len([g for g in got if g]) == 1
    assert (await call(client, admin, "GET", "/jobs", 200))["items"][0]["status"] == "running"


async def test_the_result_is_recorded_and_the_output_is_capped(client, db):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    job = await approved_job(client, db, admin, agent)
    await claim(client, agent)
    body = {"status": "succeeded", "summary": "1 package upgraded", "output": "A" * 9000 + "END",
            "packages": [{"name": "openssl", "before": "1.0", "after": "2.0"}], "reboot_required": False}  # fmt: skip
    r = await client.post(f"{API}/agents/jobs/{job['id']}/result", json=body, headers=agent["h"])
    assert r.status_code == 204
    done = (await call(client, admin, "GET", "/jobs", 200))["items"][0]
    assert done["status"] == "succeeded" and done["finished_at"]
    assert len(done["result"]["output"]) == 4000 and done["result"]["output"].endswith("END")
    assert done["result"]["packages"] == [{"name": "openssl", "before": "1.0", "after": "2.0"}]
    again = await client.post(f"{API}/agents/jobs/{job['id']}/result", json=body, headers=agent["h"])
    assert again.status_code == 409 and again.json()["code"] == "JOB_NOT_RUNNING"


async def test_a_failed_result_is_kept(client, db):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    job = await approved_job(client, db, admin, agent)
    await claim(client, agent)
    await client.post(f"{API}/agents/jobs/{job['id']}/result", headers=agent["h"],
                      json={"status": "failed", "summary": "Refused: it would install a new kernel"})  # fmt: skip
    done = (await call(client, admin, "GET", "/jobs", 200))["items"][0]
    assert done["status"] == "failed" and "kernel" in done["result"]["summary"]


async def test_a_result_needs_the_job_to_be_running_and_to_be_this_machines(client, db):
    admin = await onboard(client)
    mine = await linux_machine(client, admin, "mine")
    other = await linux_machine(client, admin, "other")
    job = await approved_job(client, db, admin, mine)
    ok = {"status": "succeeded", "summary": "done"}
    not_running = await client.post(f"{API}/agents/jobs/{job['id']}/result", json=ok, headers=mine["h"])
    assert not_running.status_code == 409  # approved but never claimed
    await claim(client, mine)
    stolen = await client.post(f"{API}/agents/jobs/{job['id']}/result", json=ok, headers=other["h"])
    assert stolen.status_code == 404
    assert (await call(client, admin, "GET", "/jobs", 200))["items"][0]["status"] == "running"


async def test_a_machine_only_receives_its_own_jobs(client, db):
    admin = await onboard(client)
    a = await linux_machine(client, admin, "a")
    b = await linux_machine(client, admin, "b")
    await approved_job(client, db, admin, a)
    assert await claim(client, b) is None
    assert await claim(client, a) is not None


async def test_other_organizations_cannot_see_or_touch_jobs(client, db):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    job = await ask(client, admin, agent)
    intruder = await onboard(client, "Other Co")
    assert (await call(client, intruder, "GET", "/jobs", 200))["items"] == []
    for action in ("approve", "reject", "cancel"):
        await call(client, intruder, "POST", f"/jobs/{job['id']}/{action}", 404)
    await call(client, intruder, "POST", "/jobs", 404, json={"agent_id": agent["agent_id"], "packages": ["openssl"]})


async def test_the_dashboard_follows_what_the_agent_says_about_opt_in(client, db):
    admin = await onboard(client)
    agent = await linux_machine(client, admin, enabled=None)  # an old agent: says nothing
    machines = await call(client, admin, "GET", "/machines", 200)
    assert machines["items"][0]["jobs_enabled"] is False
    await claim(client, agent, enabled=True)
    assert (await call(client, admin, "GET", "/machines", 200))["items"][0]["jobs_enabled"] is True
    await approved_job(client, db, admin, agent)
    assert await claim(client, agent, enabled=False) is None  # opted out: nothing is handed out
    assert (await call(client, admin, "GET", "/machines", 200))["items"][0]["jobs_enabled"] is False
    r = await client.post(f"{API}/inventory", headers=agent["h"],
                          json={"packages": [pkg("curl", "7.81.0")], "jobs_enabled": True})  # fmt: skip
    assert r.status_code == 202
    assert (await call(client, admin, "GET", "/machines", 200))["items"][0]["jobs_enabled"] is True


async def test_a_running_job_the_agent_never_finished_is_failed(client, db):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    await approved_job(client, db, admin, agent)
    await claim(client, agent)
    await db_exec(db, "UPDATE jobs SET started_at = now() - interval '4 hours'")
    item = (await call(client, admin, "GET", "/jobs", 200))["items"][0]
    assert item["status"] == "failed" and "never reported" in item["result"]["summary"]


# ------------------------------------------------------------------ the rest


async def test_api_keys_cannot_reach_jobs(client, db):
    admin = await onboard(client)
    key = (await call(client, admin, "POST", "/api-keys", 201, json={"name": "ci"}))["key"]
    r = await client.get(f"{API}/jobs", headers={"Authorization": f"Bearer {key}"})
    assert r.status_code == 403 and r.json()["code"] == "API_KEY_SCOPE"


async def test_agent_tokens_cannot_use_the_admin_routes_and_users_not_the_agent_routes(client, db):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    assert (await client.get(f"{API}/jobs", headers=agent["h"])).status_code == 401
    assert (await client.post(f"{API}/agents/jobs/claim", json={}, headers=admin.h)).status_code == 401


async def test_every_step_is_in_the_audit_log(client, db):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    job = await approved_job(client, db, admin, agent)
    await claim(client, agent)
    await client.post(f"{API}/agents/jobs/{job['id']}/result", json={"status": "succeeded", "summary": "ok"}, headers=agent["h"])
    log = await call(client, admin, "GET", "/org/audit", 200)
    actions = [e["action"] for e in log["items"]]
    for expected in ("job.request", "job.approve", "job.result"):
        assert expected in actions


async def test_old_finished_jobs_are_pruned_and_live_ones_are_not(client, db):
    from app.services.agent_jobs import prune

    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    old = await ask(client, admin, agent)
    await call(client, admin, "POST", f"/jobs/{old['id']}/cancel", 200)
    await db_exec(db, "UPDATE jobs SET finished_at = now() - interval '200 days'")
    live = await ask(client, admin, agent)
    async with db.begin() as conn:
        assert await prune(conn, 180) == 1
    assert [j["id"] for j in (await call(client, admin, "GET", "/jobs", 200))["items"]] == [live["id"]]


def test_the_key_generator_makes_a_working_pair(capsys):
    from app import cli
    from app.services import signing

    assert cli.main(["gen-job-key"]) == 0
    out = capsys.readouterr().out
    seed = next(line.split("=", 1)[1] for line in out.splitlines() if "JOB_SIGNING_KEY=" in line)
    assert len(base64.b64decode(seed)) == 32
    s = get_settings()
    old, s.job_signing_key = s.job_signing_key, seed
    try:
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(signing.public_key_b64()))
        pub.verify(base64.b64decode(signing.sign("hello")), b"hello")
    finally:
        s.job_signing_key = old


def test_a_malformed_key_is_reported_not_crashed(monkeypatch):
    from app.errors import ApiError
    from app.services import signing

    monkeypatch.setattr(get_settings(), "job_signing_key", "not-base64!!")
    with pytest.raises(ApiError) as e:
        signing.sign("x")
    assert e.value.code == "JOBS_NOT_CONFIGURED"


# ------------------------------------------------------------------ Windows (item 14)

WIN_ITEMS = [
    {"name": "KB5037771", "available_version": "KB5037771", "security": True, "title": "2024-05 Cumulative Update"},
    {"name": "KB5039999", "available_version": "KB5039999", "security": False},
    {"name": "Mozilla.Firefox", "installed_version": "120.0", "available_version": "121.0", "security": False, "repo": "winget", "title": "Mozilla Firefox"},
]  # fmt: skip


async def windows_machine(client, admin, name="desk-01", enabled=True):
    agent = await register_machine(client, admin, name, os_type="windows", os_version="Windows 11")
    body = {"packages": [pkg("7-Zip", "22.01")], "updates": {"manager": "wua", "items": WIN_ITEMS}}
    if enabled is not None:
        body["jobs_enabled"] = enabled
    r = await client.post(f"{API}/inventory", json=body, headers=agent["h"])
    assert r.status_code == 202, r.text
    return agent


async def ask_kind(client, user, agent, kind, packages, dry_run=False, expect=201):
    return await call(client, user, "POST", "/jobs", expect,
                      json={"agent_id": agent["agent_id"], "kind": kind, "packages": list(packages), "dry_run": dry_run})  # fmt: skip


async def test_a_windows_machine_gets_kb_and_winget_jobs_signed_with_their_kind(client, db):
    admin = await onboard(client)
    win = await windows_machine(client, admin)
    job = await ask_kind(client, admin, win, "install_windows_updates", ["KB5037771", "KB5039999"])
    assert job["kind"] == "install_windows_updates" and job["packages"] == ["KB5037771", "KB5039999"]
    await call(client, admin, "POST", f"/jobs/{job['id']}/approve", 200)
    handed = await claim(client, win)
    (await public_key(client, win)).verify(base64.b64decode(handed["signature"]), handed["payload"].encode())
    body = json.loads(handed["payload"])
    assert body["kind"] == "install_windows_updates"
    assert body["params"] == {"dry_run": False, "packages": ["KB5037771", "KB5039999"]}
    done = await client.post(f"{API}/agents/jobs/{handed['id']}/result", json={"status": "succeeded", "summary": "ok"}, headers=win["h"])
    assert done.status_code == 204, done.text
    wg = await ask_kind(client, admin, win, "winget_upgrade", ["Mozilla.Firefox"], dry_run=True)
    assert wg["kind"] == "winget_upgrade" and wg["status"] == "approved"


async def test_kinds_must_fit_the_machines_operating_system(client, db):
    admin = await onboard(client)
    win = await windows_machine(client, admin)
    lin = await linux_machine(client, admin)
    assert (await ask(client, admin, win, expect=409))["code"] == "JOBS_WRONG_KIND"  # default kind is the Linux one
    assert (await ask_kind(client, admin, lin, "winget_upgrade", ["Mozilla.Firefox"], expect=409))["code"] == "JOBS_WRONG_KIND"
    assert (await ask_kind(client, admin, lin, "install_windows_updates", ["KB5037771"], expect=409))["code"] == "JOBS_WRONG_KIND"


async def test_windows_names_must_belong_to_the_right_list(client, db):
    admin = await onboard(client)
    win = await windows_machine(client, admin)
    # a winget id is not a Windows update, and a KB number is not a winget app
    r = await ask_kind(client, admin, win, "winget_upgrade", ["KB5037771"], expect=422)
    assert r["code"] == "PACKAGE_NOT_PENDING"
    r = await ask_kind(client, admin, win, "install_windows_updates", ["KB5037771", "KB4040404"], expect=422)
    assert r["code"] == "PACKAGE_NOT_PENDING" and "KB4040404" in r["detail"]
    await ask_kind(client, admin, win, "install_windows_updates", ["KB5037771"])


async def test_a_windows_update_must_be_named_by_kb_number(client, db):
    admin = await onboard(client)
    win = await windows_machine(client, admin)
    for bad in ("Mozilla.Firefox", "5037771", "KB12", "kb5037771"):
        await ask_kind(client, admin, win, "install_windows_updates", [bad], expect=422)
    await ask_kind(client, admin, win, "no_such_kind", ["KB5037771"], expect=422)


async def test_a_windows_machine_must_opt_in_too(client, db):
    admin = await onboard(client)
    win = await windows_machine(client, admin, enabled=False)
    r = await ask_kind(client, admin, win, "install_windows_updates", ["KB5037771"], expect=409)
    assert r["code"] == "JOBS_NOT_ENABLED" and "install.ps1 -AllowJobs" in r["detail"]


async def test_the_audit_log_records_the_kind(client, db):
    admin = await onboard(client)
    win = await windows_machine(client, admin)
    await ask_kind(client, admin, win, "winget_upgrade", ["Mozilla.Firefox"])
    log = await call(client, admin, "GET", "/org/audit", 200)
    hit = [e for e in log["items"] if e["action"] == "job.request"]
    assert hit and "winget_upgrade" in json.dumps(hit[0])
