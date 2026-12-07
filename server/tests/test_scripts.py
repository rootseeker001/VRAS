"""Remote script run (roadmap item 18): the script library, approval, running, and the limits."""

import base64
import hashlib
import json

import pytest
from cryptography.exceptions import InvalidSignature

from app.services import masking
from tests.helpers import add_member, onboard
from tests.test_groups import call
from tests.test_jobs import API, linux_machine, public_key, windows_machine
from tests.test_maintenance import sql
from tests.test_policies import group

BASH = {"name": "Clear temp", "shell": "bash", "description": "Empty /tmp/old", "body": "rm -rf /tmp/old\necho done\n"}
PS = {"name": "Flush DNS", "shell": "powershell", "description": "", "body": "Clear-DnsClientCache\n"}


async def add_script(client, user, expect=201, **over):
    return await call(client, user, "POST", "/scripts", expect, json={**BASH, **over})


async def level4(db, *agents, scripts=True):
    await sql(
        db,
        "UPDATE agents SET job_level = 4, scripts_enabled = :s WHERE id = ANY(CAST(:a AS uuid[]))",
        a=[x["agent_id"] for x in agents], s=scripts,
    )  # fmt: skip


async def run(client, user, script, expect=201, **kw):
    return await call(client, user, "POST", f"/scripts/{script['id']}/run", expect, json=kw)


async def approved(client, admin, **over):
    script = await add_script(client, admin, **over)
    return await call(client, admin, "POST", f"/scripts/{script['id']}/approve", 200)


# ------------------------------------------------------------------ masking (no database)


@pytest.mark.parametrize(
    "line",
    [
        "password=hunter2",
        "DB_PASSWORD: s3cret value",
        "Authorization: Bearer abcdefghijklmnop12345",
        "mysql://root:topsecret@db/app",
        "export API_KEY=abc123",
        "curl --token abc123 https://x",
        "key ghp_" + "a" * 36,
        "AKIA" + "A" * 16,
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----",
    ],
)
def test_secret_looking_text_is_hidden(line):
    out = masking.mask_secrets(line)
    assert masking.MASK in out
    for leaked in ("hunter2", "s3cret", "abcdefghijklmnop12345", "topsecret", "abc123", "MIIEow"):
        assert leaked not in out


def test_ordinary_output_is_left_alone():
    text = "Cleared 12 files\nDisk free: 40 GB\nservice nginx restarted"
    assert masking.mask_secrets(text) == text


# ------------------------------------------------------------------ the library


async def test_only_admins_can_see_or_use_scripts(client, db):
    admin = await onboard(client)
    script = await add_script(client, admin)
    for role in ("viewer", "analyst"):
        user = await add_member(db, admin.org_id, role)
        await call(client, user, "GET", "/scripts", 403)
        await call(client, user, "POST", "/scripts", 403, json=BASH)
        await call(client, user, "PUT", f"/scripts/{script['id']}", 403, json=BASH)
        await call(client, user, "DELETE", f"/scripts/{script['id']}", 403)
        await call(client, user, "POST", f"/scripts/{script['id']}/approve", 403)
        await call(client, user, "POST", f"/scripts/{script['id']}/run", 403, json={"agent_ids": []})


async def test_a_script_is_saved_with_its_fingerprint_and_starts_unapproved(client, db):
    admin = await onboard(client)
    script = await add_script(client, admin)
    assert script["version"] == 1 and script["approved"] is False and script["approved_version"] is None
    assert script["sha256"] == hashlib.sha256(BASH["body"].encode()).hexdigest()
    assert script["can_approve"] is True  # one admin approves their own script
    assert [s["id"] for s in await call(client, admin, "GET", "/scripts", 200)] == [script["id"]]


@pytest.mark.parametrize(
    "over",
    [
        {"name": " "}, {"name": "x" * 61}, {"shell": "zsh"}, {"body": ""}, {"body": "  \n"},
        {"body": "echo a\x00b"}, {"body": "x" * 8001}, {"description": "d" * 201},
    ],
)  # fmt: skip
async def test_bad_scripts_are_refused(client, db, over):
    admin = await onboard(client)
    await add_script(client, admin, 422, **over)


async def test_windows_line_endings_are_stored_as_plain_newlines(client, db):
    admin = await onboard(client)
    script = await add_script(client, admin, body="echo a\r\necho b\r\n")
    assert script["body"] == "echo a\necho b\n"


async def test_names_are_unique_without_regard_to_case(client, db):
    admin = await onboard(client)
    await add_script(client, admin)
    out = await add_script(client, admin, 409, name="CLEAR TEMP")
    assert out["code"] == "SCRIPT_EXISTS"
    other = await onboard(client)
    await add_script(client, other)  # another organization may use the same name


async def test_at_most_fifty_scripts(client, db):
    admin = await onboard(client)
    for i in range(50):
        await add_script(client, admin, name=f"s{i}")
    out = await add_script(client, admin, 409, name="one-more")
    assert out["code"] == "SCRIPT_LIMIT"


async def test_changing_the_text_needs_approval_again_but_changing_the_description_does_not(client, db):
    admin = await onboard(client)
    script = await approved(client, admin)
    assert script["approved"] is True and script["approved_by_email"]
    same = await call(client, admin, "PUT", f"/scripts/{script['id']}", 200, json={**BASH, "description": "New words"})
    assert same["version"] == 1 and same["approved"] is True and same["description"] == "New words"
    edited = await call(client, admin, "PUT", f"/scripts/{script['id']}", 200, json={**BASH, "body": "echo hi\n"})
    assert edited["version"] == 2 and edited["approved"] is False and edited["approved_version"] == 1
    assert edited["sha256"] == hashlib.sha256(b"echo hi\n").hexdigest()
    shell = await call(client, admin, "PUT", f"/scripts/{script['id']}", 200, json={**BASH, "body": "echo hi\n", "shell": "powershell"})
    assert shell["version"] == 3


async def test_with_two_admins_the_last_editor_cannot_approve(client, db):
    admin = await onboard(client)
    second = await add_member(db, admin.org_id, "admin")
    script = await add_script(client, admin)
    seen_by_author = (await call(client, admin, "GET", "/scripts", 200))[0]
    seen_by_other = (await call(client, second, "GET", "/scripts", 200))[0]
    assert seen_by_author["can_approve"] is False and seen_by_other["can_approve"] is True
    refused = await call(client, admin, "POST", f"/scripts/{script['id']}/approve", 403)
    assert refused["code"] == "SECOND_ADMIN_REQUIRED"
    ok = await call(client, second, "POST", f"/scripts/{script['id']}/approve", 200)
    assert ok["approved"] and ok["approved_by_email"]
    # An edit by the second admin now has to be approved by the first.
    await call(client, second, "PUT", f"/scripts/{script['id']}", 200, json={**BASH, "body": "echo new\n"})
    again = await call(client, second, "POST", f"/scripts/{script['id']}/approve", 403)
    assert again["code"] == "SECOND_ADMIN_REQUIRED"
    await call(client, admin, "POST", f"/scripts/{script['id']}/approve", 200)


async def test_approving_twice_or_a_missing_script_is_refused(client, db):
    admin = await onboard(client)
    script = await approved(client, admin)
    again = await call(client, admin, "POST", f"/scripts/{script['id']}/approve", 409)
    assert again["code"] == "SCRIPT_ALREADY_APPROVED"
    missing = "00000000-0000-0000-0000-000000000000"
    await call(client, admin, "POST", f"/scripts/{missing}/approve", 404)
    await call(client, admin, "PUT", f"/scripts/{missing}", 404, json=BASH)
    await call(client, admin, "DELETE", f"/scripts/{missing}", 404)
    await call(client, admin, "POST", f"/scripts/{missing}/run", 404, json={"group_id": missing})


async def test_other_organizations_cannot_see_or_touch_a_script(client, db):
    admin = await onboard(client)
    other = await onboard(client)
    script = await approved(client, admin)
    assert await call(client, other, "GET", "/scripts", 200) == []
    await call(client, other, "PUT", f"/scripts/{script['id']}", 404, json=BASH)
    await call(client, other, "DELETE", f"/scripts/{script['id']}", 404)
    await call(client, other, "POST", f"/scripts/{script['id']}/approve", 404)


async def test_deleting_a_script_keeps_the_jobs_already_asked_for(client, db):
    admin = await onboard(client)
    script = await approved(client, admin)
    agent = await linux_machine(client, admin)
    await level4(db, agent)
    out = await run(client, admin, script, agent_ids=[agent["agent_id"]])
    await call(client, admin, "DELETE", f"/scripts/{script['id']}", 204)
    jobs = (await call(client, admin, "GET", "/jobs", 200))["items"]
    assert [j["id"] for j in jobs] == [out["created"][0]["id"]] and jobs[0]["script_name"] == "Clear temp"


async def test_changes_are_written_to_the_audit_log_without_the_text(client, db):
    admin = await onboard(client)
    script = await approved(client, admin, body="echo secret-looking-text\n")
    await call(client, admin, "PUT", f"/scripts/{script['id']}", 200, json={**BASH, "body": "echo two\n"})
    await call(client, admin, "DELETE", f"/scripts/{script['id']}", 204)
    items = (await call(client, admin, "GET", "/org/audit", 200))["items"]
    actions = [i["action"] for i in items if i["action"].startswith("script.")]
    assert sorted(actions) == ["script.approve", "script.create", "script.delete", "script.update"]
    assert "secret-looking-text" not in json.dumps(items)


# ------------------------------------------------------------------ running


async def test_a_real_run_needs_the_current_version_to_be_approved(client, db):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    await level4(db, agent)
    script = await add_script(client, admin)
    out = await run(client, admin, script, 409, agent_ids=[agent["agent_id"]])
    assert out["code"] == "SCRIPT_NOT_APPROVED"
    await call(client, admin, "POST", f"/scripts/{script['id']}/approve", 200)
    await run(client, admin, script, agent_ids=[agent["agent_id"]])
    await call(client, admin, "PUT", f"/scripts/{script['id']}", 200, json={**BASH, "body": "echo changed\n"})
    again = await run(client, admin, script, 409, agent_ids=[agent["agent_id"]])
    assert again["code"] == "SCRIPT_NOT_APPROVED"


async def test_a_preview_is_allowed_for_an_unapproved_script_and_is_approved_at_once(client, db):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    await level4(db, agent)
    script = await add_script(client, admin)
    out = await run(client, admin, script, agent_ids=[agent["agent_id"]], dry_run=True)
    job = out["created"][0]
    assert job["kind"] == "run_script" and job["dry_run"] is True and job["status"] == "approved"
    assert job["script_name"] == "Clear temp" and job["packages"] == []


async def test_a_real_run_waits_for_a_job_approval_and_the_signature_covers_the_script(client, db):
    admin = await onboard(client)
    second = await add_member(db, admin.org_id, "admin")
    agent = await linux_machine(client, admin)
    await level4(db, agent)
    script = await call(client, second, "POST", "/scripts", 201, json=BASH)
    await call(client, admin, "POST", f"/scripts/{script['id']}/approve", 200)
    out = await run(client, admin, script, agent_ids=[agent["agent_id"]], timeout_seconds=120)
    job = out["created"][0]
    assert job["status"] == "pending_approval"
    await call(client, admin, "POST", f"/jobs/{job['id']}/approve", 403)  # not their own request
    await call(client, second, "POST", f"/jobs/{job['id']}/approve", 200)
    got = await claim_with_scripts(client, agent)
    key = await public_key(client, agent)
    key.verify(base64.b64decode(got["signature"]), got["payload"].encode())  # raises if wrong
    signed = json.loads(got["payload"])
    assert signed["kind"] == "run_script" and signed["agent_id"] == agent["agent_id"]
    params = signed["params"]
    assert params == {
        "shell": "bash", "script": BASH["body"], "timeout": 120, "dry_run": False,
        "sha256": hashlib.sha256(BASH["body"].encode()).hexdigest(),
    }  # fmt: skip
    altered = got["payload"].replace("rm -rf /tmp/old", "rm -rf /")
    with pytest.raises(InvalidSignature):
        key.verify(base64.b64decode(got["signature"]), altered.encode())


async def claim_with_scripts(client, agent, enabled=True, scripts=True, level=4):
    r = await client.post(
        f"{API}/agents/jobs/claim",
        json={"enabled": enabled, "job_level": level, "scripts_enabled": scripts},
        headers=agent["h"],
    )  # fmt: skip
    assert r.status_code == 200, r.text
    return r.json()["job"]


async def test_the_machine_must_have_switched_scripts_on_and_run_agent_0_10(client, db):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    script = await approved(client, admin)
    await sql(db, "UPDATE agents SET job_level = 3")
    old = await run(client, admin, script, 201, agent_ids=[agent["agent_id"]])
    assert old["created"] == [] and old["skipped"][0]["code"] == "AGENT_TOO_OLD"
    await level4(db, agent, scripts=False)
    off = await run(client, admin, script, 201, agent_ids=[agent["agent_id"]])
    assert off["created"] == [] and off["skipped"][0]["code"] == "SCRIPTS_NOT_ENABLED"
    assert "allow-scripts" in off["skipped"][0]["reason"]
    await level4(db, agent)
    ok = await run(client, admin, script, 201, agent_ids=[agent["agent_id"]])
    assert len(ok["created"]) == 1


async def test_the_claim_records_whether_the_owner_switched_scripts_on(client, db):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    await claim_with_scripts(client, agent, scripts=True)
    assert (await sql(db, "SELECT scripts_enabled FROM agents WHERE id = :a", a=agent["agent_id"]))[0] is True
    await claim_with_scripts(client, agent, scripts=False)
    assert (await sql(db, "SELECT scripts_enabled FROM agents WHERE id = :a", a=agent["agent_id"]))[0] is False
    await claim_with_scripts(client, agent, enabled=False, scripts=True)  # no jobs at all means no scripts
    assert (await sql(db, "SELECT scripts_enabled FROM agents WHERE id = :a", a=agent["agent_id"]))[0] is False


async def test_a_script_only_runs_on_the_matching_system(client, db):
    admin = await onboard(client)
    lin = await linux_machine(client, admin)
    win = await windows_machine(client, admin)
    await level4(db, lin, win)
    bash = await approved(client, admin)
    ps = await approved(client, admin, **PS)
    out = await run(client, admin, bash, agent_ids=[lin["agent_id"], win["agent_id"]])
    assert [j["agent_id"] for j in out["created"]] == [lin["agent_id"]]
    assert out["skipped"][0]["agent_id"] == win["agent_id"] and out["skipped"][0]["code"] == "WRONG_SHELL"
    out2 = await run(client, admin, ps, agent_ids=[lin["agent_id"], win["agent_id"]], ignore_window=True)
    assert [j["agent_id"] for j in out2["created"]] == [win["agent_id"]]
    assert out2["skipped"][0]["code"] == "WRONG_SHELL"


async def test_a_group_run_makes_one_batch_that_can_be_approved_together(client, db):
    admin = await onboard(client)
    second = await add_member(db, admin.org_id, "admin")
    machines = [await linux_machine(client, admin, f"web-0{i}") for i in range(3)]
    await level4(db, *machines)
    gid = await group(client, admin, "Web", *machines)
    script = await call(client, admin, "POST", "/scripts", 201, json=BASH)
    await call(client, second, "POST", f"/scripts/{script['id']}/approve", 200)
    out = await call(client, admin, "POST", f"/scripts/{script['id']}/run", 201, json={"group_id": gid})
    assert len(out["created"]) == 3 and out["batch_id"]
    assert {j["batch_id"] for j in out["created"]} == {out["batch_id"]}
    mine = await call(client, admin, "POST", f"/catalog/batches/{out['batch_id']}/approve", 200)
    assert mine == {"approved": 0, "skipped": 3}
    theirs = await call(client, second, "POST", f"/catalog/batches/{out['batch_id']}/approve", 200)
    assert theirs == {"approved": 3, "skipped": 0}


async def test_choose_machines_or_a_group_but_not_both_or_neither(client, db):
    admin = await onboard(client)
    script = await approved(client, admin)
    await run(client, admin, script, 422)
    gid = await group(client, admin, "Empty")
    await run(client, admin, script, 422, group_id=gid, agent_ids=["00000000-0000-0000-0000-000000000001"])
    empty = await run(client, admin, script, 409, group_id=gid)
    assert empty["code"] == "GROUP_EMPTY"
    await run(client, admin, script, 404, agent_ids=["00000000-0000-0000-0000-000000000001"])


@pytest.mark.parametrize("seconds", [9, 901])
async def test_the_time_limit_is_between_ten_seconds_and_fifteen_minutes(client, db, seconds):
    admin = await onboard(client)
    script = await approved(client, admin)
    await run(client, admin, script, 422, agent_ids=["00000000-0000-0000-0000-000000000001"], timeout_seconds=seconds)


async def test_scripts_cannot_be_asked_for_through_the_ordinary_job_route(client, db):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    await level4(db, agent)
    await call(
        client, admin, "POST", "/jobs", 422,
        json={"agent_id": agent["agent_id"], "kind": "run_script", "packages": ["x"], "dry_run": False},
    )  # fmt: skip


async def test_a_script_run_is_never_retried_and_its_output_is_masked_and_capped(client, db):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    await level4(db, agent)
    script = await approved(client, admin)
    out = await run(client, admin, script, agent_ids=[agent["agent_id"]])
    job = out["created"][0]
    await call(client, admin, "POST", f"/jobs/{job['id']}/approve", 200)
    got = await claim_with_scripts(client, agent)
    assert got and got["id"] == job["id"]
    output = "A" * 6000 + "\npassword=hunter2\nlast line"
    r = await client.post(
        f"{API}/agents/jobs/{job['id']}/result",
        json={"status": "failed", "summary": "Exit code 1 in 2 s", "output": output, "retryable": True},
        headers=agent["h"],
    )  # fmt: skip
    assert r.status_code == 204, r.text
    jobs = (await call(client, admin, "GET", "/jobs", 200))["items"]
    assert len(jobs) == 1 and jobs[0]["status"] == "failed"  # no automatic second attempt
    shown = jobs[0]["result"]["output"]
    assert "hunter2" not in shown and masking.MASK in shown and len(shown) <= 4000 and shown.endswith("last line")


async def test_the_request_is_in_the_audit_log_with_the_fingerprint_not_the_text(client, db):
    admin = await onboard(client)
    agent = await linux_machine(client, admin)
    await level4(db, agent)
    script = await approved(client, admin)
    await run(client, admin, script, agent_ids=[agent["agent_id"]])
    items = (await call(client, admin, "GET", "/org/audit", 200))["items"]
    req = [i for i in items if i["action"] == "job.request"][0]
    assert req["detail"]["script"] == "Clear temp" and req["detail"]["sha256"] == script["sha256"]
    assert BASH["body"] not in json.dumps(items)


async def test_the_pending_request_limit_still_applies(client, db, monkeypatch):
    admin = await onboard(client)
    script = await approved(client, admin)
    machines = [await linux_machine(client, admin, f"m{i}") for i in range(3)]
    await level4(db, *machines)
    monkeypatch.setattr("app.services.agent_jobs.MAX_PENDING_PER_ORG", 2)
    out = await run(client, admin, script, agent_ids=[m["agent_id"] for m in machines])
    assert len(out["created"]) == 2 and [x["code"] for x in out["skipped"]] == ["TOO_MANY_PENDING"]
