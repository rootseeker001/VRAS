"""Read-only API keys: creating, using, limiting and revoking them."""

import hashlib

import pytest
from sqlalchemy import text

from tests.helpers import add_member, onboard, pkg, register_machine, submit
from tests.test_distro_pipeline import add_cve
from tests.test_groups import call

API = "/api/v1"


async def make_key(client, admin, name="Reporting script", expires_in_days=None, expect=201):
    body = {"name": name}
    if expires_in_days:
        body["expires_in_days"] = expires_in_days
    return await call(client, admin, "POST", "/api-keys", expect, json=body)


def bearer(key):
    return {"Authorization": f"Bearer {key}"}


async def use(client, key, path, method="GET", **kw):
    return await client.request(method, f"{API}{path}", headers=bearer(key), **kw)


# ------------------------------------------------------------------ creating and listing


async def test_a_key_is_shown_once_and_only_its_hash_is_stored(client, db):
    admin = await onboard(client)
    made = await make_key(client, admin)
    key = made["key"]
    assert key.startswith("vras_key_") and len(key) > 40
    assert made["key_prefix"] == key[:13] and made["status"] == "active"
    listed = await call(client, admin, "GET", "/api-keys", 200)
    assert len(listed) == 1 and "key" not in listed[0] and key not in str(listed)
    async with db.connect() as conn:
        row = (await conn.execute(text("SELECT key_hash, key_prefix FROM api_keys"))).one()
    assert row.key_hash == hashlib.sha256(key.encode()).hexdigest() and key not in row.key_hash


async def test_two_keys_are_different(client, db):
    admin = await onboard(client)
    a, b = await make_key(client, admin, "a"), await make_key(client, admin, "b")
    assert a["key"] != b["key"] and a["id"] != b["id"]


async def test_only_admins_manage_keys(client, db):
    admin = await onboard(client)
    made = await make_key(client, admin)
    for role in ("viewer", "analyst"):
        user = await add_member(db, admin.org_id, role, f"{role}@example.com")
        await call(client, user, "GET", "/api-keys", 403)
        await call(client, user, "POST", "/api-keys", 403, json={"name": "x"})
        await call(client, user, "DELETE", f"/api-keys/{made['id']}", 403)


@pytest.mark.parametrize("bad", [{}, {"name": ""}, {"name": "   "}, {"name": "x" * 61}, {"name": "ok", "expires_in_days": 7}])
async def test_nonsense_is_refused(client, db, bad):
    admin = await onboard(client)
    await call(client, admin, "POST", "/api-keys", 422, json=bad)


async def test_names_lose_control_characters(client, db):
    admin = await onboard(client)
    made = await make_key(client, admin, "Bad\x1b[31m\nname")
    assert made["name"] == "Bad[31mname"


async def test_at_most_twenty_active_keys(client, db):
    admin = await onboard(client)
    first = await make_key(client, admin, "k0")
    for i in range(1, 20):
        await make_key(client, admin, f"k{i}")
    await make_key(client, admin, "one too many", expect=409)
    await call(client, admin, "DELETE", f"/api-keys/{first['id']}", 204)  # revoking frees a place
    await make_key(client, admin, "fits now")


async def test_keys_are_private_to_the_organization(client, db):
    a, b = await onboard(client, "A"), await onboard(client, "B")
    made = await make_key(client, a)
    assert await call(client, b, "GET", "/api-keys", 200) == []
    await call(client, b, "DELETE", f"/api-keys/{made['id']}", 404)
    assert (await use(client, made["key"], "/machines")).status_code == 200  # still works


# ------------------------------------------------------------------ using a key


async def test_a_key_reads_its_own_organizations_data(client, db):
    await add_cve(db, "CVE-2099-0901", "haxx", "curl", "9.0")
    admin = await onboard(client)
    agent = await register_machine(client, admin, "web-01")
    await submit(client, agent, [pkg("curl", "7.81.0")])
    other = await onboard(client, "Other")
    other_agent = await register_machine(client, other, "other-box")
    await submit(client, other_agent, [pkg("curl", "7.81.0")])
    key = (await make_key(client, admin))["key"]
    machines = (await use(client, key, "/machines")).json()
    assert [m["hostname"] for m in machines["items"]] == ["web-01"]
    risks = (await use(client, key, "/risks")).json()
    assert risks["total"] == 1 and risks["items"][0]["cve_id"] == "CVE-2099-0901"
    assert (await use(client, key, "/dashboard/summary")).status_code == 200


@pytest.mark.parametrize(
    "path",
    ["/dashboard/summary", "/risks", "/actions", "/machines", "/software", "/software/export", "/groups", "/sla",
     "/reports/remediation", "/reports/remediation/export", "/reports/download?report_type=machines"],
)  # fmt: skip
async def test_every_reporting_endpoint_works_with_a_key(client, db, path):
    admin = await onboard(client)
    key = (await make_key(client, admin))["key"]
    resp = await use(client, key, path)
    assert resp.status_code == 200, resp.text


async def test_machine_detail_endpoints_work_with_a_key(client, db):
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    await submit(client, agent, [pkg("bash", "5.0")])
    key = (await make_key(client, admin))["key"]
    for suffix in ("hardware", "updates"):
        assert (await use(client, key, f"/machines/{agent['agent_id']}/{suffix}")).status_code == 200


@pytest.mark.parametrize(
    "method, path",
    [
        ("POST", "/groups"), ("DELETE", "/machines/00000000-0000-0000-0000-000000000000"),
        ("PATCH", "/risks/00000000-0000-0000-0000-000000000000"), ("PUT", "/sla"), ("DELETE", "/sla"),
        ("POST", "/saved-reports"), ("POST", "/org/tokens"), ("POST", "/api-keys"), ("POST", "/webhooks"),
        ("POST", "/billing/checkout"), ("POST", "/org/invites"),
    ],
)  # fmt: skip
async def test_a_key_cannot_change_anything(client, db, method, path):
    admin = await onboard(client)
    key = (await make_key(client, admin))["key"]
    resp = await use(client, key, path, method, json={})
    assert resp.status_code == 403 and resp.json()["code"] == "API_KEY_SCOPE"


@pytest.mark.parametrize(
    "path",
    ["/org/export", "/org/audit", "/org/members", "/org/invites", "/org", "/saved-reports", "/webhooks", "/rules",
     "/billing", "/api-keys", "/me", "/orgs", "/events", "/stats"],
)  # fmt: skip
async def test_a_key_cannot_read_people_secrets_or_the_whole_export(client, db, path):
    admin = await onboard(client)
    key = (await make_key(client, admin))["key"]
    resp = await use(client, key, path)
    assert resp.status_code in (401, 403, 404, 405), (path, resp.status_code)  # anything but a 200 with data


async def test_a_key_cannot_act_as_an_agent(client, db):
    admin = await onboard(client)
    key = (await make_key(client, admin))["key"]
    resp = await use(client, key, "/inventory", "POST", json={"packages": [pkg("bash", "5.0")]})
    assert resp.status_code == 401


async def test_the_x_org_id_header_cannot_widen_a_key(client, db):
    a, b = await onboard(client, "A"), await onboard(client, "B")
    agent_b = await register_machine(client, b, "b-box")
    await submit(client, agent_b, [pkg("bash", "5.0")])
    key = (await make_key(client, a))["key"]
    resp = await client.get(f"{API}/machines", headers={**bearer(key), "X-Org-Id": b.org_id})
    assert resp.json()["items"] == []


# ------------------------------------------------------------------ bad, revoked, expired, suspended


@pytest.mark.parametrize("token", ["vras_key_" + "x" * 43, "vras_key_", "vras_agent_abc", "garbage"])
async def test_a_wrong_key_is_refused(client, db, token):
    resp = await use(client, token, "/machines")
    assert resp.status_code == 401


async def test_no_credentials_is_still_a_401(client, db):
    assert (await client.get(f"{API}/machines")).status_code == 401


async def test_a_revoked_key_stops_working_at_once(client, db):
    admin = await onboard(client)
    made = await make_key(client, admin)
    assert (await use(client, made["key"], "/machines")).status_code == 200
    await call(client, admin, "DELETE", f"/api-keys/{made['id']}", 204)
    resp = await use(client, made["key"], "/machines")
    assert resp.status_code == 401 and "revoked" in resp.json()["detail"].lower()
    listed = await call(client, admin, "GET", "/api-keys", 200)
    assert listed[0]["status"] == "revoked" and listed[0]["revoked_at"]
    await call(client, admin, "DELETE", f"/api-keys/{made['id']}", 204)  # revoking twice is harmless
    await call(client, admin, "DELETE", "/api-keys/00000000-0000-0000-0000-000000000000", 404)


async def test_an_expired_key_stops_working(client, db):
    admin = await onboard(client)
    made = await make_key(client, admin, expires_in_days=30)
    assert made["expires_at"] and (await use(client, made["key"], "/machines")).status_code == 200
    async with db.begin() as conn:
        await conn.execute(text("UPDATE api_keys SET expires_at = now() - interval '1 minute'"))
    resp = await use(client, made["key"], "/machines")
    assert resp.status_code == 401 and "expired" in resp.json()["detail"].lower()
    assert (await call(client, admin, "GET", "/api-keys", 200))[0]["status"] == "expired"


async def test_an_expired_key_does_not_count_towards_the_limit(client, db):
    admin = await onboard(client)
    for i in range(20):
        await make_key(client, admin, f"k{i}")
    async with db.begin() as conn:
        await conn.execute(text("UPDATE api_keys SET expires_at = now() - interval '1 hour' WHERE name = 'k0'"))
    await make_key(client, admin, "fits")


async def test_a_suspended_organization_s_keys_stop_working(client, db):
    admin = await onboard(client)
    key = (await make_key(client, admin))["key"]
    async with db.begin() as conn:
        await conn.execute(text("UPDATE organizations SET suspended_at = now()"))
    resp = await use(client, key, "/machines")
    assert resp.status_code == 403 and resp.json()["code"] == "ORG_SUSPENDED"


async def test_repeated_wrong_keys_are_throttled(client, db):
    for _ in range(30):
        await use(client, "vras_key_" + "y" * 43, "/machines")
    assert (await use(client, "vras_key_" + "y" * 43, "/machines")).status_code == 429


# ------------------------------------------------------------------ bookkeeping


async def test_last_used_is_recorded_but_not_on_every_request(client, db):
    admin = await onboard(client)
    made = await make_key(client, admin)
    assert (await call(client, admin, "GET", "/api-keys", 200))[0]["last_used_at"] is None
    await use(client, made["key"], "/machines")
    first = (await call(client, admin, "GET", "/api-keys", 200))[0]["last_used_at"]
    assert first
    await use(client, made["key"], "/machines")
    assert (await call(client, admin, "GET", "/api-keys", 200))[0]["last_used_at"] == first  # within 10 minutes: not rewritten
    async with db.begin() as conn:
        await conn.execute(text("UPDATE api_keys SET last_used_at = now() - interval '1 hour'"))
    await use(client, made["key"], "/machines")
    assert (await call(client, admin, "GET", "/api-keys", 200))[0]["last_used_at"] > first  # an hour later: rewritten


async def test_creating_and_revoking_are_in_the_audit_log_but_the_key_is_not(client, db):
    admin = await onboard(client)
    made = await make_key(client, admin, "CI report", expires_in_days=90)
    await call(client, admin, "DELETE", f"/api-keys/{made['id']}", 204)
    audit = await call(client, admin, "GET", "/org/audit", 200)
    actions = [e["action"] for e in audit["items"]]
    assert "api_key.create" in actions and "api_key.revoke" in actions
    assert made["key"] not in str(audit)
    created = next(e for e in audit["items"] if e["action"] == "api_key.create")
    assert created["detail"]["name"] == "CI report" and created["detail"]["expires_in_days"] == 90


async def test_the_export_lists_keys_without_secrets_and_deleting_the_org_removes_them(client, db):
    admin = await onboard(client)
    made = await make_key(client, admin)
    export = await call(client, admin, "GET", "/org/export", 200)
    assert export["api_keys"][0]["name"] == "Reporting script"
    assert "key_hash" not in export["api_keys"][0] and made["key"] not in str(export)
    await call(client, admin, "DELETE", "/org", 204, json={"confirm_name": "Acme Corp"})
    async with db.connect() as conn:
        assert (await conn.execute(text("SELECT count(*) FROM api_keys"))).scalar_one() == 0
