"""Who is allowed to do what: tokens, roles and tenant isolation."""

import time

import jwt
from sqlalchemy import text

from tests.conftest import JWT_SECRET, auth, make_jwt
from tests.helpers import (
    User,
    add_member,
    onboard,
    pkg,
    register_machine,
    seed_threat_data,
    submit,
)

API = "/api/v1"


# ---------------------------------------------------------------- agent registration


async def test_org_tokens_are_single_use(client, db):
    admin = await onboard(client)
    tok = (await client.post(f"{API}/org/tokens", headers=admin.h)).json()["org_token"]
    body = {"org_token": tok, "hostname": "a", "os_type": "linux"}
    assert (await client.post(f"{API}/agents/register", json=body)).status_code == 201
    again = await client.post(f"{API}/agents/register", json={**body, "hostname": "b"})
    assert again.status_code == 401 and again.json()["code"] == "AUTH_INVALID_ORG_TOKEN"


async def test_expired_and_unknown_org_tokens_are_rejected(client, db):
    admin = await onboard(client)
    tok = (await client.post(f"{API}/org/tokens", headers=admin.h)).json()["org_token"]
    async with db.begin() as conn:
        await conn.execute(text("UPDATE org_tokens SET expires_at = NOW() - INTERVAL '1 minute'"))
    body = {"org_token": tok, "hostname": "a", "os_type": "linux"}
    assert (await client.post(f"{API}/agents/register", json=body)).status_code == 401
    body["org_token"] = "vras_org_" + "x" * 43
    assert (await client.post(f"{API}/agents/register", json=body)).status_code == 401


async def test_tokens_are_never_stored_in_plain_text(client, db):
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    async with db.begin() as conn:
        stored = [r[0] for r in await conn.execute(text("SELECT token_hash FROM agents UNION ALL SELECT token_hash FROM org_tokens"))]
    assert all(len(h) == 64 and "vras_" not in h for h in stored)
    assert agent["agent_token"] not in stored
    assert agent["agent_token"].startswith("vras_agent_")


async def test_hostname_must_be_unique_per_org_ignoring_case(client, db):
    admin = await onboard(client)
    await register_machine(client, admin, "Web-01")
    tok = (await client.post(f"{API}/org/tokens", headers=admin.h)).json()["org_token"]
    dup = await client.post(f"{API}/agents/register", json={"org_token": tok, "hostname": "web-01", "os_type": "linux"})
    assert dup.status_code == 409 and dup.json()["code"] == "HOSTNAME_TAKEN"
    # the failed attempt did not burn the token
    ok = await client.post(f"{API}/agents/register", json={"org_token": tok, "hostname": "web-02", "os_type": "linux"})
    assert ok.status_code == 201
    # the same hostname in a different org is fine
    other = await onboard(client, "Other Inc")
    assert (await register_machine(client, other, "web-01"))["agent_id"]


async def test_plan_agent_limit_is_enforced(client, db):
    admin = await onboard(client)
    async with db.begin() as conn:
        await conn.execute(text("UPDATE organizations SET max_agents = 1"))
    await register_machine(client, admin, "one")
    tok = (await client.post(f"{API}/org/tokens", headers=admin.h)).json()["org_token"]
    over = await client.post(f"{API}/agents/register", json={"org_token": tok, "hostname": "two", "os_type": "linux"})
    assert over.status_code == 403 and over.json()["code"] == "AGENT_LIMIT_REACHED"


async def test_registration_validation(client, db):
    bad = await client.post(f"{API}/agents/register", json={"org_token": "vras_org_abcdefghij", "hostname": "", "os_type": "beos"})
    assert bad.status_code == 422 and bad.json()["code"] == "VALIDATION_ERROR"


# ---------------------------------------------------------------- inventory auth


async def test_inventory_needs_a_valid_agent_token(client, db):
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    body = {"packages": [pkg("bash", "5.1")]}
    assert (await client.post(f"{API}/inventory", json=body)).status_code == 401
    assert (await client.post(f"{API}/inventory", json=body, headers=auth("vras_agent_nope"))).status_code == 401
    # a dashboard login token and an org invite token are not agent tokens
    assert (await client.post(f"{API}/inventory", json=body, headers=admin.h)).status_code == 401
    org_tok = (await client.post(f"{API}/org/tokens", headers=admin.h)).json()["org_token"]
    assert (await client.post(f"{API}/inventory", json=body, headers=auth(org_tok))).status_code == 401
    assert (await client.post(f"{API}/inventory", json=body, headers=agent["h"])).status_code == 202


async def test_deregistered_machine_loses_access(client, db):
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    assert (await client.delete(f"{API}/machines/{agent['agent_id']}", headers=admin.h)).status_code == 204
    resp = await client.post(f"{API}/inventory", json={"packages": [pkg("bash", "5.1")]}, headers=agent["h"])
    assert resp.status_code == 401
    # the hostname is free again, so the machine can register afresh
    assert (await register_machine(client, admin, "web-01"))["agent_id"] != agent["agent_id"]


async def test_inventory_validation(client, db):
    admin = await onboard(client)
    agent = await register_machine(client, admin)

    def post(body):
        return client.post(f"{API}/inventory", json=body, headers=agent["h"])

    assert (await post({"packages": []})).status_code == 422
    assert (await post({})).status_code == 422
    assert (await post({"packages": [{"name": "x", "version": "1", "install_source": "evil"}]})).status_code == 422
    assert (await post({"packages": [{"name": "x" * 300, "version": "1"}]})).status_code == 422
    assert (await post({"packages": [{"name": "  ", "version": "1"}]})).status_code == 422
    huge = {"packages": [pkg(f"p{i}", "1") for i in range(10001)]}
    assert (await post(huge)).status_code == 422


async def test_duplicate_packages_in_one_submission_are_tolerated(client, db):
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    out = await submit(client, agent, [pkg("bash", "5.1"), pkg("bash", "5.1"), pkg("bash", "5.1", "rpm")])
    assert out["packages_received"] == 3
    async with db.begin() as conn:
        assert (await conn.execute(text("SELECT count(*) FROM installed_packages"))).scalar() == 2


async def test_sql_injection_attempts_are_just_data(client, db):
    await seed_threat_data(db)
    admin = await onboard(client)
    agent = await register_machine(client, admin, "web-01'; DROP TABLE agents;--")
    await submit(client, agent, [pkg("bash'; DROP TABLE cves;--", "1'; --")])
    r = await client.get(f"{API}/risks", params={"search": "x' OR '1'='1"}, headers=admin.h)
    assert r.status_code == 200 and r.json()["total"] == 0
    async with db.begin() as conn:
        assert (await conn.execute(text("SELECT count(*) FROM cves"))).scalar() == 3
        assert (await conn.execute(text("SELECT count(*) FROM agents"))).scalar() == 1


# ---------------------------------------------------------------- dashboard login tokens


async def test_dashboard_requires_a_valid_login_token(client, db):
    admin = await onboard(client)
    assert (await client.get(f"{API}/risks")).status_code == 401
    assert (await client.get(f"{API}/risks", headers=auth("garbage"))).status_code == 401
    wrong_secret = make_jwt(admin.id, secret="another-secret-another-secret-another-123")
    assert (await client.get(f"{API}/risks", headers=auth(wrong_secret))).status_code == 401
    expired = make_jwt(admin.id, expires_in=-60)
    assert (await client.get(f"{API}/risks", headers=auth(expired))).status_code == 401
    unsigned = jwt.encode({"sub": str(admin.id), "aud": "authenticated", "exp": int(time.time()) + 600}, key=None, algorithm="none")
    assert (await client.get(f"{API}/risks", headers=auth(unsigned))).status_code == 401
    wrong_aud = jwt.encode({"sub": str(admin.id), "aud": "someone-else", "exp": int(time.time()) + 600}, JWT_SECRET, algorithm="HS256")
    assert (await client.get(f"{API}/risks", headers=auth(wrong_aud))).status_code == 401
    # an agent token is not a login token either
    agent = await register_machine(client, admin)
    assert (await client.get(f"{API}/risks", headers=agent["h"])).status_code == 401
    assert (await client.get(f"{API}/risks", headers=admin.h)).status_code == 200


async def test_signed_in_user_without_an_org_gets_a_clear_error(client, db):
    stranger = User()
    resp = await client.get(f"{API}/risks", headers=stranger.h)
    assert resp.status_code == 403 and resp.json()["code"] == "NO_ORG"
    me = (await client.get(f"{API}/me", headers=stranger.h)).json()
    assert me["orgs"] == [] and me["user_id"] == str(stranger.id)


# ---------------------------------------------------------------- roles


async def test_role_permissions(client, db):
    await seed_threat_data(db)
    admin = await onboard(client)
    analyst = await add_member(db, admin.org_id, "analyst")
    viewer = await add_member(db, admin.org_id, "viewer")
    agent = await register_machine(client, admin)
    await submit(client, agent, [pkg("log4j-core", "2.14.1", "manual")])
    rid = (await client.get(f"{API}/risks", headers=viewer.h)).json()["items"][0]["id"]

    # everyone in the org can read
    for who in (admin, analyst, viewer):
        assert (await client.get(f"{API}/dashboard/summary", headers=who.h)).status_code == 200
        assert (await client.get(f"{API}/machines", headers=who.h)).status_code == 200
        assert (await client.get(f"{API}/alerts/rules", headers=who.h)).status_code == 200

    # triage: analyst and admin only
    patch = {"status": "acknowledged"}
    assert (await client.patch(f"{API}/risks/{rid}", json=patch, headers=viewer.h)).status_code == 403
    assert (await client.patch(f"{API}/risks/{rid}", json=patch, headers=analyst.h)).status_code == 200

    # invites, alert rules, removing machines: admin only
    rule = {"name": "r", "severity_threshold": "HIGH", "notify_email": ["a@example.com"]}
    for who in (viewer, analyst):
        assert (await client.post(f"{API}/org/tokens", headers=who.h)).status_code == 403
        assert (await client.post(f"{API}/alerts/rules", json=rule, headers=who.h)).status_code == 403
        assert (await client.delete(f"{API}/machines/{agent['agent_id']}", headers=who.h)).status_code == 403
    assert (await client.post(f"{API}/alerts/rules", json=rule, headers=admin.h)).status_code == 201


# ---------------------------------------------------------------- tenant isolation


async def test_organizations_cannot_see_or_touch_each_other(client, db):
    await seed_threat_data(db)
    alice = await onboard(client, "Alice Co")
    bob = await onboard(client, "Bob Co")
    alice_agent = await register_machine(client, alice, "alice-web")
    bob_agent = await register_machine(client, bob, "bob-web")
    await submit(client, alice_agent, [pkg("log4j-core", "2.14.1", "manual")])
    await submit(client, bob_agent, [pkg("bash", "5.1")])  # Bob has nothing vulnerable

    alice_risk = (await client.get(f"{API}/risks", headers=alice.h)).json()["items"][0]
    assert (await client.get(f"{API}/risks", headers=bob.h)).json()["total"] == 0
    assert (await client.get(f"{API}/risks", params={"agent_id": alice_agent["agent_id"]}, headers=bob.h)).json()["total"] == 0
    bob_machines = (await client.get(f"{API}/machines", headers=bob.h)).json()["items"]
    assert [m["hostname"] for m in bob_machines] == ["bob-web"]
    assert (await client.get(f"{API}/dashboard/summary", headers=bob.h)).json()["open_risks"]["critical"] == 0

    # Bob cannot modify or delete Alice's data by guessing ids
    resp = await client.patch(f"{API}/risks/{alice_risk['id']}", json={"status": "resolved"}, headers=bob.h)
    assert resp.status_code == 404
    assert (await client.delete(f"{API}/machines/{alice_agent['agent_id']}", headers=bob.h)).status_code == 404
    still = (await client.get(f"{API}/risks", headers=alice.h)).json()["items"][0]
    assert still["status"] == "open"

    # ... nor act in her org by sending her org id
    spoof = {**bob.h, "X-Org-Id": alice.org_id}
    assert (await client.get(f"{API}/risks", headers=spoof)).status_code == 403


async def test_user_in_two_orgs_picks_one_with_x_org_id(client, db):
    await seed_threat_data(db)
    first = await onboard(client, "First")
    second = await onboard(client, "Second")
    async with db.begin() as conn:  # make `first`'s user also a viewer of the second org
        await conn.execute(text("INSERT INTO org_members (org_id, user_id, role) VALUES (:o, :u, 'viewer')"), {"o": second.org_id, "u": first.id})
    agent = await register_machine(client, second, "second-web")
    await submit(client, agent, [pkg("log4j-core", "2.14.1", "manual")])
    assert (await client.get(f"{API}/risks", headers=first.h)).json()["total"] == 0
    in_second = {**first.h, "X-Org-Id": second.org_id}
    assert (await client.get(f"{API}/risks", headers=in_second)).json()["total"] == 1
    # role is per org: admin of the first, only a viewer in the second
    assert (await client.post(f"{API}/org/tokens", headers=in_second)).status_code == 403
    assert (await client.get(f"{API}/risks", headers={**first.h, "X-Org-Id": "not-a-uuid"})).status_code == 400


# ---------------------------------------------------------------- misc


async def test_health_and_error_shape(client, db):
    assert (await client.get("/health")).json() == {"status": "ok"}
    assert (await client.get("/health/db")).json()["database"] == "reachable"
    missing = await client.get(f"{API}/nope")
    assert missing.status_code == 404 and set(missing.json()) == {"detail", "code"}
    unauthorized = await client.get(f"{API}/risks")
    assert unauthorized.headers["www-authenticate"] == "Bearer"


async def test_oversized_request_bodies_are_rejected(client, db):
    resp = await client.post(f"{API}/inventory", content=b"x", headers={"content-length": str(9 * 1024 * 1024)})
    assert resp.status_code == 413
