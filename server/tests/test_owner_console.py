"""Owner console, suspension, stale machines, weekly digest and two-factor enforcement."""

from sqlalchemy import text

from app.services import digest
from tests.helpers import User, add_member, onboard, register_machine

API = "/api/v1"


async def _make_owner(db, user: User):
    async with db.begin() as conn:
        await conn.execute(text("INSERT INTO platform_admins (user_id, email) VALUES (:u, :e)"), {"u": user.id, "e": user.email})


async def test_owner_console_is_invisible_to_everyone_else(client, db):
    admin = await onboard(client)
    for path in ("/admin/orgs", "/admin/stats"):
        r = await client.get(API + path, headers=admin.h)
        assert r.status_code == 404  # not 403: the console should not be discoverable
    assert (await client.get(f"{API}/me", headers=admin.h)).json()["is_platform_admin"] is False
    assert (await client.get(f"{API}/admin/orgs")).status_code == 401


async def test_owner_sees_all_orgs_and_can_change_limits(client, db):
    a = await onboard(client, "Org A")
    await onboard(client, "Org B")
    await register_machine(client, a, "web-01")
    owner = User(email="owner@example.com")
    await _make_owner(db, owner)
    assert (await client.get(f"{API}/me", headers=owner.h)).json()["is_platform_admin"] is True

    orgs = (await client.get(f"{API}/admin/orgs", headers=owner.h)).json()
    assert {o["name"] for o in orgs} == {"Org A", "Org B"}
    org_a = next(o for o in orgs if o["name"] == "Org A")
    assert org_a["machine_count"] == 1 and org_a["admin_emails"] == ["admin@example.com"]

    r = await client.patch(f"{API}/admin/orgs/{org_a['id']}", json={"plan": "pro", "max_agents": 1}, headers=owner.h)
    assert r.json()["plan"] == "pro" and r.json()["max_agents"] == 1
    stats = (await client.get(f"{API}/admin/stats", headers=owner.h)).json()
    assert stats["orgs"] == 2 and stats["machines"] == 1

    # the new machine limit is enforced at registration
    tok = (await client.post(f"{API}/org/tokens", headers=a.h)).json()["org_token"]
    r = await client.post(f"{API}/agents/register", json={"org_token": tok, "hostname": "x", "os_type": "linux"})
    assert r.status_code == 403 and r.json()["code"] == "AGENT_LIMIT_REACHED"
    # the change shows up in that org's own audit log
    actions = [e["action"] for e in (await client.get(f"{API}/org/audit", headers=a.h)).json()["items"]]
    assert "owner.update" in actions


async def test_suspended_org_is_locked_out_everywhere(client, db):
    a = await onboard(client, "Org A")
    machine = await register_machine(client, a, "web-01")
    owner = User(email="owner@example.com")
    await _make_owner(db, owner)
    await client.patch(f"{API}/admin/orgs/{a.org_id}", json={"suspended": True}, headers=owner.h)

    r = await client.get(f"{API}/machines", headers=a.h)
    assert r.status_code == 403 and r.json()["code"] == "ORG_SUSPENDED"
    r = await client.post(f"{API}/inventory", json={"packages": [{"name": "bash", "version": "5.1"}]}, headers=machine["h"])
    assert r.status_code == 403 and r.json()["code"] == "ORG_SUSPENDED"
    tok_row = await client.post(f"{API}/agents/register", json={"org_token": "vras_org_nope", "hostname": "x", "os_type": "linux"})
    assert tok_row.status_code == 401

    await client.patch(f"{API}/admin/orgs/{a.org_id}", json={"suspended": False}, headers=owner.h)
    assert (await client.get(f"{API}/machines", headers=a.h)).status_code == 200


async def test_machines_not_heard_from_are_flagged_stale(client, db):
    admin = await onboard(client)
    fresh = await register_machine(client, admin, "fresh")
    old = await register_machine(client, admin, "old")
    async with db.begin() as conn:
        await conn.execute(text("UPDATE agents SET last_seen_at = NOW() WHERE id = :a"), {"a": fresh["agent_id"]})
        await conn.execute(text("UPDATE agents SET last_seen_at = NOW() - INTERVAL '3 days' WHERE id = :a"), {"a": old["agent_id"]})
    items = (await client.get(f"{API}/machines", headers=admin.h)).json()["items"]
    assert {m["hostname"]: m["stale"] for m in items} == {"fresh": False, "old": True}
    assert (await client.get(f"{API}/dashboard/summary", headers=admin.h)).json()["stale_machines"] == 1


async def test_weekly_digest_goes_to_admins_of_opted_in_orgs(client, db, monkeypatch):
    admin = await onboard(client, "Org A")
    await add_member(db, admin.org_id, "viewer", "viewer@example.com")
    quiet = await onboard(client, "Quiet Org")
    await client.patch(f"{API}/org", json={"weekly_digest": False}, headers=quiet.h)
    sent = []

    async def fake_send(settings, to, subject, html, client=None):
        sent.append((to, subject, html))
        return True

    monkeypatch.setattr(digest, "send_email", fake_send)
    from app.config import get_settings

    assert await digest.send_weekly_digests(db, get_settings()) == 1
    to, subject, html = sent[0]
    assert to == ["admin@example.com"]  # admins only, and the opted-out org is skipped
    assert "Org A" in subject and "No open findings" in html


async def test_password_only_session_is_refused_once_two_factor_is_on(client, db):
    admin = await onboard(client)
    async with db.begin() as conn:
        await conn.execute(text("CREATE TABLE IF NOT EXISTS auth.mfa_factors (user_id uuid, status text)"))
        await conn.execute(text("DELETE FROM auth.mfa_factors"))
    from app import deps

    deps._MFA_CACHE.clear()
    aal1 = User(user_id=admin.id, email=admin.email, aal="aal1")
    aal2 = User(user_id=admin.id, email=admin.email, aal="aal2")
    assert (await client.get(f"{API}/me", headers=aal1.h)).status_code == 200  # no factor enrolled yet
    async with db.begin() as conn:
        await conn.execute(text("INSERT INTO auth.mfa_factors VALUES (:u, 'verified')"), {"u": admin.id})
    deps._MFA_CACHE.clear()
    r = await client.get(f"{API}/me", headers=aal1.h)
    assert r.status_code == 401 and r.json()["code"] == "MFA_REQUIRED"
    assert (await client.get(f"{API}/me", headers=aal2.h)).status_code == 200
    async with db.begin() as conn:
        await conn.execute(text("DROP TABLE auth.mfa_factors"))
    deps._MFA_CACHE.clear()
