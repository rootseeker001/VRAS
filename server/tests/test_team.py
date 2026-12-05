"""Team management: members, roles, invitations, audit log, export and deletion."""

from sqlalchemy import text

from tests.helpers import User, add_member, onboard, register_machine

API = "/api/v1"


async def _invite(client, admin, email, role="analyst"):
    return await client.post(f"{API}/org/invites", json={"email": email, "role": role}, headers=admin.h)


async def test_invited_person_joins_by_signing_in_with_that_email(client):
    admin = await onboard(client)
    inv = await _invite(client, admin, "New.Person@Example.com", "admin")
    assert inv.status_code == 201
    assert inv.json()["email"] == "new.person@example.com"  # stored lower-case

    newcomer = User(email="new.person@example.com")
    me = (await client.get(f"{API}/me", headers=newcomer.h)).json()
    assert me["orgs"] == []
    assert [i["role"] for i in me["pending_invites"]] == ["admin"]

    assert (await client.post(f"{API}/invites/{me['pending_invites'][0]['id']}/accept", headers=newcomer.h)).status_code == 204
    me = (await client.get(f"{API}/me", headers=newcomer.h)).json()
    assert me["orgs"][0]["role"] == "admin" and me["pending_invites"] == []

    members = (await client.get(f"{API}/org/members", headers=admin.h)).json()
    assert sorted(m["email"] or "" for m in members) == ["admin@example.com", "new.person@example.com"]


async def test_invitation_cannot_be_used_by_someone_else(client):
    admin = await onboard(client)
    invite_id = (await _invite(client, admin, "alice@example.com")).json()["id"]
    mallory = User(email="mallory@example.com")
    assert (await client.post(f"{API}/invites/{invite_id}/accept", headers=mallory.h)).status_code == 404
    assert (await client.get(f"{API}/me", headers=mallory.h)).json()["orgs"] == []


async def test_only_admins_manage_the_team(client, db):
    admin = await onboard(client)
    analyst = await add_member(db, admin.org_id, "analyst", "analyst@example.com")
    assert (await _invite(client, analyst, "x@example.com")).status_code == 403
    assert (await client.get(f"{API}/org/invites", headers=analyst.h)).status_code == 403
    assert (await client.patch(f"{API}/org/members/{admin.id}", json={"role": "viewer"}, headers=analyst.h)).status_code == 403
    assert (await client.get(f"{API}/org/audit", headers=analyst.h)).status_code == 403
    assert (await client.get(f"{API}/org/members", headers=analyst.h)).status_code == 200  # everyone can see the team


async def test_last_admin_cannot_be_demoted_or_removed(client, db):
    admin = await onboard(client)
    r = await client.patch(f"{API}/org/members/{admin.id}", json={"role": "viewer"}, headers=admin.h)
    assert r.status_code == 409 and r.json()["code"] == "LAST_ADMIN"
    assert (await client.delete(f"{API}/org/members/{admin.id}", headers=admin.h)).status_code == 409

    second = await add_member(db, admin.org_id, "analyst", "two@example.com")
    assert (await client.patch(f"{API}/org/members/{second.id}", json={"role": "admin"}, headers=admin.h)).status_code == 200
    # with two admins one may step down
    assert (await client.patch(f"{API}/org/members/{admin.id}", json={"role": "viewer"}, headers=second.h)).status_code == 200


async def test_members_can_leave_but_not_remove_others(client, db):
    admin = await onboard(client)
    viewer = await add_member(db, admin.org_id, "viewer", "v@example.com")
    other = await add_member(db, admin.org_id, "viewer", "o@example.com")
    assert (await client.delete(f"{API}/org/members/{other.id}", headers=viewer.h)).status_code == 403
    assert (await client.delete(f"{API}/org/members/{viewer.id}", headers=viewer.h)).status_code == 204
    assert (await client.delete(f"{API}/org/members/{other.id}", headers=admin.h)).status_code == 204


async def test_reinviting_replaces_the_open_invitation_and_members_are_refused(client, db):
    admin = await onboard(client)
    await _invite(client, admin, "a@example.com", "viewer")
    await _invite(client, admin, "a@example.com", "admin")
    invites = (await client.get(f"{API}/org/invites", headers=admin.h)).json()
    assert len(invites) == 1 and invites[0]["role"] == "admin"
    await add_member(db, admin.org_id, "viewer", "member@example.com")
    assert (await _invite(client, admin, "member@example.com")).status_code == 409
    assert (await client.delete(f"{API}/org/invites/{invites[0]['id']}", headers=admin.h)).status_code == 204
    assert (await client.get(f"{API}/org/invites", headers=admin.h)).json() == []


async def test_expired_invitations_do_not_work(client, db):
    admin = await onboard(client)
    invite_id = (await _invite(client, admin, "late@example.com")).json()["id"]
    async with db.begin() as conn:
        await conn.execute(text("UPDATE org_invites SET expires_at = NOW() - INTERVAL '1 day'"))
    late = User(email="late@example.com")
    assert (await client.post(f"{API}/invites/{invite_id}/accept", headers=late.h)).status_code == 404
    assert (await client.get(f"{API}/me", headers=late.h)).json()["pending_invites"] == []


async def test_declining_removes_the_invitation(client):
    admin = await onboard(client)
    invite_id = (await _invite(client, admin, "no@example.com")).json()["id"]
    no = User(email="no@example.com")
    assert (await client.post(f"{API}/invites/{invite_id}/decline", headers=no.h)).status_code == 204
    assert (await client.get(f"{API}/org/invites", headers=admin.h)).json() == []


async def test_org_settings_and_isolation(client):
    a = await onboard(client, "Org A")
    b = await onboard(client, "Org B")
    assert (await client.patch(f"{API}/org", json={"name": "Renamed", "weekly_digest": False}, headers=a.h)).json()["name"] == "Renamed"
    detail = (await client.get(f"{API}/org", headers=a.h)).json()
    assert detail["weekly_digest"] is False and detail["member_count"] == 1
    assert (await client.get(f"{API}/org", headers=b.h)).json()["name"] == "Org B"
    assert (await client.patch(f"{API}/org", json={"name": "   "}, headers=a.h)).status_code == 422
    # Org B's audit log has nothing from Org A
    entries = (await client.get(f"{API}/org/audit", headers=b.h)).json()["items"]
    assert all(e["action"] != "org.update" for e in entries)


async def test_audit_log_records_actions_and_pages(client):
    admin = await onboard(client)
    machine = await register_machine(client, admin, "web-01")
    await client.patch(f"{API}/machines/{machine['agent_id']}", json={"display_name": "Web"}, headers=admin.h)
    await client.delete(f"{API}/machines/{machine['agent_id']}", headers=admin.h)
    first = (await client.get(f"{API}/org/audit?limit=2", headers=admin.h)).json()
    assert [e["action"] for e in first["items"]] == ["machine.delete", "machine.rename"]
    assert first["items"][0]["actor_email"] == "admin@example.com"
    assert first["next_before"] is not None
    rest = (await client.get(f"{API}/org/audit?before={first['next_before']}&limit=50", headers=admin.h)).json()
    actions = [e["action"] for e in rest["items"]]
    assert "machine.register" in actions and "org.create" in actions and rest["next_before"] is None


async def test_export_contains_the_orgs_data_and_is_admin_only(client, db):
    admin = await onboard(client)
    await register_machine(client, admin, "web-01")
    viewer = await add_member(db, admin.org_id, "viewer", "v@example.com")
    assert (await client.get(f"{API}/org/export", headers=viewer.h)).status_code == 403
    data = (await client.get(f"{API}/org/export", headers=admin.h)).json()
    assert data["organization"]["name"] == "Acme Corp"
    assert [m["hostname"] for m in data["machines"]] == ["web-01"]
    assert {m["role"] for m in data["members"]} == {"admin", "viewer"}


async def test_deleting_an_org_needs_the_exact_name_and_removes_everything(client, db):
    admin = await onboard(client, "Doomed Inc")
    await register_machine(client, admin, "web-01")
    wrong = await client.request("DELETE", f"{API}/org", json={"confirm_name": "doomed inc"}, headers=admin.h)
    assert wrong.status_code == 422
    ok = await client.request("DELETE", f"{API}/org", json={"confirm_name": "Doomed Inc"}, headers=admin.h)
    assert ok.status_code == 204
    async with db.connect() as conn:
        left = (await conn.execute(text("SELECT (SELECT count(*) FROM organizations) + (SELECT count(*) FROM agents) + (SELECT count(*) FROM audit_log)"))).scalar()
    assert left == 0
    assert (await client.get(f"{API}/me", headers=admin.h)).json()["orgs"] == []
