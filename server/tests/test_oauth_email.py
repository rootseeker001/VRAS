"""Social sign-in: an e-mail address the provider has not verified must never claim an invitation."""

from tests.helpers import User, onboard

API = "/api/v1"
UNVERIFIED = {"user_metadata": {"email_verified": False}}
VERIFIED = {"user_metadata": {"email_verified": True, "provider": "github"}}


async def _invite(client, admin, email):
    r = await client.post(f"{API}/org/invites", json={"email": email, "role": "analyst"}, headers=admin.h)
    assert r.status_code == 201
    return r.json()["id"]


async def test_unverified_email_sees_no_pending_invites(client):
    admin = await onboard(client)
    await _invite(client, admin, "target@example.com")
    attacker = User(email="target@example.com", **UNVERIFIED)
    me = (await client.get(f"{API}/me", headers=attacker.h)).json()
    assert me["pending_invites"] == [] and me["orgs"] == []


async def test_unverified_email_cannot_accept_or_decline(client):
    admin = await onboard(client)
    invite_id = await _invite(client, admin, "target@example.com")
    attacker = User(email="target@example.com", **UNVERIFIED)
    for action in ("accept", "decline"):
        r = await client.post(f"{API}/invites/{invite_id}/{action}", headers=attacker.h)
        assert r.status_code == 403 and r.json()["code"] == "EMAIL_NOT_VERIFIED"
    # the invitation is untouched: the real owner of the address can still use it
    owner = User(email="target@example.com", **VERIFIED)
    assert (await client.post(f"{API}/invites/{invite_id}/accept", headers=owner.h)).status_code == 204


async def test_verified_or_unflagged_email_works_as_before(client):
    admin = await onboard(client)
    await _invite(client, admin, "a@example.com")
    await _invite(client, admin, "b@example.com")
    for email, extra in (("a@example.com", VERIFIED), ("b@example.com", {})):
        u = User(email=email, **extra)
        me = (await client.get(f"{API}/me", headers=u.h)).json()
        assert len(me["pending_invites"]) == 1


async def test_unverified_user_can_still_create_their_own_org(client):
    u = User(email="solo@example.com", **UNVERIFIED)
    r = await client.post(f"{API}/orgs", json={"name": "Solo Ltd"}, headers=u.h)
    assert r.status_code in (200, 201)
