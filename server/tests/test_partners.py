"""MSP partner accounts: client access, the shared machine pool, billing guard, staff, branding on PDFs and e-mails."""

import io
from types import SimpleNamespace

import pytest
from sqlalchemy import text

from app.config import get_settings
from app.services import branding_pdf, compliance_files, partners, report_schedules
from app.services.partners import Branding
from tests.helpers import User, add_member, onboard
from tests.conftest import auth

API = "/api/v1"


async def _owner(db) -> User:
    owner = User(email="owner@example.com")
    async with db.begin() as conn:
        await conn.execute(text("INSERT INTO platform_admins (user_id, email) VALUES (:u, :e)"), {"u": owner.id, "e": owner.email})
    return owner


@pytest.fixture
async def auth_users(db):
    """The login provider's user table, which exists on Supabase but not in the test database."""
    async with db.begin() as conn:
        await conn.execute(text("CREATE SCHEMA IF NOT EXISTS auth"))
        await conn.execute(text("CREATE TABLE IF NOT EXISTS auth.users (id uuid PRIMARY KEY, email text)"))
        await conn.execute(text("TRUNCATE auth.users"))
    yield
    async with db.begin() as conn:
        await conn.execute(text("DROP SCHEMA auth CASCADE"))


async def signed_up(db, email: str) -> User:
    """A person who has an account but no organization yet."""
    u = User(email=email)
    async with db.begin() as conn:
        await conn.execute(text("INSERT INTO auth.users (id, email) VALUES (:i, :e)"), {"i": u.id, "e": email})
    return u


async def make_partner(client, db, *, pool=10, name="SecureOps MSP", admin_email="boss@msp.example") -> tuple[User, User, dict]:
    owner = await _owner(db)
    boss = await signed_up(db, admin_email)
    r = await client.post(f"{API}/admin/partners", json={"name": name, "machine_pool": pool, "admin_email": admin_email}, headers=owner.h)
    assert r.status_code == 201, r.text
    return owner, boss, r.json()


async def new_client(client, boss: User, name: str) -> str:
    r = await client.post(f"{API}/partner/clients", json={"name": name}, headers=boss.h)
    assert r.status_code == 201, r.text
    return r.json()["id"]


def as_org(user: User, org_id: str) -> dict:
    return {**user.h, "X-Org-Id": org_id}


async def enrol(client, h: dict, hostname: str) -> object:
    tok = await client.post(f"{API}/org/tokens", headers=h)
    assert tok.status_code == 201, tok.text
    return await client.post(
        f"{API}/agents/register",
        json={"org_token": tok.json()["org_token"], "hostname": hostname, "os_type": "linux", "os_version": "Ubuntu 22.04"},
    )


def png(width=40, height=20, color=(200, 30, 30)) -> bytes:
    from PIL import Image

    out = io.BytesIO()
    Image.new("RGB", (width, height), color).save(out, format="PNG")
    return out.getvalue()


# ---------------------------------------------------------------- access


async def test_partner_pages_do_not_exist_for_everyone_else(client, db):
    admin = await onboard(client)
    for path in ("/partner", "/partner/staff", "/partner/branding", "/partner/activity", "/partner/clients.csv"):
        assert (await client.get(API + path, headers=admin.h)).status_code == 404
    me = (await client.get(f"{API}/me", headers=admin.h)).json()
    assert me["partner"] is None and me["orgs"][0]["via_partner"] is False
    assert me["orgs"][0]["partner_name"] is None
    b = (await client.get(f"{API}/branding", headers=admin.h)).json()
    assert b == {"managed_by": None, "brand_name": None, "brand_color": None, "hide_vras_credit": False, "logo_data_url": None}
    assert (await client.get(f"{API}/admin/partners", headers=admin.h)).status_code == 404


async def test_owner_creates_a_partner_and_its_admin_reaches_every_client(client, db, auth_users):
    owner, boss, p = await make_partner(client, db, pool=8)
    assert p["name"] == "SecureOps MSP" and p["machine_pool"] == 8 and p["admin_emails"] == ["boss@msp.example"]

    # the admin has no organization of their own yet, but the partner page works
    me = (await client.get(f"{API}/me", headers=boss.h)).json()
    assert me["orgs"] == [] and me["partner"]["name"] == "SecureOps MSP" and me["partner"]["role"] == "admin"

    a = await new_client(client, boss, "Zeta Dental")
    b = await new_client(client, boss, "Alpha Law")
    me = (await client.get(f"{API}/me", headers=boss.h)).json()
    assert {o["name"] for o in me["orgs"]} == {"Zeta Dental", "Alpha Law"}
    assert all(o["via_partner"] and o["role"] == "admin" for o in me["orgs"])
    assert {o["partner_name"] for o in me["orgs"]} == {"SecureOps MSP"}  # the sidebar says who manages it

    # an ordinary org endpoint works inside each client, chosen with X-Org-Id
    for org_id, name in ((a, "Zeta Dental"), (b, "Alpha Law")):
        r = await client.get(f"{API}/org", headers=as_org(boss, org_id))
        assert r.status_code == 200 and r.json()["name"] == name
    # with no header the first client by name is used
    assert (await client.get(f"{API}/org", headers=boss.h)).json()["name"] == "Alpha Law"

    # a stranger cannot pick a client that is not theirs
    stranger = await onboard(client, "Somebody Else")
    r = await client.get(f"{API}/org", headers=as_org(stranger, a))
    assert r.status_code == 403 and r.json()["code"] == "NO_ORG"  # naming an org they have no access to gets nothing

    # the client's own audit log shows who acted
    actions = [(e["action"], e["actor_email"]) for e in (await client.get(f"{API}/org/audit", headers=as_org(boss, a))).json()["items"]]
    assert ("partner.client_created", "boss@msp.example") in actions


async def test_staff_without_organizations_get_a_clear_error_when_the_partner_has_no_clients(client, db, auth_users):
    _, boss, _ = await make_partner(client, db)
    r = await client.get(f"{API}/org", headers=boss.h)
    assert r.status_code == 403 and r.json()["code"] == "NO_ORG"
    assert (await client.get(f"{API}/partner", headers=boss.h)).json()["clients"] == []


async def test_suspended_client_is_locked_for_staff_too(client, db, auth_users):
    owner, boss, _ = await make_partner(client, db)
    a = await new_client(client, boss, "Client A")
    await client.patch(f"{API}/admin/orgs/{a}", json={"suspended": True}, headers=owner.h)
    r = await client.get(f"{API}/org", headers=as_org(boss, a))
    assert r.status_code == 403 and r.json()["code"] == "ORG_SUSPENDED"
    rows = (await client.get(f"{API}/partner", headers=boss.h)).json()["clients"]
    assert rows[0]["suspended"] is True


async def test_staff_roles_limit_what_they_can_do(client, db, auth_users):
    _, boss, _ = await make_partner(client, db)
    a = await new_client(client, boss, "Client A")
    viewer = await signed_up(db, "junior@msp.example")
    r = await client.post(f"{API}/partner/staff", json={"email": "junior@msp.example", "role": "viewer"}, headers=boss.h)
    assert r.status_code == 201 and r.json()["role"] == "viewer"

    assert (await client.get(f"{API}/partner", headers=viewer.h)).status_code == 200
    assert (await client.post(f"{API}/partner/clients", json={"name": "X"}, headers=viewer.h)).status_code == 403
    assert (await client.post(f"{API}/partner/staff", json={"email": "a@b.co"}, headers=viewer.h)).status_code == 403
    assert (await client.put(f"{API}/partner/branding", json={"brand_name": None, "brand_color": None, "hide_vras_credit": False}, headers=viewer.h)).status_code == 403
    # a viewer is a viewer inside every client as well
    roles = {o["id"]: o["role"] for o in (await client.get(f"{API}/me", headers=viewer.h)).json()["orgs"]}
    assert roles[a] == "viewer"
    assert (await client.post(f"{API}/org/tokens", headers=as_org(viewer, a))).status_code == 403
    assert (await client.post(f"{API}/org/tokens", headers=as_org(boss, a))).status_code == 201

    # promote, then the last admin cannot be removed or demoted
    r = await client.patch(f"{API}/partner/staff/{viewer.id}", json={"role": "analyst"}, headers=boss.h)
    assert r.status_code == 200 and r.json()["role"] == "analyst"
    r = await client.delete(f"{API}/partner/staff/{boss.id}", headers=boss.h)
    assert r.status_code == 409 and r.json()["code"] == "LAST_ADMIN"
    r = await client.patch(f"{API}/partner/staff/{boss.id}", json={"role": "viewer"}, headers=boss.h)
    assert r.status_code == 409 and r.json()["code"] == "LAST_ADMIN"
    assert (await client.delete(f"{API}/partner/staff/{viewer.id}", headers=boss.h)).status_code == 204
    assert (await client.get(f"{API}/partner", headers=viewer.h)).status_code == 404  # removed: no longer staff
    assert (await client.get(f"{API}/org", headers=as_org(viewer, a))).status_code == 403


async def test_a_direct_membership_never_lowers_the_partner_role(client, db, auth_users):
    _, boss, _ = await make_partner(client, db)
    a = await new_client(client, boss, "Client A")
    # the same person was also made an analyst of that client directly (for example invited by the client earlier)
    async with db.begin() as conn:
        await conn.execute(
            text("INSERT INTO org_members (org_id, user_id, role, email) VALUES (:o, :u, 'analyst', :e)"),
            {"o": a, "u": boss.id, "e": "boss@msp.example"},
        )
    orgs = (await client.get(f"{API}/me", headers=boss.h)).json()["orgs"]
    assert [(o["id"], o["role"], o["via_partner"]) for o in orgs] == [(a, "admin", True)]
    for headers in (boss.h, as_org(boss, a)):  # with and without naming the client
        assert (await client.post(f"{API}/org/tokens", headers=headers)).status_code == 201  # admin only

    # the other way round: partner viewer, direct admin of the client: the direct admin role stays
    viewer = await signed_up(db, "junior@msp.example")
    await client.post(f"{API}/partner/staff", json={"email": "junior@msp.example", "role": "viewer"}, headers=boss.h)
    async with db.begin() as conn:
        await conn.execute(
            text("INSERT INTO org_members (org_id, user_id, role, email) VALUES (:o, :u, 'admin', :e)"),
            {"o": a, "u": viewer.id, "e": "junior@msp.example"},
        )
    orgs = (await client.get(f"{API}/me", headers=viewer.h)).json()["orgs"]
    assert [(o["role"], o["via_partner"]) for o in orgs] == [("admin", False)]
    assert orgs[0]["partner_name"] == "SecureOps MSP"  # also for a direct member of a managed client
    assert (await client.post(f"{API}/org/tokens", headers=as_org(viewer, a))).status_code == 201

    # a member of a client that has no partner is untouched
    solo = await onboard(client, "Solo Org")
    orgs = (await client.get(f"{API}/me", headers=solo.h)).json()["orgs"]
    assert orgs[0]["role"] == "admin" and orgs[0]["via_partner"] is False


async def test_adding_staff_needs_an_existing_account_and_one_partner_per_person(client, db, auth_users):
    _, boss, _ = await make_partner(client, db)
    r = await client.post(f"{API}/partner/staff", json={"email": "nobody@msp.example", "role": "viewer"}, headers=boss.h)
    assert r.status_code == 404 and r.json()["code"] == "NO_SUCH_ACCOUNT"
    # someone who only belongs to an organization is found through it
    member = await onboard(client, "Their own org")
    async with db.begin() as conn:
        await conn.execute(text("UPDATE org_members SET email = 'found@msp.example' WHERE user_id = :u"), {"u": member.id})
    assert (await client.post(f"{API}/partner/staff", json={"email": "Found@MSP.example", "role": "analyst"}, headers=boss.h)).status_code == 201
    r = await client.post(f"{API}/partner/staff", json={"email": "found@msp.example", "role": "analyst"}, headers=boss.h)
    assert r.status_code == 409 and r.json()["code"] == "ALREADY_STAFF"
    staff = (await client.get(f"{API}/partner/staff", headers=boss.h)).json()
    assert {s["email"] for s in staff} == {"boss@msp.example", "found@msp.example"}
    # their own org and the partner's clients both show in /me
    a = await new_client(client, boss, "Client A")
    ids = {o["id"]: o["via_partner"] for o in (await client.get(f"{API}/me", headers=member.h)).json()["orgs"]}
    assert ids[member.org_id] is False and ids[a] is True


async def test_partner_name_and_duplicates(client, db, auth_users):
    owner, _, _ = await make_partner(client, db)
    other = await signed_up(db, "x@other.example")
    r = await client.post(f"{API}/admin/partners", json={"name": "secureops msp", "machine_pool": 3, "admin_email": "x@other.example"}, headers=owner.h)
    assert r.status_code == 409 and r.json()["code"] == "PARTNER_EXISTS"
    r = await client.post(f"{API}/admin/partners", json={"name": "Other MSP", "machine_pool": 3, "admin_email": "ghost@other.example"}, headers=owner.h)
    assert r.status_code == 404  # no such account: the whole request is undone, the partner is not left half-made
    assert [p["name"] for p in (await client.get(f"{API}/admin/partners", headers=owner.h)).json()] == ["SecureOps MSP"]
    assert other.id  # the account exists; only the unknown e-mail failed


# ---------------------------------------------------------------- pool and billing


async def test_machines_come_from_one_shared_pool(client, db, auth_users):
    owner, boss, p = await make_partner(client, db, pool=2)
    a = await new_client(client, boss, "Client A")
    b = await new_client(client, boss, "Client B")
    assert (await enrol(client, as_org(boss, a), "a-1")).status_code == 201
    assert (await enrol(client, as_org(boss, b), "b-1")).status_code == 201
    r = await enrol(client, as_org(boss, a), "a-2")
    assert r.status_code == 403 and r.json()["code"] == "AGENT_LIMIT_REACHED" and "pool" in r.json()["detail"].lower()

    ref = (await client.get(f"{API}/partner", headers=boss.h)).json()["partner"]
    assert ref["machine_pool"] == 2 and ref["machines_used"] == 2

    # the owner raises the pool above what one Free organization could hold on its own
    r = await client.patch(f"{API}/admin/partners/{p['id']}", json={"machine_pool": 7}, headers=owner.h)
    assert r.status_code == 200 and r.json()["machine_pool"] == 7 and r.json()["machines_used"] == 2
    for i in range(5):
        assert (await enrol(client, as_org(boss, a), f"a-more-{i}")).status_code == 201
    assert (await enrol(client, as_org(boss, b), "b-2")).status_code == 403  # 7 of 7 used


async def test_pool_zero_blocks_registration_and_detaching_returns_the_own_limit(client, db, auth_users):
    owner, boss, p = await make_partner(client, db, pool=0)
    own = await onboard(client, "Has Own Admin")
    r = await client.post(f"{API}/admin/partners/{p['id']}/clients", json={"org_id": own.org_id}, headers=owner.h)
    assert r.status_code == 200
    blocked = await enrol(client, own.h, "a-1")
    assert blocked.status_code == 403 and blocked.json()["code"] == "AGENT_LIMIT_REACHED"  # the pool is empty
    r = await client.delete(f"{API}/admin/partners/{p['id']}/clients/{own.org_id}", headers=owner.h)
    assert r.status_code == 200 and r.json()["client_count"] == 0
    assert (await enrol(client, own.h, "a-1")).status_code == 201  # back on its own Free plan


async def test_billing_for_a_client_is_managed_by_the_partner(client, db, auth_users, monkeypatch):
    s = get_settings()
    for k, v in {"paddle_api_key": "k", "paddle_webhook_secret": "w", "paddle_client_token": "t", "paddle_price_pro_monthly": "pri_m", "paddle_env": "sandbox"}.items():
        monkeypatch.setattr(s, k, v)
    _, boss, _ = await make_partner(client, db, pool=12)
    a = await new_client(client, boss, "Client A")
    await enrol(client, as_org(boss, a), "a-1")
    bill = (await client.get(f"{API}/billing", headers=as_org(boss, a))).json()
    assert bill["partner_name"] == "SecureOps MSP" and bill["max_agents"] == 12 and bill["partner_machines"] == 1
    assert bill["managed_by_owner"] is True
    r = await client.post(f"{API}/billing/checkout", json={"interval": "month"}, headers=as_org(boss, a))
    assert r.status_code == 409 and r.json()["code"] == "MANAGED_BY_PARTNER"
    # an ordinary organization is unchanged
    plain = await onboard(client, "Plain")
    bill = (await client.get(f"{API}/billing", headers=plain.h)).json()
    assert bill["partner_name"] is None and bill["partner_machines"] is None and bill["managed_by_owner"] is False


async def test_attach_and_detach_an_existing_organization(client, db, auth_users):
    owner, boss, p = await make_partner(client, db)
    existing = await onboard(client, "Already Here")
    r = await client.post(f"{API}/admin/partners/{p['id']}/clients", json={"org_id": existing.org_id}, headers=owner.h)
    assert r.status_code == 200 and r.json()["client_count"] == 1
    r = await client.post(f"{API}/admin/partners/{p['id']}/clients", json={"org_id": existing.org_id}, headers=owner.h)
    assert r.status_code == 409 and r.json()["code"] == "ALREADY_MANAGED"
    assert (await client.get(f"{API}/org", headers=as_org(boss, existing.org_id))).status_code == 200  # staff gain access
    assert (await client.get(f"{API}/org", headers=existing.h)).status_code == 200  # its own admin keeps access
    listed = (await client.get(f"{API}/admin/orgs", headers=owner.h)).json()
    assert next(o for o in listed if o["id"] == existing.org_id)["partner_name"] == "SecureOps MSP"
    r = await client.delete(f"{API}/admin/partners/{p['id']}/clients/{existing.org_id}", headers=owner.h)
    assert r.status_code == 200 and r.json()["client_count"] == 0
    assert (await client.delete(f"{API}/admin/partners/{p['id']}/clients/{existing.org_id}", headers=owner.h)).status_code == 404
    assert (await client.get(f"{API}/org", headers=as_org(boss, existing.org_id))).status_code == 403
    assert (await client.post(f"{API}/admin/partners/{p['id']}/clients", json={"org_id": "00000000-0000-0000-0000-000000000000"}, headers=owner.h)).status_code == 404


# ---------------------------------------------------------------- the all-clients page


async def test_all_clients_page_and_csv(client, db, auth_users):
    _, boss, _ = await make_partner(client, db, pool=9)
    a = await new_client(client, boss, "=HYPERLINK(evil)")
    b = await new_client(client, boss, "Beta Clinic")
    await enrol(client, as_org(boss, b), "b-1")
    await enrol(client, as_org(boss, b), "b-2")
    ov = (await client.get(f"{API}/partner", headers=boss.h)).json()
    by_name = {c["name"]: c for c in ov["clients"]}
    assert by_name["Beta Clinic"]["machine_count"] == 2 and by_name["=HYPERLINK(evil)"]["machine_count"] == 0
    assert ov["partner"]["machines_used"] == 2 and ov["partner"]["machine_pool"] == 9
    r = await client.get(f"{API}/partner/clients.csv", headers=boss.h)
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv") and r.headers["cache-control"] == "no-store"
    text_ = r.content.decode("utf-8-sig")
    assert "'=HYPERLINK(evil)" in text_ and text_.splitlines()[0].startswith("client,machines,open_critical")
    assert a in {c["id"] for c in ov["clients"]}


async def test_client_limit(client, db, auth_users, monkeypatch):
    from app.routers import partners as router

    monkeypatch.setattr(router, "MAX_CLIENTS", 2)
    _, boss, _ = await make_partner(client, db)
    await new_client(client, boss, "One")
    await new_client(client, boss, "Two")
    r = await client.post(f"{API}/partner/clients", json={"name": "Three"}, headers=boss.h)
    assert r.status_code == 409 and r.json()["code"] == "CLIENT_LIMIT"
    assert (await client.post(f"{API}/partner/clients", json={"name": "   "}, headers=boss.h)).status_code in (400, 409)


async def test_partner_activity_log(client, db, auth_users):
    _, boss, _ = await make_partner(client, db)
    await new_client(client, boss, "Client A")
    await client.put(f"{API}/partner/branding", json={"brand_name": "Acme IT", "brand_color": "#112233", "hide_vras_credit": True}, headers=boss.h)
    log = (await client.get(f"{API}/partner/activity", headers=boss.h)).json()
    actions = [e["action"] for e in log]
    assert actions[:2] == ["branding.update", "client.create"] and "partner.create" in actions
    assert log[0]["actor_email"] == "boss@msp.example"


# ---------------------------------------------------------------- branding


async def test_branding_settings_and_logo(client, db, auth_users):
    _, boss, _ = await make_partner(client, db)
    a = await new_client(client, boss, "Client A")
    r = await client.put(f"{API}/partner/branding", json={"brand_name": " Acme IT ", "brand_color": "#1D4ED8", "hide_vras_credit": True}, headers=boss.h)
    assert r.status_code == 200
    assert r.json()["brand_name"] == "Acme IT" and r.json()["brand_color"] == "#1d4ed8" and r.json()["hide_vras_credit"] is True
    for bad in ("red", "#12345", "#gggggg", "1d4ed8"):
        assert (await client.put(f"{API}/partner/branding", json={"brand_name": None, "brand_color": bad, "hide_vras_credit": False}, headers=boss.h)).status_code == 400
    assert (await client.put(f"{API}/partner/branding", json={"brand_name": "x" * 61, "brand_color": None, "hide_vras_credit": False}, headers=boss.h)).status_code == 422
    # a body that leaves a field out (or is empty) is refused, so a partial call can never wipe the look
    before = (await client.get(f"{API}/partner/branding", headers=boss.h)).json()
    for partial in ({}, {"brand_name": "Only a name"}, {"hide_vras_credit": False}, {"brand_name": None, "brand_color": None}):
        assert (await client.put(f"{API}/partner/branding", json=partial, headers=boss.h)).status_code == 422
    assert (await client.get(f"{API}/partner/branding", headers=boss.h)).json() == before

    big = png(2000, 900)
    r = await client.post(f"{API}/partner/logo", content=big, headers={**boss.h, "Content-Type": "image/png"})
    assert r.status_code == 200 and r.json()["logo_data_url"].startswith("data:image/png;base64,")
    from PIL import Image
    import base64

    stored = Image.open(io.BytesIO(base64.b64decode(r.json()["logo_data_url"].split(",", 1)[1])))
    assert stored.format == "PNG" and stored.width <= 360 and stored.height <= 120  # shrunk to a small box, aspect kept
    assert abs(stored.width / stored.height - 2000 / 900) < 0.05

    # a client's members read the look through /branding
    b = (await client.get(f"{API}/branding", headers=as_org(boss, a))).json()
    assert b["managed_by"] == "SecureOps MSP" and b["brand_name"] == "Acme IT" and b["hide_vras_credit"] is True and b["logo_data_url"]

    jpeg = io.BytesIO()
    Image.new("RGB", (30, 30), (0, 80, 0)).save(jpeg, format="JPEG")
    assert (await client.post(f"{API}/partner/logo", content=jpeg.getvalue(), headers=boss.h)).status_code == 200
    gif = io.BytesIO()
    Image.new("P", (10, 10)).save(gif, format="GIF")
    for bad in (gif.getvalue(), b"not an image", b"<svg xmlns='http://www.w3.org/2000/svg'><script>1</script></svg>", b""):
        r = await client.post(f"{API}/partner/logo", content=bad, headers=boss.h)
        assert r.status_code == 400 and r.json()["code"] == "BAD_LOGO"
    r = await client.post(f"{API}/partner/logo", content=b"\x89PNG" + b"0" * (300 * 1024), headers=boss.h)
    assert r.status_code == 413 and r.json()["code"] == "LOGO_TOO_LARGE"

    r = await client.delete(f"{API}/partner/logo", headers=boss.h)
    assert r.status_code == 200 and r.json()["logo_data_url"] is None
    # clearing the fields empties the look completely
    await client.put(f"{API}/partner/branding", json={"brand_name": None, "brand_color": None, "hide_vras_credit": False}, headers=boss.h)
    b = (await client.get(f"{API}/branding", headers=as_org(boss, a))).json()
    assert b["brand_name"] is None and b["brand_color"] is None and b["hide_vras_credit"] is False


async def test_normalize_logo_rejects_decompression_bombs():
    from fastapi import HTTPException  # noqa: F401  (ApiError is not an HTTPException subclass here; keep the import list honest)

    from app.errors import ApiError

    from PIL import Image

    out = io.BytesIO()
    Image.new("1", (6000, 6000)).save(out, format="PNG", optimize=True)  # about 36 million pixels but tiny on disk
    with pytest.raises(ApiError) as exc:
        partners.normalize_logo(out.getvalue())
    assert exc.value.code == "BAD_LOGO"


async def test_branding_for_org_is_empty_until_something_is_set(client, db, auth_users):
    _, boss, _ = await make_partner(client, db)
    a = await new_client(client, boss, "Client A")
    async with db.connect() as conn:
        assert await partners.branding_for_org(conn, a) is None
    await client.put(f"{API}/partner/branding", json={"brand_name": None, "brand_color": None, "hide_vras_credit": True}, headers=boss.h)
    async with db.connect() as conn:
        br = await partners.branding_for_org(conn, a)
    assert br is not None and br.hide_credit is True and br.display_name == "SecureOps MSP" and br.accent == partners.DEFAULT_COLOR


# ---------------------------------------------------------------- documents


@pytest.fixture
def plain_pdf(monkeypatch):
    from reportlab import rl_config

    monkeypatch.setattr(rl_config, "pageCompression", 0)  # so the text can be found in the bytes


async def _pack(client, h) -> dict:
    r = await client.get(f"{API}/compliance/iso27001?days=90", headers=h)
    assert r.status_code == 200, r.text
    return r.json()


async def test_compliance_pdf_carries_the_partner_look(client, db, auth_users, plain_pdf):
    _, boss, _ = await make_partner(client, db)
    a = await new_client(client, boss, "Client A")
    h = as_org(boss, a)

    unbranded = (await client.get(f"{API}/compliance/iso27001/pdf", headers=h)).content
    assert b"VRAS evidence pack" in unbranded and b"Powered by VRAS" not in unbranded

    await client.put(f"{API}/partner/branding", json={"brand_name": "Acme IT", "brand_color": "#aa0000", "hide_vras_credit": False}, headers=boss.h)
    await client.post(f"{API}/partner/logo", content=png(), headers=boss.h)
    shown = (await client.get(f"{API}/compliance/iso27001/pdf", headers=h)).content
    assert shown.startswith(b"%PDF") and b"Acme IT evidence pack" in shown and b"Powered by VRAS" in shown
    assert b"VRAS evidence pack" not in shown and b"/Subtype /Image" in shown  # the logo is drawn
    import re

    assert re.search(rb"\.66\d* 0 0 rg", shown)  # the accent colour (#aa0000) is used for the title

    await client.put(f"{API}/partner/branding", json={"brand_name": "Acme IT", "brand_color": "#aa0000", "hide_vras_credit": True}, headers=boss.h)
    hidden = (await client.get(f"{API}/compliance/iso27001/pdf", headers=h)).content
    assert b"Acme IT evidence pack" in hidden and b"Powered by VRAS" not in hidden
    # the findings text still names VRAS where it describes what VRAS can show
    assert b"What VRAS can show" in hidden
    # the audit log line is unchanged
    assert any(e["action"] == "compliance.export" for e in (await client.get(f"{API}/org/audit", headers=h)).json()["items"])


async def test_insurer_pdf_carries_the_partner_look_but_not_the_signature(client, db, auth_users, plain_pdf, monkeypatch):
    import base64

    monkeypatch.setattr(get_settings(), "evidence_signing_key", base64.b64encode(b"k" * 32).decode())
    _, boss, _ = await make_partner(client, db)
    a = await new_client(client, boss, "Client A")
    h = as_org(boss, a)
    await client.put(f"{API}/partner/branding", json={"brand_name": "Acme IT", "brand_color": None, "hide_vras_credit": True}, headers=boss.h)
    r = await client.get(f"{API}/insurer-pack/pdf", headers=h)
    assert r.status_code == 200
    assert b"Acme IT insurer evidence summary" in r.content and b"Powered by VRAS" not in r.content
    assert b"Signed by VRAS" in r.content  # the signature always names who signed


async def test_pdf_builders_work_without_a_partner_and_with_a_hostile_name(client, db, auth_users, plain_pdf):
    _, boss, _ = await make_partner(client, db)
    a = await new_client(client, boss, "Client A")
    pack = await _pack(client, as_org(boss, a))
    assert compliance_files.pdf_bytes(pack).startswith(b"%PDF")
    nasty = Branding(partner_name="P", name="<b>&</b> Łódź ✓", color="#00ff00", logo=png(), hide_credit=False)
    out = compliance_files.pdf_bytes(pack, nasty)
    assert out.startswith(b"%PDF") and b"Powered by VRAS" in out
    assert branding_pdf.header(None) == [] and branding_pdf.header(Branding("P", None, "#00ff00", None, True)) == []


def test_report_email_carries_the_partner_look():
    row = SimpleNamespace(name="Weekly vulnerabilities", report_type="vulnerabilities")
    report = SimpleNamespace(rows=[1, 2, 3], truncated=False)
    url = "https://dash.example"
    subject, html, _ = report_schedules.build_message(row, None, report, url)
    assert subject.startswith("[VRAS] ") and "Powered by VRAS" not in html

    b = Branding(partner_name="SecureOps", name="Acme <IT>", color="#aa0000", logo=None, hide_credit=False)
    subject, html, filename = report_schedules.build_message(row, None, report, url, b)
    assert subject.startswith("[Acme <IT>] ") and "Acme &lt;IT&gt;" in html and "#aa0000" in html and "Powered by VRAS" in html
    assert filename.startswith("vras-")  # the file name is not rebranded: scripts that read it keep working

    hidden = Branding(partner_name="SecureOps", name=None, color=None, logo=None, hide_credit=True)
    subject, html, _ = report_schedules.build_message(row, None, report, url, hidden)
    assert subject.startswith("[SecureOps] ") and "Powered by VRAS" not in html


async def test_saved_report_email_uses_the_partner_look_end_to_end(client, db, auth_users, monkeypatch):
    sent = []

    async def fake(settings, to, subject, html, client=None, attachments=None):
        sent.append((subject, html))
        return True

    monkeypatch.setattr(report_schedules, "send_email", fake)
    monkeypatch.setattr(report_schedules, "email_configured", lambda s: True)
    _, boss, _ = await make_partner(client, db)
    a = await new_client(client, boss, "Client A")
    await client.put(f"{API}/partner/branding", json={"brand_name": "Acme IT", "brand_color": None, "hide_vras_credit": True}, headers=boss.h)
    member = await add_member(db, a, "viewer", email="reader@client.example")
    h = as_org(boss, a)
    r = await client.post(
        f"{API}/saved-reports",
        json={"name": "Weekly", "report_type": "vulnerabilities", "frequency": "daily", "recipients": ["reader@client.example"]},
        headers=h,
    )
    assert r.status_code == 201, r.text
    r = await client.post(f"{API}/saved-reports/{r.json()['id']}/send", headers=h)
    assert r.status_code == 200 and r.json()["ok"] is True, r.text
    assert sent[0][0].startswith("[Acme IT] Weekly") and "Powered by VRAS" not in sent[0][1]
    assert member.id and auth(boss.token)
