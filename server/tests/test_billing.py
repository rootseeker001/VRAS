"""Paddle billing: webhook signature, plan changes from subscription events, checkout and portal."""

import json
import time
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text

from app.config import get_settings
from app.services import paddle
from tests.helpers import User, add_member, onboard, register_machine

API = "/api/v1"
SECRET = "pdl_ntfset_test_secret"
PRO_M, PRO_Y = "pri_pro_month", "pri_pro_year"


@pytest.fixture
def billing(monkeypatch):
    s = get_settings()
    for k, v in {
        "paddle_api_key": "pdl_test_key", "paddle_webhook_secret": SECRET, "paddle_client_token": "test_client",
        "paddle_price_pro_monthly": PRO_M, "paddle_price_pro_yearly": PRO_Y, "paddle_env": "sandbox",
    }.items():  # fmt: skip
        monkeypatch.setattr(s, k, v)
    paddle._price_cache.clear()
    return s


def sub_event(org_id, *, status="active", sub="sub_1", cust="ctm_1", price=PRO_M, interval="month", event_id=None,
              occurred=None, event_type="subscription.created", change=None, custom=True) -> dict:  # fmt: skip
    occurred = occurred or datetime.now(UTC)
    return {
        "event_id": event_id or f"evt_{uuid.uuid4().hex}",
        "event_type": event_type,
        "occurred_at": occurred.isoformat(),
        "data": {
            "id": sub, "status": status, "customer_id": cust,
            "custom_data": {"org_id": str(org_id)} if custom else None,
            "items": [{"price": {"id": price}, "quantity": 1}],
            "billing_cycle": {"interval": interval, "frequency": 1},
            "current_billing_period": {"starts_at": occurred.isoformat(), "ends_at": (occurred + timedelta(days=30)).isoformat()},
            "scheduled_change": change,
        },
    }  # fmt: skip


async def deliver(client, event: dict, *, secret=SECRET, ts=None, header=None):
    raw = json.dumps(event).encode()
    sig = header if header is not None else paddle.sign(secret, raw, ts)
    return await client.post(f"{API}/billing/webhook", content=raw, headers={"Paddle-Signature": sig, "Content-Type": "application/json"})


async def org_row(db, org_id):
    async with db.connect() as conn:
        return (await conn.execute(text("SELECT * FROM organizations WHERE id = :o"), {"o": org_id})).one()


# ------------------------------------------------------------------ signature


def test_signature_accepts_valid_and_rejects_tampering_and_replays():
    body = b'{"a":1}'
    header = paddle.sign(SECRET, body)
    assert paddle.verify_signature(SECRET, header, body, 300)
    assert not paddle.verify_signature(SECRET, header, b'{"a":2}', 300)  # body changed
    assert not paddle.verify_signature("other", header, body, 300)  # wrong secret
    assert not paddle.verify_signature(SECRET, paddle.sign(SECRET, body, int(time.time()) - 3600), body, 300)  # replayed
    assert not paddle.verify_signature(SECRET, None, body, 300)
    assert not paddle.verify_signature(SECRET, "garbage", body, 300)
    assert not paddle.verify_signature("", header, body, 300)  # no secret configured never verifies
    # during secret rotation Paddle sends two h1 values; either may match
    good = header.split(";h1=")[1]
    assert paddle.verify_signature(SECRET, f"{header.split(';')[0]};h1={'0' * 64};h1={good}", body, 300)


# ------------------------------------------------------------------ webhook -> plan


async def test_subscription_lifecycle_changes_plan_and_limits(client, db, billing):
    a = await onboard(client)
    assert (await org_row(db, a.org_id)).max_agents == 5

    r = await deliver(client, sub_event(a.org_id))
    assert r.status_code == 200 and r.json()["outcome"].startswith("applied")
    async with db.connect() as conn:  # the event log records which organization each webhook belonged to
        logged = (await conn.execute(text("SELECT org_id, outcome FROM paddle_events"))).one()
    assert str(logged.org_id) == a.org_id and logged.outcome.startswith("applied")
    o = await org_row(db, a.org_id)
    assert (o.plan, o.max_agents, o.billing_status, o.billing_interval) == ("pro", 50, "active", "month")
    assert o.paddle_customer_id == "ctm_1" and o.paddle_subscription_id == "sub_1" and o.billing_period_end is not None

    # a failed payment keeps the paid plan
    await deliver(client, sub_event(a.org_id, status="past_due", event_type="subscription.past_due"))
    o = await org_row(db, a.org_id)
    assert (o.plan, o.billing_status) == ("pro", "past_due")

    # cancel at period end is only a scheduled change: still pro, but the date is shown
    effective = datetime.now(UTC) + timedelta(days=10)
    await deliver(client, sub_event(a.org_id, event_type="subscription.updated", change={"action": "cancel", "effective_at": effective.isoformat()}))
    o = await org_row(db, a.org_id)
    assert o.plan == "pro" and o.billing_cancel_at is not None

    # the subscription ends: back to the free plan, data kept
    await deliver(client, sub_event(a.org_id, status="canceled", event_type="subscription.canceled"))
    o = await org_row(db, a.org_id)
    assert (o.plan, o.max_agents, o.billing_status) == ("free", 5, "canceled")

    actions = [e["action"] for e in (await client.get(f"{API}/org/audit", headers=a.h)).json()["items"]]
    assert actions.count("billing.subscription") == 4


async def test_new_limit_is_enforced_when_subscription_ends(client, db, billing):
    a = await onboard(client)
    await deliver(client, sub_event(a.org_id))
    for i in range(6):  # 6 machines is fine on pro, over the free limit of 5
        await register_machine(client, a, f"host-{i}")
    await deliver(client, sub_event(a.org_id, status="canceled", event_type="subscription.canceled"))
    tok = (await client.post(f"{API}/org/tokens", headers=a.h)).json()["org_token"]
    r = await client.post(f"{API}/agents/register", json={"org_token": tok, "hostname": "x", "os_type": "linux"})
    assert r.status_code == 403 and r.json()["code"] == "AGENT_LIMIT_REACHED"
    # existing machines are not deleted
    assert len((await client.get(f"{API}/machines", headers=a.h)).json()["items"]) == 6


async def test_duplicate_stale_and_foreign_events_are_ignored(client, db, billing):
    a = await onboard(client)
    created = sub_event(a.org_id)
    assert (await deliver(client, created)).json()["outcome"].startswith("applied")
    assert (await deliver(client, created)).json()["outcome"] == "duplicate"  # Paddle retried

    # an old event that arrives late must not undo newer state
    old = sub_event(a.org_id, status="canceled", event_type="subscription.canceled", occurred=datetime.now(UTC) - timedelta(days=2))
    assert "older" in (await deliver(client, old)).json()["outcome"]
    assert (await org_row(db, a.org_id)).plan == "pro"

    # the end of a *previous* subscription does not downgrade an org that moved to a new one
    await deliver(client, sub_event(a.org_id, sub="sub_2", event_type="subscription.created"))
    r = await deliver(client, sub_event(a.org_id, sub="sub_1", status="canceled", event_type="subscription.canceled"))
    assert "not the current" in r.json()["outcome"]
    o = await org_row(db, a.org_id)
    assert (o.plan, o.paddle_subscription_id) == ("pro", "sub_2")


async def test_unknown_org_unknown_price_and_other_events(client, db, billing):
    a = await onboard(client)
    r = await deliver(client, sub_event(uuid.uuid4()))  # an org we do not have
    assert r.status_code == 200 and "unknown organization" in r.json()["outcome"]
    r = await deliver(client, sub_event(a.org_id, price="pri_something_else"))
    assert "unknown price" in r.json()["outcome"] and (await org_row(db, a.org_id)).plan == "free"
    r = await deliver(client, {"event_id": "evt_x", "event_type": "customer.updated", "occurred_at": datetime.now(UTC).isoformat(), "data": {}})
    assert r.status_code == 200 and "not a subscription" in r.json()["outcome"]
    # later events find the org by subscription id even when custom_data is missing
    await deliver(client, sub_event(a.org_id))
    r = await deliver(client, sub_event(a.org_id, status="canceled", event_type="subscription.canceled", custom=False))
    assert (await org_row(db, a.org_id)).plan == "free"


async def test_enterprise_plan_is_never_overwritten_by_a_subscription(client, db, billing):
    a = await onboard(client)
    async with db.begin() as conn:
        await conn.execute(text("UPDATE organizations SET plan = 'enterprise', max_agents = 500 WHERE id = :o"), {"o": a.org_id})
    await deliver(client, sub_event(a.org_id))
    await deliver(client, sub_event(a.org_id, status="canceled", event_type="subscription.canceled"))
    o = await org_row(db, a.org_id)
    assert (o.plan, o.max_agents) == ("enterprise", 500)


async def test_webhook_rejects_bad_signature_and_works_only_when_configured(client, db, billing, monkeypatch):
    a = await onboard(client)
    ev = sub_event(a.org_id)
    assert (await deliver(client, ev, secret="wrong")).status_code == 400
    assert (await deliver(client, ev, ts=int(time.time()) - 7200)).status_code == 400
    assert (await deliver(client, ev, header="")).status_code == 400
    raw = b"not json"
    r = await client.post(f"{API}/billing/webhook", content=raw, headers={"Paddle-Signature": paddle.sign(SECRET, raw)})
    assert r.status_code == 400 and r.json()["code"] == "BAD_PAYLOAD"
    assert (await org_row(db, a.org_id)).plan == "free"  # nothing applied by any rejected call
    monkeypatch.setattr(billing, "paddle_webhook_secret", "")
    assert (await deliver(client, ev)).status_code == 503


async def test_billing_notices_go_to_admins(client, db, billing, monkeypatch):
    sent = []

    async def fake_send(settings, to, subject, html, client=None):
        sent.append((to, subject))
        return True

    monkeypatch.setattr(paddle, "send_email", fake_send)
    a = await onboard(client)
    async with db.begin() as conn:
        await conn.execute(text("UPDATE org_members SET email = 'admin@example.com' WHERE org_id = :o"), {"o": a.org_id})
    await deliver(client, sub_event(a.org_id))
    assert sent == []  # a successful subscription needs no warning
    await deliver(client, sub_event(a.org_id, status="past_due", event_type="subscription.past_due"))
    await deliver(client, sub_event(a.org_id, status="past_due", event_type="subscription.updated"))  # same state again
    await deliver(client, sub_event(a.org_id, status="canceled", event_type="subscription.canceled"))
    assert [s for _, s in sent] == [f"Payment problem for {'Acme Corp'} on VRAS", "Your VRAS subscription for Acme Corp has ended"]
    assert sent[0][0] == ["admin@example.com"]


# ------------------------------------------------------------------ checkout, portal, status


async def test_billing_status_for_each_role(client, db, billing, monkeypatch):
    async def fake_price(settings, pid, client=None):
        return {"amount": "29.00" if pid == PRO_M else "290.00", "currency": "USD"}

    monkeypatch.setattr(paddle, "price_display", fake_price)
    a = await onboard(client)
    viewer = await add_member(db, a.org_id, "viewer")
    await register_machine(client, a, "web-01")

    b = (await client.get(f"{API}/billing", headers=viewer.h)).json()
    assert (b["plan"], b["max_agents"], b["machine_count"], b["can_manage"]) == ("free", 5, 1, False)
    assert b["billing_enabled"] and b["client_token"] == "test_client" and b["environment"] == "sandbox"
    assert b["prices"] == [{"interval": "month", "amount": "29.00", "currency": "USD"}, {"interval": "year", "amount": "290.00", "currency": "USD"}]
    assert b["has_subscription"] is False and b["pro_machines"] == 50

    await deliver(client, sub_event(a.org_id))
    b = (await client.get(f"{API}/billing", headers=a.h)).json()
    assert (b["plan"], b["status"], b["interval"], b["can_manage"], b["has_subscription"]) == ("pro", "active", "month", True, True)
    assert (await client.get(f"{API}/billing")).status_code == 401


async def test_billing_disabled_without_keys(client, db, monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "paddle_api_key", "")
    a = await onboard(client)
    b = (await client.get(f"{API}/billing", headers=a.h)).json()
    assert b["billing_enabled"] is False and b["prices"] == []
    r = await client.post(f"{API}/billing/checkout", json={"interval": "month"}, headers=a.h)
    assert r.status_code == 503 and r.json()["code"] == "BILLING_NOT_CONFIGURED"


async def test_checkout_creates_a_transaction_for_this_org_only(client, db, billing, monkeypatch):
    calls = []

    async def fake_txn(settings, pid, org_id, client=None):
        calls.append((pid, org_id))
        return {"id": "txn_123"}

    monkeypatch.setattr(paddle, "create_transaction", fake_txn)
    a = await onboard(client)
    r = await client.post(f"{API}/billing/checkout", json={"interval": "year"}, headers=a.h)
    assert r.status_code == 200 and r.json() == {"transaction_id": "txn_123", "environment": "sandbox", "client_token": "test_client"}
    assert calls == [(PRO_Y, uuid.UUID(a.org_id))]  # the org comes from the login, never from the request body

    analyst = await add_member(db, a.org_id, "analyst")
    assert (await client.post(f"{API}/billing/checkout", json={}, headers=analyst.h)).status_code == 403
    assert (await client.post(f"{API}/billing/checkout", json={"interval": "week"}, headers=a.h)).status_code == 422

    await deliver(client, sub_event(a.org_id))
    r = await client.post(f"{API}/billing/checkout", json={}, headers=a.h)
    assert r.status_code == 409 and r.json()["code"] == "ALREADY_SUBSCRIBED"


async def test_checkout_refused_for_hand_managed_enterprise(client, db, billing, monkeypatch):
    a = await onboard(client)
    async with db.begin() as conn:
        await conn.execute(text("UPDATE organizations SET plan = 'enterprise' WHERE id = :o"), {"o": a.org_id})
    r = await client.post(f"{API}/billing/checkout", json={}, headers=a.h)
    assert r.status_code == 409 and r.json()["code"] == "MANAGED_BY_OWNER"
    assert (await client.get(f"{API}/billing", headers=a.h)).json()["managed_by_owner"] is True


async def test_portal_link(client, db, billing, monkeypatch):
    async def fake_portal(settings, customer_id, subscription_id, client=None):
        return f"https://customer-portal.paddle.com/{customer_id}/{subscription_id}"

    monkeypatch.setattr(paddle, "create_portal_session", fake_portal)
    a = await onboard(client)
    r = await client.post(f"{API}/billing/portal", headers=a.h)
    assert r.status_code == 409 and r.json()["code"] == "NO_SUBSCRIPTION"
    await deliver(client, sub_event(a.org_id))
    r = await client.post(f"{API}/billing/portal", headers=a.h)
    assert r.json() == {"url": "https://customer-portal.paddle.com/ctm_1/sub_1"}
    viewer = await add_member(db, a.org_id, "viewer")
    assert (await client.post(f"{API}/billing/portal", headers=viewer.h)).status_code == 403


async def test_owner_console_shows_billing_status(client, db, billing):
    a = await onboard(client)
    await deliver(client, sub_event(a.org_id, status="past_due", event_type="subscription.past_due"))
    owner = User(email="owner@example.com")
    async with db.begin() as conn:
        await conn.execute(text("INSERT INTO platform_admins (user_id, email) VALUES (:u, :e)"), {"u": owner.id, "e": owner.email})
    orgs = (await client.get(f"{API}/admin/orgs", headers=owner.h)).json()
    assert orgs[0]["billing_status"] == "past_due" and orgs[0]["plan"] == "pro"


# ------------------------------------------------------------------ the actual Paddle API calls


def _mock(handler):
    import httpx

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_api_calls_use_the_right_host_auth_and_body(billing):
    import httpx

    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, str(request.url), request.headers["authorization"], json.loads(request.content) if request.content else None))
        if request.url.path == "/transactions":
            return httpx.Response(201, json={"data": {"id": "txn_9", "checkout": {"url": "https://x"}}})
        if request.url.path.endswith("/portal-sessions"):
            return httpx.Response(201, json={"data": {"urls": {"general": {"overview": "https://customer-portal.paddle.com/cpl_1"}}}})
        return httpx.Response(200, json={"data": {"unit_price": {"amount": "2900", "currency_code": "USD"}}})

    org = uuid.uuid4()
    async with _mock(handler) as c:
        txn = await paddle.create_transaction(billing, PRO_M, org, c)
        url = await paddle.create_portal_session(billing, "ctm_1", "sub_1", c)
        shown = await paddle.price_display(billing, PRO_M, c)
    assert txn["id"] == "txn_9" and url.endswith("cpl_1") and shown == {"amount": "29.00", "currency": "USD"}
    method, full, auth_header, body = seen[0]
    assert (method, full) == ("POST", "https://sandbox-api.paddle.com/transactions") and auth_header == "Bearer pdl_test_key"
    assert body == {"items": [{"price_id": PRO_M, "quantity": 1}], "custom_data": {"org_id": str(org)}, "collection_mode": "automatic"}
    assert seen[1][1] == "https://sandbox-api.paddle.com/customers/ctm_1/portal-sessions" and seen[1][3] == {"subscription_ids": ["sub_1"]}


async def test_live_environment_uses_the_live_host(billing, monkeypatch):
    import httpx

    monkeypatch.setattr(billing, "paddle_env", "live")
    hosts = []

    def handler(request: httpx.Request) -> httpx.Response:
        hosts.append(request.url.host)
        return httpx.Response(201, json={"data": {"id": "txn_1"}})

    async with _mock(handler) as c:
        await paddle.create_transaction(billing, PRO_M, uuid.uuid4(), c)
    assert hosts == ["api.paddle.com"]


async def test_paddle_errors_become_a_clean_502(billing):
    import httpx

    from app.errors import ApiError

    def refuse(request):
        return httpx.Response(403, json={"error": {"code": "forbidden"}})

    def down(request):
        raise httpx.ConnectError("boom")

    for handler in (refuse, down):
        async with _mock(handler) as c:
            with pytest.raises(ApiError) as exc:
                await paddle.create_transaction(billing, PRO_M, uuid.uuid4(), c)
        assert exc.value.status_code == 502 and exc.value.code == "BILLING_UNAVAILABLE"
    paddle._price_cache.clear()
    async with _mock(refuse) as c:
        assert await paddle.price_display(billing, PRO_M, c) is None  # the page still loads without prices
