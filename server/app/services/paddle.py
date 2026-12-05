"""Paddle Billing: webhook verification, the few API calls we make, and turning subscription events into plan changes.

Paddle is the Merchant of Record: it takes the card, charges and remits tax, sends invoices and handles refunds.
We never see card data. We only (a) create a checkout for an organization, (b) open Paddle's customer portal for it,
and (c) listen to Paddle's webhooks to learn which plan the organization is on.
"""

import hashlib
import hmac
import json
import logging
import time
from datetime import UTC, datetime
from html import escape
from uuid import UUID

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.config import Settings
from app.errors import ApiError
from app.services import audit
from app.services.notifier import send_email

log = logging.getLogger(__name__)

API_BASE = {"sandbox": "https://sandbox-api.paddle.com", "live": "https://api.paddle.com"}
HTTP_TIMEOUT = 15

# Subscription states that keep the paid plan. past_due keeps it too: Paddle retries the card for a while
# and we would rather warn the customer than lock them out the first day a card fails.
PAID_STATES = {"active", "trialing", "past_due"}
SUBSCRIPTION_EVENTS = {
    "subscription.created",
    "subscription.activated",
    "subscription.trialing",
    "subscription.updated",
    "subscription.past_due",
    "subscription.paused",
    "subscription.resumed",
    "subscription.canceled",
}


def billing_enabled(settings: Settings) -> bool:
    """Checkout needs the API key and at least one price. (Webhooks only need the secret.)"""
    return bool(settings.paddle_api_key and (settings.paddle_price_pro_monthly or settings.paddle_price_pro_yearly))


def price_id(settings: Settings, interval: str) -> str:
    return settings.paddle_price_pro_yearly if interval == "year" else settings.paddle_price_pro_monthly


def plan_for_price(settings: Settings, pid: str | None) -> str | None:
    if pid and pid in (settings.paddle_price_pro_monthly, settings.paddle_price_pro_yearly):
        return "pro"
    return None


def machines_for_plan(settings: Settings, plan: str) -> int:
    return settings.plan_pro_machines if plan == "pro" else settings.plan_free_machines


# ---------------------------------------------------------------- webhook signature


def verify_signature(secret: str, header: str | None, raw_body: bytes, tolerance: int, now: float | None = None) -> bool:
    """Paddle-Signature is `ts=<unix>;h1=<hex>`: HMAC-SHA256 of `<ts>:<raw body>` keyed with the destination secret.

    Several h1 values appear while a secret is being rotated; any one matching is enough. Old timestamps are
    refused so a captured request cannot be replayed later.
    """
    if not secret or not header:
        return False
    parts = [p.strip() for p in header.split(";")]
    ts = next((p[3:] for p in parts if p.startswith("ts=")), "")
    signatures = [p[3:] for p in parts if p.startswith("h1=")]
    if not ts.isdigit() or not signatures:
        return False
    if abs((now if now is not None else time.time()) - int(ts)) > tolerance:
        return False
    expected = hmac.new(secret.encode(), ts.encode() + b":" + raw_body, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected, s) for s in signatures)


def sign(secret: str, raw_body: bytes, ts: int | None = None) -> str:
    """Build a valid header (used by the tests and handy for a manual curl)."""
    ts = ts if ts is not None else int(time.time())
    digest = hmac.new(secret.encode(), str(ts).encode() + b":" + raw_body, hashlib.sha256).hexdigest()
    return f"ts={ts};h1={digest}"


# ---------------------------------------------------------------- Paddle API


async def _call(settings: Settings, method: str, path: str, json_body: dict | None = None, client: httpx.AsyncClient | None = None) -> dict:
    if not settings.paddle_api_key:
        raise ApiError(503, "BILLING_NOT_CONFIGURED", "Billing is not enabled yet")
    base = API_BASE.get(settings.paddle_env, API_BASE["sandbox"])
    headers = {"Authorization": f"Bearer {settings.paddle_api_key}", "Paddle-Version": "1"}
    try:
        if client is not None:
            resp = await client.request(method, base + path, json=json_body, headers=headers)
        else:
            async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as c:
                resp = await c.request(method, base + path, json=json_body, headers=headers)
    except httpx.HTTPError as exc:
        log.error("Paddle %s %s failed: %s", method, path, exc)
        raise ApiError(502, "BILLING_UNAVAILABLE", "The billing provider is not reachable right now. Try again in a minute.") from exc
    if resp.status_code >= 400:
        log.error("Paddle %s %s -> %s %s", method, path, resp.status_code, resp.text[:500])
        raise ApiError(502, "BILLING_UNAVAILABLE", "The billing provider refused the request. The owner has been notified in the logs.")
    return resp.json().get("data", {})


async def create_transaction(settings: Settings, pid: str, org_id: UUID, client: httpx.AsyncClient | None = None) -> dict:
    """A checkout for one price. custom_data.org_id is copied by Paddle to the subscription it creates,
    which is how a later webhook finds the organization (the browser cannot choose it)."""
    body = {"items": [{"price_id": pid, "quantity": 1}], "custom_data": {"org_id": str(org_id)}, "collection_mode": "automatic"}
    return await _call(settings, "POST", "/transactions", body, client)


async def create_portal_session(settings: Settings, customer_id: str, subscription_id: str | None, client: httpx.AsyncClient | None = None) -> str:
    body = {"subscription_ids": [subscription_id]} if subscription_id else {}
    data = await _call(settings, "POST", f"/customers/{customer_id}/portal-sessions", body, client)
    url = ((data.get("urls") or {}).get("general") or {}).get("overview")
    if not url:
        raise ApiError(502, "BILLING_UNAVAILABLE", "The billing provider returned no portal link")
    return url


_price_cache: dict[str, tuple[float, dict | None]] = {}


async def price_display(settings: Settings, pid: str, client: httpx.AsyncClient | None = None) -> dict | None:
    """{amount: '29.00', currency: 'USD'} for a price, cached for an hour. None when Paddle cannot be asked."""
    if not pid or not settings.paddle_api_key:
        return None
    hit = _price_cache.get(pid)
    if hit and time.time() - hit[0] < 3600:
        return hit[1]
    try:
        data = await _call(settings, "GET", f"/prices/{pid}", None, client)
        unit = data.get("unit_price") or {}
        minor = int(unit["amount"])
        result = {"amount": f"{minor / 100:.2f}", "currency": unit.get("currency_code", "USD")}
    except (ApiError, KeyError, ValueError, TypeError):
        result = None
    _price_cache[pid] = (time.time(), result)
    return result


# ---------------------------------------------------------------- webhook -> plan


def _parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC)
    except ValueError:
        return None


async def _find_org(conn: AsyncConnection, data: dict):
    org_id = (data.get("custom_data") or {}).get("org_id")
    if org_id:
        try:
            row = (await conn.execute(text("SELECT * FROM organizations WHERE id = :o"), {"o": UUID(str(org_id))})).first()
            if row is not None:
                return row
        except ValueError:
            pass
    for column, value in (("paddle_subscription_id", data.get("id")), ("paddle_customer_id", data.get("customer_id"))):
        if value:
            row = (await conn.execute(text(f"SELECT * FROM organizations WHERE {column} = :v"), {"v": value})).first()  # noqa: S608 (column is a literal above)
            if row is not None:
                return row
    return None


async def _admin_emails(conn: AsyncConnection, org_id) -> list[str]:
    rows = await conn.execute(
        text("SELECT email FROM org_members WHERE org_id = :o AND role = 'admin' AND email IS NOT NULL"), {"o": org_id}
    )
    return [r.email for r in rows]


async def handle_event(conn: AsyncConnection, settings: Settings, event: dict) -> str:
    """Apply one verified webhook. Returns a short outcome word for the events table.

    Runs inside the request's transaction: if anything raises, nothing (including the dedupe row) is kept,
    Paddle gets an error and tries again later.
    """
    event_id = event.get("event_id")
    event_type = event.get("event_type", "")
    if not event_id:
        return "ignored: no event_id"
    occurred_at = _parse_time(event.get("occurred_at"))
    data = event.get("data") or {}

    inserted = (
        await conn.execute(
            text(
                """INSERT INTO paddle_events (event_id, event_type, occurred_at) VALUES (:i, :t, :o)
                   ON CONFLICT (event_id) DO NOTHING RETURNING event_id"""
            ),
            {"i": event_id, "t": event_type, "o": occurred_at},
        )
    ).first()
    if inserted is None:
        return "duplicate"

    outcome = await _apply(conn, settings, event_id, event_type, data, occurred_at)
    await conn.execute(text("UPDATE paddle_events SET outcome = :x WHERE event_id = :i"), {"x": outcome[:200], "i": event_id})
    return outcome


async def _apply(conn: AsyncConnection, settings: Settings, event_id: str, event_type: str, data: dict, occurred_at: datetime | None) -> str:
    if event_type not in SUBSCRIPTION_EVENTS:
        return "ignored: not a subscription event"
    org = await _find_org(conn, data)
    if org is None:
        log.warning("Paddle %s for unknown organization (subscription %s)", event_type, data.get("id"))
        return "ignored: unknown organization"
    await conn.execute(text("UPDATE paddle_events SET org_id = :o WHERE event_id = :i"), {"o": org.id, "i": event_id})

    status = data.get("status")
    sub_id = data.get("id")
    if status not in ("active", "trialing", "past_due", "paused", "canceled"):
        return f"ignored: status {status}"

    # A late event older than what we already applied would undo newer state.
    if occurred_at and org.billing_event_at and occurred_at < org.billing_event_at:
        return "ignored: older than applied state"
    # Events about a previous subscription must not touch an organization that has moved to a new one.
    if org.paddle_subscription_id and org.paddle_subscription_id != sub_id and status not in PAID_STATES:
        return "ignored: not the current subscription"

    items = data.get("items") or []
    pid = ((items[0].get("price") or {}).get("id") if items else None) or None
    plan_from_price = plan_for_price(settings, pid)
    if status in PAID_STATES and plan_from_price is None:
        log.error("Paddle subscription %s uses price %s which is not configured as a VRAS plan", sub_id, pid)
        return "ignored: unknown price"

    cycle = (data.get("billing_cycle") or {}).get("interval")
    interval = cycle if cycle in ("month", "year") else None
    period_end = _parse_time((data.get("current_billing_period") or {}).get("ends_at"))
    change = data.get("scheduled_change") or {}
    cancel_at = _parse_time(change.get("effective_at")) if change.get("action") == "cancel" else None

    paid = status in PAID_STATES
    manual_plan = org.plan == "enterprise"  # a hand-managed enterprise deal is never overwritten by a card subscription
    new_plan = org.plan if manual_plan else ("pro" if paid else "free")
    new_max = org.max_agents if manual_plan else machines_for_plan(settings, new_plan)

    await conn.execute(
        text(
            """UPDATE organizations SET
                 plan = :plan, max_agents = :max, billing_status = :st, billing_interval = :iv,
                 billing_period_end = :pe, billing_cancel_at = :ca, billing_event_at = :ev,
                 paddle_customer_id = COALESCE(:cust, paddle_customer_id),
                 paddle_subscription_id = :sub, updated_at = NOW()
               WHERE id = :o"""
        ),
        {
            "plan": new_plan, "max": new_max, "st": status, "iv": interval, "pe": period_end, "ca": cancel_at,
            "ev": occurred_at or datetime.now(UTC), "cust": data.get("customer_id"), "sub": sub_id, "o": org.id,
        },
    )  # fmt: skip
    await audit.record(
        conn, org.id, None, "Paddle", "billing.subscription", sub_id,
        {"event": event_type, "status": status, "plan": new_plan, "interval": interval},
    )  # fmt: skip

    changed = org.billing_status != status
    if changed and status in ("past_due", "canceled"):
        await _notify(conn, settings, org, status, period_end)
    return f"applied: {status} -> {new_plan}"


async def _notify(conn: AsyncConnection, settings: Settings, org, status: str, period_end: datetime | None) -> None:
    """Best effort: a failed e-mail must never fail the webhook."""
    try:
        to = await _admin_emails(conn, org.id)
        name = escape(org.name)
        base = settings.dashboard_url.rstrip("/") if settings.dashboard_url else ""
        link = f'<p><a href="{escape(base)}/settings">Open billing settings</a></p>' if base else ""
        if status == "past_due":
            subject = f"Payment problem for {org.name} on VRAS"
            html = (
                f"<p>The latest payment for <b>{name}</b> did not go through. Your plan stays active while the payment "
                "provider retries the card. Please update your payment method to avoid losing the paid plan.</p>" + link
            )
        else:
            subject = f"Your VRAS subscription for {org.name} has ended"
            html = (
                f"<p>The subscription for <b>{name}</b> has ended and the organization is back on the free plan "
                f"({settings.plan_free_machines} machines). Your data is kept. You can subscribe again at any time.</p>" + link
            )
        await send_email(settings, to, subject, html)
    except Exception:  # noqa: BLE001
        log.exception("Could not send the billing notice for organization %s", org.id)


def event_from_body(raw: bytes) -> dict | None:
    try:
        event = json.loads(raw)
    except ValueError:
        return None
    return event if isinstance(event, dict) else None
