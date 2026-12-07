"""Subscription billing through Paddle: plan status, checkout, customer portal and the webhook."""

import logging

from fastapi import APIRouter, Depends, Request
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.config import get_settings
from app.db import get_conn
from app.deps import OrgCtx, require_role
from app.errors import ApiError
from app.schemas.api import BillingOut, BillingPrice, CheckoutOut, CheckoutRequest, PortalOut
from app.services import audit, paddle

log = logging.getLogger(__name__)

router = APIRouter(tags=["Billing"])


async def _org_billing(conn: AsyncConnection, org_id):
    return (
        await conn.execute(
            text(
                """SELECT o.plan, o.max_agents, o.billing_status, o.billing_interval, o.billing_period_end,
                          o.billing_cancel_at, o.paddle_customer_id, o.paddle_subscription_id, o.partner_id,
                          p.name AS partner_name, p.machine_pool AS partner_pool,
                          (SELECT count(*) FROM agents a WHERE a.org_id = o.id AND a.is_active) AS machines,
                          (SELECT count(*) FROM agents a JOIN organizations x ON x.id = a.org_id
                           WHERE x.partner_id = o.partner_id AND a.is_active) AS partner_machines
                   FROM organizations o LEFT JOIN partners p ON p.id = o.partner_id WHERE o.id = :o"""
            ),
            {"o": org_id},
        )
    ).one()


@router.get("/billing", response_model=BillingOut)
async def get_billing(
    org: OrgCtx = Depends(require_role("viewer")), conn: AsyncConnection = Depends(get_conn, scope="function")
) -> BillingOut:
    """Current plan, usage and (when billing is on) the prices to show on the upgrade buttons."""
    s = get_settings()
    r = await _org_billing(conn, org.org_id)
    enabled = paddle.billing_enabled(s)
    prices: list[BillingPrice] = []
    if enabled:
        for interval in ("month", "year"):
            pid = paddle.price_id(s, interval)
            if pid:
                shown = await paddle.price_display(s, pid)
                prices.append(BillingPrice(interval=interval, amount=shown["amount"] if shown else None, currency=shown["currency"] if shown else None))
    pooled = r.partner_id is not None
    return BillingOut(
        plan=r.plan,
        max_agents=r.partner_pool if pooled else r.max_agents,
        machine_count=r.machines,
        free_machines=s.plan_free_machines,
        pro_machines=s.plan_pro_machines,
        status=r.billing_status,
        interval=r.billing_interval,
        period_end=r.billing_period_end,
        cancel_at=r.billing_cancel_at,
        billing_enabled=enabled,
        can_manage=org.role == "admin",
        has_subscription=bool(r.paddle_subscription_id and r.billing_status in paddle.PAID_STATES),
        managed_by_owner=r.plan == "enterprise" or pooled,
        partner_name=r.partner_name if pooled else None,
        partner_machines=r.partner_machines if pooled else None,
        environment=s.paddle_env,
        client_token=s.paddle_client_token or None,
        prices=prices,
    )


@router.post("/billing/checkout", response_model=CheckoutOut)
async def start_checkout(
    body: CheckoutRequest,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> CheckoutOut:
    """Create a Paddle transaction for this organization. The browser then opens it with Paddle.js."""
    s = get_settings()
    if not paddle.billing_enabled(s) or not s.paddle_client_token:
        raise ApiError(503, "BILLING_NOT_CONFIGURED", "Billing is not enabled yet. Contact the VRAS owner to upgrade.")
    pid = paddle.price_id(s, body.interval)
    if not pid:
        raise ApiError(400, "PRICE_NOT_AVAILABLE", f"There is no {body.interval}ly price configured")
    r = await _org_billing(conn, org.org_id)
    if r.partner_id is not None:
        raise ApiError(409, "MANAGED_BY_PARTNER", f"This organization is managed by {r.partner_name}. Machines come from their shared pool.")
    if r.plan == "enterprise":
        raise ApiError(409, "MANAGED_BY_OWNER", "This organization's plan is managed by the VRAS owner. Contact them to change it.")
    if r.paddle_subscription_id and r.billing_status in paddle.PAID_STATES:
        raise ApiError(409, "ALREADY_SUBSCRIBED", "This organization already has a subscription. Use Manage billing to change it.")
    txn = await paddle.create_transaction(s, pid, org.org_id)
    if not txn.get("id"):
        raise ApiError(502, "BILLING_UNAVAILABLE", "The billing provider returned no checkout")
    await audit.record(conn, org.org_id, org.user_id, org.email, "billing.checkout_started", txn["id"], {"interval": body.interval})
    return CheckoutOut(transaction_id=txn["id"], environment=s.paddle_env, client_token=s.paddle_client_token)


@router.post("/billing/portal", response_model=PortalOut)
async def open_portal(
    org: OrgCtx = Depends(require_role("admin")), conn: AsyncConnection = Depends(get_conn, scope="function")
) -> PortalOut:
    """A short-lived link to Paddle's customer portal: update card, cancel, download invoices."""
    r = await _org_billing(conn, org.org_id)
    if not r.paddle_customer_id:
        raise ApiError(409, "NO_SUBSCRIPTION", "This organization has not subscribed yet")
    url = await paddle.create_portal_session(get_settings(), r.paddle_customer_id, r.paddle_subscription_id)
    return PortalOut(url=url)


@router.post("/billing/webhook", include_in_schema=False)
async def webhook(request: Request, conn: AsyncConnection = Depends(get_conn, scope="function")) -> dict:
    """Paddle's notifications. No login: the signature is the credential."""
    s = get_settings()
    if not s.paddle_webhook_secret:
        raise ApiError(503, "BILLING_NOT_CONFIGURED", "Webhook secret is not set")
    raw = await request.body()
    if not paddle.verify_signature(s.paddle_webhook_secret, request.headers.get("paddle-signature"), raw, s.webhook_tolerance_seconds):
        raise ApiError(400, "BAD_SIGNATURE", "Signature check failed")
    event = paddle.event_from_body(raw)
    if event is None:
        raise ApiError(400, "BAD_PAYLOAD", "Body is not a JSON object")
    outcome = await paddle.handle_event(conn, s, event)
    log.info("Paddle %s %s: %s", event.get("event_type"), event.get("event_id"), outcome)
    return {"status": "ok", "outcome": outcome}
