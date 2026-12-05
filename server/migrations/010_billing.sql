-- Phase 7: subscription billing with Paddle (Merchant of Record).
--
-- Paddle owns the money (cards, tax, invoices, refunds). We only keep what the app needs to decide
-- what an organization may do: its plan and limits, plus enough Paddle ids to open the customer portal.
-- Webhooks from Paddle are the only thing that changes these columns (besides the owner console).

ALTER TABLE organizations ADD COLUMN IF NOT EXISTS paddle_customer_id     TEXT;
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS paddle_subscription_id TEXT;
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS billing_status         TEXT
    CHECK (billing_status IN ('active', 'trialing', 'past_due', 'paused', 'canceled'));
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS billing_interval       TEXT
    CHECK (billing_interval IN ('month', 'year'));
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS billing_period_end     TIMESTAMPTZ;
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS billing_cancel_at      TIMESTAMPTZ;  -- scheduled cancellation
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS billing_event_at       TIMESTAMPTZ;  -- newest webhook applied (ignores late, older ones)

CREATE UNIQUE INDEX IF NOT EXISTS uq_orgs_paddle_subscription ON organizations (paddle_subscription_id)
    WHERE paddle_subscription_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_orgs_paddle_customer ON organizations (paddle_customer_id)
    WHERE paddle_customer_id IS NOT NULL;

-- Every webhook we have processed. Paddle retries and may deliver the same event twice; the primary key stops a repeat.
CREATE TABLE IF NOT EXISTS paddle_events (
    event_id    TEXT PRIMARY KEY,
    event_type  TEXT NOT NULL,
    org_id      UUID REFERENCES organizations(id) ON DELETE SET NULL,
    occurred_at TIMESTAMPTZ,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    outcome     TEXT
);
CREATE INDEX IF NOT EXISTS idx_paddle_events_org ON paddle_events (org_id, received_at DESC);

-- Only the API (which connects with full rights) reads this table; the public Supabase API must not.
ALTER TABLE paddle_events ENABLE ROW LEVEL SECURITY;
