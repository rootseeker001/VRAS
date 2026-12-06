-- Phase 8f (roadmap item 4): webhook alerts (Slack, Microsoft Teams, Discord, generic JSON).
--
-- The URL of a Slack, Teams or Discord webhook IS the secret (anyone who has it can post), so this
-- table has row level security on and deliberately NO policy: the dashboard and the Supabase REST API
-- can never read it. Only the VRAS API (which masks the URL in everything it returns) can.

CREATE TABLE IF NOT EXISTS webhook_endpoints (
    id                  UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id              UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name                TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 60),
    kind                TEXT NOT NULL CHECK (kind IN ('slack', 'teams', 'discord', 'generic')),
    url                 TEXT NOT NULL CHECK (char_length(url) <= 500),
    on_new_finding      BOOLEAN NOT NULL DEFAULT TRUE,    -- new findings at or above severity_threshold
    severity_threshold  TEXT NOT NULL DEFAULT 'CRITICAL' CHECK (severity_threshold IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    on_new_kev          BOOLEAN NOT NULL DEFAULT FALSE,   -- new findings on CISA's known-exploited list, any severity
    on_machine_stale    BOOLEAN NOT NULL DEFAULT FALSE,   -- a machine has not reported for 2 days (checked daily)
    is_active           BOOLEAN NOT NULL DEFAULT TRUE,
    created_by          UUID NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_attempt_at     TIMESTAMPTZ,
    last_ok_at          TIMESTAMPTZ,
    last_error          TEXT,                             -- short reason for the last failure, NULL when it worked
    failures            INTEGER NOT NULL DEFAULT 0,       -- failed deliveries in a row
    CHECK (on_new_finding OR on_new_kev OR on_machine_stale)
);
CREATE INDEX IF NOT EXISTS idx_webhook_endpoints_org ON webhook_endpoints (org_id);
ALTER TABLE webhook_endpoints ENABLE ROW LEVEL SECURITY;

-- "Machine stopped reporting" is sent once per silent period: remember which last_seen_at we told
-- people about. When the machine reports again last_seen_at changes, so the next silence alerts again.
ALTER TABLE agents ADD COLUMN IF NOT EXISTS stale_alert_for TIMESTAMPTZ;
