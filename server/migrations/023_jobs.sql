-- Phase 8o (roadmap item 13): the job channel. An administrator asks a machine to do something ("install these
-- updates now"); the request waits for approval; at approval VRAS signs it with an Ed25519 key that only the VRAS
-- server holds; the agent polls, verifies the signature against the public key it pinned when the machine owner
-- opted in, and only then acts. The database holds the signed text, never the key.
--
-- agents.jobs_enabled is what the AGENT says about itself (its local config), refreshed on every inventory run
-- and every poll. It is only a hint that lets the dashboard offer the button; the machine decides for itself.
-- Row level security is on with no policy: only the VRAS API reads this table.

ALTER TABLE agents ADD COLUMN IF NOT EXISTS jobs_enabled BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE IF NOT EXISTS jobs (
    id               UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id           UUID NOT NULL,
    agent_id         UUID NOT NULL,
    kind             TEXT NOT NULL CHECK (kind IN ('upgrade_packages')),
    params           JSONB NOT NULL,                        -- {"packages": [...], "dry_run": bool}
    status           TEXT NOT NULL DEFAULT 'pending_approval'
                     CHECK (status IN ('pending_approval', 'approved', 'running', 'succeeded', 'failed',
                                       'rejected', 'cancelled', 'expired')),
    requested_by     UUID,
    requested_by_email TEXT,
    approved_by      UUID,
    approved_by_email TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    approved_at      TIMESTAMPTZ,
    started_at       TIMESTAMPTZ,
    finished_at      TIMESTAMPTZ,
    expires_at       TIMESTAMPTZ,                           -- set at approval: the agent refuses the job after this
    payload          TEXT,                                  -- the exact text that was signed (set at approval)
    signature        TEXT,                                  -- base64 Ed25519 signature over payload
    result           JSONB,                                 -- what the agent reported (output tail is capped)
    FOREIGN KEY (agent_id, org_id) REFERENCES agents (id, org_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_jobs_org_created ON jobs (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_jobs_agent_status ON jobs (agent_id, status);
-- At most one live job per machine, enforced by the database and not only by the application.
CREATE UNIQUE INDEX IF NOT EXISTS uq_jobs_one_active_per_agent ON jobs (agent_id)
    WHERE status IN ('pending_approval', 'approved', 'running');
ALTER TABLE jobs ENABLE ROW LEVEL SECURITY;
