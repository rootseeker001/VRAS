-- ============================================================
-- VRAS migration 002 - Phase 3 (server)
-- Apply AFTER docs/schema.sql. Safe to read top to bottom: each block
-- says what it changes and why.
-- ============================================================

-- ------------------------------------------------------------
-- 1. org_tokens: one-time invite tokens for "Add Machine"
--    The API spec describes them (single-use, 24h expiry) but the
--    baseline schema had nowhere to store them.
--    Only a SHA-256 hash is stored, never the token itself.
-- ------------------------------------------------------------
CREATE TABLE org_tokens (
    id                UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id            UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    token_hash        TEXT NOT NULL UNIQUE,
    created_by        UUID NOT NULL,                 -- user_id of the admin who made it
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at        TIMESTAMPTZ NOT NULL,
    used_at           TIMESTAMPTZ,
    used_by_agent_id  UUID REFERENCES agents(id) ON DELETE SET NULL
);
CREATE INDEX idx_org_tokens_org_id ON org_tokens(org_id);
CREATE INDEX idx_org_tokens_agent  ON org_tokens(used_by_agent_id) WHERE used_by_agent_id IS NOT NULL;
ALTER TABLE org_tokens ENABLE ROW LEVEL SECURITY;   -- backend only: no policies

-- ------------------------------------------------------------
-- 2. agents: token is a SHA-256 hash, hostnames unique per org
--    bcrypt (named in the baseline comment) cannot be used to LOOK UP a
--    token because every bcrypt hash is salted. Agent tokens are 256-bit
--    random values, so a plain SHA-256 is the correct, standard choice.
-- ------------------------------------------------------------
COMMENT ON COLUMN agents.token_hash IS 'SHA-256 hex digest of the agent token (never the raw token)';
CREATE UNIQUE INDEX uq_agents_org_hostname ON agents(org_id, lower(hostname));

-- ------------------------------------------------------------
-- 3. installed_packages: stable identity across snapshots
--    Baseline: every hourly submission inserted brand-new package rows, so
--    risk_scores (which point at a package row) would be orphaned/duplicated
--    every hour and the table would grow without bound.
--    Now a package is identified by (agent, name, version, source); each
--    submission upserts rows and removes the ones that disappeared.
-- ------------------------------------------------------------
ALTER TABLE installed_packages ALTER COLUMN install_source SET DEFAULT 'manual';
UPDATE installed_packages SET install_source = 'manual' WHERE install_source IS NULL;
ALTER TABLE installed_packages ALTER COLUMN install_source SET NOT NULL;
CREATE UNIQUE INDEX uq_packages_identity
    ON installed_packages(agent_id, name, version, install_source);

-- ------------------------------------------------------------
-- 4. cpe_matches: indexable vendor/product + smaller footprint
--    Matching looks packages up by CPE product name, so we store vendor/
--    product as their own columns with a b-tree index. The trigram and
--    full-URI indexes were large and unused; dropping them keeps the
--    database well inside Supabase's 500 MB free tier.
-- ------------------------------------------------------------
ALTER TABLE cpe_matches
    ADD COLUMN cpe_part    CHAR(1) NOT NULL DEFAULT 'a',
    ADD COLUMN cpe_vendor  TEXT    NOT NULL DEFAULT '',
    ADD COLUMN cpe_product TEXT    NOT NULL DEFAULT '';
ALTER TABLE cpe_matches
    ALTER COLUMN cpe_part DROP DEFAULT,
    ALTER COLUMN cpe_vendor DROP DEFAULT,
    ALTER COLUMN cpe_product DROP DEFAULT;
CREATE INDEX idx_cpe_product ON cpe_matches(cpe_product, cpe_vendor);
DROP INDEX IF EXISTS idx_cpe_trgm;
DROP INDEX IF EXISTS idx_cpe_uri;

-- ------------------------------------------------------------
-- 5. Idempotent upserts for feed syncs and alerts
-- ------------------------------------------------------------
CREATE UNIQUE INDEX uq_exploit_ref
    ON exploit_references(cve_id, source, exploit_id);
CREATE UNIQUE INDEX uq_alert_events_rule_risk
    ON alert_events(rule_id, risk_id);
CREATE INDEX idx_alert_events_org_sent ON alert_events(org_id, sent_at DESC);
CREATE INDEX idx_risks_package_id ON risk_scores(package_id);   -- speeds up cascade deletes

-- ------------------------------------------------------------
-- 6. risk_daily_counts: real data for the 30-day trend chart
--    Without history we could only show "now". The pipeline writes one
--    row per org per day (open findings by severity).
-- ------------------------------------------------------------
CREATE TABLE risk_daily_counts (
    org_id    UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    day       DATE NOT NULL,
    critical  INTEGER NOT NULL DEFAULT 0,
    high      INTEGER NOT NULL DEFAULT 0,
    medium    INTEGER NOT NULL DEFAULT 0,
    low       INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (org_id, day)
);
ALTER TABLE risk_daily_counts ENABLE ROW LEVEL SECURITY;
CREATE POLICY "members read own daily counts" ON risk_daily_counts
    FOR SELECT TO authenticated
    USING (org_id IN (SELECT private.user_org_ids()));
