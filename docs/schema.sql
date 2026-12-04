-- ============================================================
-- VRAS — PostgreSQL Schema v1.0
-- Multi-tenant Vulnerability Risk Assessment System
-- Apply this in your Supabase SQL editor (Dashboard → SQL Editor)
-- ============================================================

-- Extensions we need
CREATE SCHEMA IF NOT EXISTS extensions;
CREATE EXTENSION IF NOT EXISTS "uuid-ossp" WITH SCHEMA extensions;  -- generates UUIDs
CREATE EXTENSION IF NOT EXISTS "pg_trgm"   WITH SCHEMA extensions;  -- fuzzy text matching for CPE lookup

-- ============================================================
-- 1. TENANT LAYER
-- Every row in this system belongs to an org. This is the root.
-- ============================================================

CREATE TABLE organizations (
    id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name        TEXT NOT NULL,
    slug        TEXT NOT NULL UNIQUE,              -- URL-friendly: "acme-corp"
    plan        TEXT NOT NULL DEFAULT 'free'
                CHECK (plan IN ('free', 'pro', 'enterprise')),
    max_agents  INTEGER NOT NULL DEFAULT 5,        -- plan-based agent limit
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- org_members links Supabase-managed users to orgs with a role
-- Note: Supabase creates and manages auth.users for us automatically
CREATE TABLE org_members (
    id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id      UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id     UUID NOT NULL,                     -- foreign key to Supabase auth.users(id)
    role        TEXT NOT NULL DEFAULT 'analyst'
                CHECK (role IN ('admin', 'analyst', 'viewer')),
    invited_by  UUID,                              -- user_id of who sent the invite
    joined_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(org_id, user_id)                        -- one membership per user per org
);

-- ============================================================
-- 2. AGENT LAYER
-- One agent = one monitored machine. Agents auth with a token.
-- ============================================================

CREATE TABLE agents (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id          UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    token_hash      TEXT NOT NULL UNIQUE,          -- bcrypt hash of agent token (never store raw)
    hostname        TEXT NOT NULL,                 -- as reported; NOT unique (many machines are "kali")
    display_name    TEXT CHECK (display_name IS NULL OR length(display_name) BETWEEN 1 AND 60),
                                                   -- the admin's own name for the machine, shown instead
    os_type         TEXT NOT NULL CHECK (os_type IN ('linux', 'windows', 'macos')),
    os_version      TEXT,
    ip_address      INET,
    last_seen_at    TIMESTAMPTZ,
    first_seen_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_agents_org_id ON agents(org_id);
CREATE INDEX idx_agents_token_hash ON agents(token_hash);

-- ============================================================
-- 3. INVENTORY LAYER
-- Agents submit a full package list each time they run.
-- We keep snapshots for trend analysis ("this CVE appeared 3 days ago").
-- ============================================================

-- One snapshot per agent submission (e.g. every hour)
CREATE TABLE inventory_snapshots (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    agent_id        UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    submitted_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    package_count   INTEGER NOT NULL DEFAULT 0
);

-- The actual packages found on the machine at snapshot time
CREATE TABLE installed_packages (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    agent_id        UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    snapshot_id     UUID NOT NULL REFERENCES inventory_snapshots(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    version         TEXT NOT NULL,
    vendor          TEXT,
    source_package  TEXT,                          -- upstream/source package name when it differs from
                                                   -- `name` (dpkg: libssl3t64 -> openssl). Distro binary
                                                   -- package names rarely match NVD product names; the
                                                   -- CPE matcher tries this first.
    source_version  TEXT,                          -- version of that source package when it differs from
                                                   -- `version` (dpkg ${source:Version}); CVEs match on it
    install_source  TEXT CHECK (install_source IN ('dpkg','rpm','pip','npm','wmi','registry','manual')),
    cpe             TEXT,                          -- CPE 2.3 string if we can compute it, e.g.:
                                                   -- cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_packages_agent_id    ON installed_packages(agent_id);
CREATE INDEX idx_packages_snapshot_id ON installed_packages(snapshot_id);
CREATE INDEX idx_packages_name_ver    ON installed_packages(name, version);
CREATE INDEX idx_packages_source_pkg  ON installed_packages(source_package) WHERE source_package IS NOT NULL;

-- ============================================================
-- 4. CVE / THREAT INTEL LAYER
-- Shared across all orgs — synced from NVD, ExploitDB, EPSS daily.
-- ============================================================

-- Master CVE table — one row per CVE, updated by our NVD sync job
CREATE TABLE cves (
    cve_id              TEXT PRIMARY KEY,           -- "CVE-2021-44228"
    description         TEXT NOT NULL,
    cvss_v3_score       NUMERIC(3,1),               -- 0.0 – 10.0
    cvss_v3_vector      TEXT,                       -- "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    cvss_v2_score       NUMERIC(3,1),               -- fallback for older CVEs
    severity            TEXT CHECK (severity IN ('NONE','LOW','MEDIUM','HIGH','CRITICAL')),
    published_at        TIMESTAMPTZ,
    last_modified_at    TIMESTAMPTZ,
    cwe_ids             TEXT[],                     -- e.g. '{CWE-79,CWE-89}'
    reference_links     JSONB DEFAULT '[]',         -- [{url, source, tags}] ("references" is a reserved word)
    raw_nvd_json        JSONB,                      -- full NVD API response for debugging
    synced_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Each CVE can affect many products (CPE entries).
-- This is the KEY table for matching "openssl 1.1.1k" → CVE list.
-- CPE = Common Platform Enumeration — a structured naming scheme for software.
CREATE TABLE cpe_matches (
    id                      UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    cve_id                  TEXT NOT NULL REFERENCES cves(cve_id) ON DELETE CASCADE,
    cpe23uri                TEXT NOT NULL,          -- "cpe:2.3:a:openssl:openssl:1.1.1k:..."
    version_start_including TEXT,                   -- affected from this version (inclusive)
    version_start_excluding TEXT,                   -- affected from this version (exclusive)
    version_end_including   TEXT,                   -- affected up to this version (inclusive)
    version_end_excluding   TEXT                    -- affected up to this version (exclusive)
);

CREATE INDEX idx_cpe_cve_id   ON cpe_matches(cve_id);
CREATE INDEX idx_cpe_uri      ON cpe_matches(cpe23uri);
-- Trigram index for fuzzy product name matching (the magic behind CPE lookup)
CREATE INDEX idx_cpe_trgm     ON cpe_matches USING gin(cpe23uri gin_trgm_ops);

-- EPSS = Exploit Prediction Scoring System by FIRST.org
-- An ML model that scores every CVE 0–100% = probability of exploitation in 30 days.
-- Updated daily. We store history so we can show trends.
CREATE TABLE epss_scores (
    cve_id      TEXT NOT NULL REFERENCES cves(cve_id) ON DELETE CASCADE,
    score_date  DATE NOT NULL,
    epss        NUMERIC(6,5) NOT NULL,              -- 0.00000 – 1.00000
    percentile  NUMERIC(6,5) NOT NULL,              -- rank vs all other CVEs that day
    PRIMARY KEY (cve_id, score_date)
);

CREATE INDEX idx_epss_lookup ON epss_scores(cve_id, score_date DESC);

-- ExploitDB: does a public proof-of-concept exploit exist for this CVE?
-- A CVE with a public exploit is far more dangerous than one without.
CREATE TABLE exploit_references (
    id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    cve_id      TEXT NOT NULL REFERENCES cves(cve_id) ON DELETE CASCADE,
    source      TEXT NOT NULL DEFAULT 'exploitdb'
                CHECK (source IN ('exploitdb','metasploit','github')),
    exploit_id  TEXT,                               -- e.g. "EDB-47887"
    exploit_url TEXT,
    exploit_type TEXT,                              -- "remote" | "local" | "dos" | "webapps"
    verified    BOOLEAN DEFAULT FALSE,              -- manually confirmed to work
    added_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_exploits_cve_id ON exploit_references(cve_id);

-- ============================================================
-- 5. RISK SCORING LAYER
-- One row per (machine × package × CVE) combination.
-- This is what the dashboard displays and alerts are based on.
-- Risk formula: final_score = (cvss_score * 7) + (epss_score * 100 * 2) + (has_exploit ? 10 : 0)
-- Capped to 100. Adjust weights based on feedback.
-- ============================================================

CREATE TABLE risk_scores (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id          UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    agent_id        UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    package_id      UUID NOT NULL REFERENCES installed_packages(id) ON DELETE CASCADE,
    cve_id          TEXT NOT NULL REFERENCES cves(cve_id) ON DELETE CASCADE,

    -- Score components stored separately so the dashboard can explain WHY
    cvss_score      NUMERIC(3,1),                   -- 0.0–10.0 from NVD
    epss_score      NUMERIC(6,5),                   -- 0.0–1.0 from EPSS
    has_exploit     BOOLEAN NOT NULL DEFAULT FALSE, -- from ExploitDB
    final_score     NUMERIC(5,2) NOT NULL,          -- computed 0.00–100.00
    severity_label  TEXT NOT NULL
                    CHECK (severity_label IN ('LOW','MEDIUM','HIGH','CRITICAL')),

    -- Lifecycle tracking
    status          TEXT NOT NULL DEFAULT 'open'
                    CHECK (status IN ('open','acknowledged','resolved','false_positive')),
    resolved_at     TIMESTAMPTZ,
    resolved_by     UUID,                           -- user_id who resolved it
    computed_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    UNIQUE(agent_id, package_id, cve_id)            -- prevent duplicate findings
);

CREATE INDEX idx_risks_org_id   ON risk_scores(org_id);
CREATE INDEX idx_risks_agent_id ON risk_scores(agent_id);
CREATE INDEX idx_risks_cve_id   ON risk_scores(cve_id);
-- Optimized index for the dashboard's most common query: filter by org + severity + status
CREATE INDEX idx_risks_dashboard ON risk_scores(org_id, severity_label, status, computed_at DESC);

-- ============================================================
-- 6. ALERTING LAYER
-- Orgs configure rules (e.g. "email me on CRITICAL"). We log each trigger.
-- ============================================================

CREATE TABLE alert_rules (
    id                  UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id              UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    severity_threshold  TEXT NOT NULL
                        CHECK (severity_threshold IN ('LOW','MEDIUM','HIGH','CRITICAL')),
    notify_email        TEXT[],                     -- list of addresses to email
    is_active           BOOLEAN NOT NULL DEFAULT TRUE,
    created_by          UUID NOT NULL,              -- user_id
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Log of every alert sent (for audit trail + "don't re-alert the same thing")
CREATE TABLE alert_events (
    id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id      UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    rule_id     UUID NOT NULL REFERENCES alert_rules(id) ON DELETE CASCADE,
    risk_id     UUID NOT NULL REFERENCES risk_scores(id) ON DELETE CASCADE,
    cve_id      TEXT NOT NULL,
    agent_id    UUID NOT NULL,
    sent_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    channels    TEXT[]                              -- ['email']
);

-- ============================================================
-- 7. BACKGROUND JOB TRACKING
-- Celery syncs NVD/EPSS/ExploitDB daily. We log each run here.
-- ============================================================

CREATE TABLE sync_jobs (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    job_type        TEXT NOT NULL CHECK (job_type IN ('nvd','epss','exploitdb')),
    status          TEXT NOT NULL CHECK (status IN ('running','success','failed')),
    started_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at    TIMESTAMPTZ,
    records_synced  INTEGER DEFAULT 0,
    error_message   TEXT,
    meta            JSONB DEFAULT '{}'             -- extra context, e.g. {"pages_fetched": 42}
);

-- ============================================================
-- 8. UTILITY TRIGGERS
-- ============================================================

-- Auto-update updated_at when an org row changes
CREATE OR REPLACE FUNCTION update_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_orgs_updated_at
    BEFORE UPDATE ON organizations
    FOR EACH ROW EXECUTE FUNCTION update_updated_at();

-- ============================================================
-- 9. ROW LEVEL SECURITY (RLS)
-- Design: the FastAPI backend does ALL writes (it connects with the service
-- role / direct DB connection, which bypasses RLS) and enforces roles
-- (admin / analyst / viewer). RLS is the safety net underneath:
--   * Signed-in users may only READ rows belonging to their own org.
--   * There are deliberately NO insert/update/delete policies for users.
--     (An earlier version used FOR ALL, which ignored roles: a read-only
--     viewer could change their org's plan. Verified and fixed.)
--   * Global / internal tables (cves, cpe_matches, epss_scores,
--     exploit_references, sync_jobs) have RLS on with NO policies, so the
--     public anon key can neither read nor write them. (Previously they had
--     no RLS at all: anyone with the anon key could plant fake CVEs.)
-- Tables with RLS on and no policy show up as INFO notices in Supabase's
-- advisor; that is intentional.
-- ============================================================

ALTER TABLE organizations       ENABLE ROW LEVEL SECURITY;
ALTER TABLE org_members         ENABLE ROW LEVEL SECURITY;
ALTER TABLE agents              ENABLE ROW LEVEL SECURITY;
ALTER TABLE inventory_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE installed_packages  ENABLE ROW LEVEL SECURITY;
ALTER TABLE risk_scores         ENABLE ROW LEVEL SECURITY;
ALTER TABLE alert_rules         ENABLE ROW LEVEL SECURITY;
ALTER TABLE alert_events        ENABLE ROW LEVEL SECURITY;
ALTER TABLE cves                ENABLE ROW LEVEL SECURITY;
ALTER TABLE cpe_matches         ENABLE ROW LEVEL SECURITY;
ALTER TABLE epss_scores         ENABLE ROW LEVEL SECURITY;
ALTER TABLE exploit_references  ENABLE ROW LEVEL SECURITY;
ALTER TABLE sync_jobs           ENABLE ROW LEVEL SECURITY;

-- Helper lives in a private schema (not exposed through the REST API) with a
-- pinned search_path so it cannot be hijacked.
CREATE SCHEMA IF NOT EXISTS private;
REVOKE ALL ON SCHEMA private FROM PUBLIC, anon;
GRANT USAGE ON SCHEMA private TO authenticated;

-- All org_ids the currently logged-in user belongs to
CREATE OR REPLACE FUNCTION private.user_org_ids()
RETURNS SETOF UUID
LANGUAGE sql
SECURITY DEFINER
STABLE
SET search_path = ''
AS $$
    SELECT org_id FROM public.org_members WHERE user_id = (SELECT auth.uid());
$$;
REVOKE EXECUTE ON FUNCTION private.user_org_ids() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION private.user_org_ids() TO authenticated;

CREATE POLICY "members read own org" ON organizations
    FOR SELECT TO authenticated
    USING (id IN (SELECT private.user_org_ids()));

CREATE POLICY "members read own risks" ON risk_scores
    FOR SELECT TO authenticated
    USING (org_id IN (SELECT private.user_org_ids()));

CREATE POLICY "members read own agents" ON agents
    FOR SELECT TO authenticated
    USING (org_id IN (SELECT private.user_org_ids()));

CREATE POLICY "members read own alert rules" ON alert_rules
    FOR SELECT TO authenticated
    USING (org_id IN (SELECT private.user_org_ids()));

-- Pin the trigger function's search_path as well.
ALTER FUNCTION update_updated_at() SET search_path = '';
