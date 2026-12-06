-- Phase 8c (roadmap item 1): a permanent record of every finding, from first seen to closed.
--
-- risk_scores only holds findings that exist right now: when an update removes a vulnerability the
-- row is deleted and nothing says it ever existed. finding_history keeps one row per finding
-- (first seen, closed, why), so reports can show time-to-fix and "what we closed".
--
-- It is written by triggers on risk_scores, not by application code, so every way a finding can
-- appear or disappear is covered (new scan, machine update, rescore, a person resolving it,
-- a machine or organization being deleted). History cannot be backfilled later, hence first.

CREATE TABLE IF NOT EXISTS finding_history (
    id                    UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id                UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    risk_id               UUID NOT NULL UNIQUE,   -- the risk_scores row this describes (no FK: that row is deleted when fixed)
    agent_id              UUID REFERENCES agents(id) ON DELETE SET NULL,
    hostname              TEXT,
    cve_id                TEXT NOT NULL,
    package_name          TEXT NOT NULL,
    package_version       TEXT,
    severity_label        TEXT NOT NULL CHECK (severity_label IN ('LOW','MEDIUM','HIGH','CRITICAL')),
    final_score           NUMERIC(5,2) NOT NULL,
    was_kev               BOOLEAN NOT NULL DEFAULT FALSE,   -- on CISA's known-exploited list (re-checked when closed)
    fixed_version         TEXT,
    first_seen_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    first_seen_estimated  BOOLEAN NOT NULL DEFAULT FALSE,   -- true for findings that existed before this table did
    closed_at             TIMESTAMPTZ,
    closed_reason         TEXT CHECK (closed_reason IN
        ('fixed', 'resolved', 'false_positive', 'no_longer_matches', 'machine_removed')),
    CHECK ((closed_at IS NULL) = (closed_reason IS NULL))
);
-- fixed             the software was updated or removed (the finding went away on its own)
-- resolved          a person marked it resolved
-- false_positive    a person marked it a false positive
-- no_longer_matches the vulnerability data changed and it no longer applies (not a fix; kept out of time-to-fix)
-- machine_removed   the machine was deleted from VRAS (not a fix)

CREATE INDEX IF NOT EXISTS idx_finding_history_org_seen ON finding_history (org_id, first_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_finding_history_org_closed ON finding_history (org_id, closed_at DESC) WHERE closed_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_finding_history_open ON finding_history (org_id) WHERE closed_at IS NULL;

ALTER TABLE finding_history ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "members read own finding history" ON finding_history;
CREATE POLICY "members read own finding history" ON finding_history
    FOR SELECT TO authenticated
    USING (org_id IN (SELECT private.user_org_ids()));

-- ---------------------------------------------------------------- triggers
-- Statement-level with transition tables: one pass per statement, however many findings it touches.
-- Functions live in the private schema (not exposed through the REST API) with a pinned search_path.

CREATE SCHEMA IF NOT EXISTS private;

CREATE OR REPLACE FUNCTION private.finding_history_insert() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
BEGIN
    INSERT INTO public.finding_history
        (org_id, risk_id, agent_id, hostname, cve_id, package_name, package_version,
         severity_label, final_score, was_kev, fixed_version, first_seen_at)
    SELECT n.org_id, n.id, n.agent_id, a.hostname, n.cve_id, COALESCE(p.name, '?'), p.version,
           n.severity_label, n.final_score,
           EXISTS (SELECT 1 FROM public.exploit_references e WHERE e.cve_id = n.cve_id AND e.source = 'cisa_kev'),
           n.fixed_version, now()
    FROM new_rows n
    LEFT JOIN public.installed_packages p ON p.id = n.package_id
    LEFT JOIN public.agents a ON a.id = n.agent_id
    ON CONFLICT (risk_id) DO NOTHING;
    RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION private.finding_history_update() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
BEGIN
    -- A person closes a finding.
    UPDATE public.finding_history h
       SET closed_at = now(), closed_reason = n.status
      FROM new_rows n JOIN old_rows o ON o.id = n.id
     WHERE h.risk_id = n.id AND h.closed_at IS NULL
       AND n.status IN ('resolved', 'false_positive') AND o.status IS DISTINCT FROM n.status;

    -- A person reopens it (only closures made by a person are undone).
    UPDATE public.finding_history h
       SET closed_at = NULL, closed_reason = NULL
      FROM new_rows n JOIN old_rows o ON o.id = n.id
     WHERE h.risk_id = n.id AND h.closed_reason IN ('resolved', 'false_positive')
       AND n.status IN ('open', 'acknowledged') AND o.status IS DISTINCT FROM n.status;

    -- Score, severity or fix changed after a rescore.
    UPDATE public.finding_history h
       SET severity_label = n.severity_label, final_score = n.final_score, fixed_version = n.fixed_version
      FROM new_rows n JOIN old_rows o ON o.id = n.id
     WHERE h.risk_id = n.id
       AND (o.severity_label IS DISTINCT FROM n.severity_label
            OR o.final_score IS DISTINCT FROM n.final_score
            OR o.fixed_version IS DISTINCT FROM n.fixed_version);
    RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION private.finding_history_delete() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
DECLARE
    -- The pipeline sets vras.close_reason before deleting findings that no longer match.
    forced TEXT := NULLIF(current_setting('vras.close_reason', true), '');
BEGIN
    UPDATE public.finding_history h
       SET closed_at = now(),
           closed_reason = CASE
               WHEN NOT EXISTS (SELECT 1 FROM public.agents a WHERE a.id = o.agent_id) THEN 'machine_removed'
               WHEN forced IN ('no_longer_matches') THEN forced
               ELSE 'fixed' END,
           was_kev = EXISTS (SELECT 1 FROM public.exploit_references e WHERE e.cve_id = h.cve_id AND e.source = 'cisa_kev')
      FROM old_rows o
     WHERE h.risk_id = o.id AND h.closed_at IS NULL;
    RETURN NULL;
END $$;

REVOKE ALL ON FUNCTION private.finding_history_insert() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION private.finding_history_update() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION private.finding_history_delete() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS trg_finding_history_insert ON risk_scores;
CREATE TRIGGER trg_finding_history_insert AFTER INSERT ON risk_scores
    REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION private.finding_history_insert();

DROP TRIGGER IF EXISTS trg_finding_history_update ON risk_scores;
CREATE TRIGGER trg_finding_history_update AFTER UPDATE ON risk_scores
    REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION private.finding_history_update();

DROP TRIGGER IF EXISTS trg_finding_history_delete ON risk_scores;
CREATE TRIGGER trg_finding_history_delete AFTER DELETE ON risk_scores
    REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION private.finding_history_delete();

-- ---------------------------------------------------------------- findings that already exist
-- Their real start date is unknown: use the last time they were computed and say so.
INSERT INTO finding_history
    (org_id, risk_id, agent_id, hostname, cve_id, package_name, package_version, severity_label, final_score,
     was_kev, fixed_version, first_seen_at, first_seen_estimated, closed_at, closed_reason)
SELECT r.org_id, r.id, r.agent_id, a.hostname, r.cve_id, COALESCE(p.name, '?'), p.version, r.severity_label,
       r.final_score,
       EXISTS (SELECT 1 FROM exploit_references e WHERE e.cve_id = r.cve_id AND e.source = 'cisa_kev'),
       r.fixed_version, r.computed_at, TRUE,
       CASE WHEN r.status IN ('resolved', 'false_positive') THEN COALESCE(r.resolved_at, r.computed_at) END,
       CASE WHEN r.status IN ('resolved', 'false_positive') THEN r.status END
FROM risk_scores r
LEFT JOIN installed_packages p ON p.id = r.package_id
LEFT JOIN agents a ON a.id = r.agent_id
ON CONFLICT (risk_id) DO NOTHING;
