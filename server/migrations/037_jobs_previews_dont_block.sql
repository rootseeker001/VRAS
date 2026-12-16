-- A preview (dry_run) changes nothing on the machine, so it no longer counts against the one-live-job rule.
-- Still at most one live REAL job per machine, and at most one live PREVIEW per machine, enforced by the database.
DROP INDEX IF EXISTS uq_jobs_one_active_per_agent;
CREATE UNIQUE INDEX IF NOT EXISTS uq_jobs_one_active_per_agent ON jobs (agent_id, ((COALESCE(params->>'dry_run', 'false') = 'true')))
    WHERE status IN ('pending_approval', 'approved', 'running');
