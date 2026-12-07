-- Phase 8q (roadmap item 15): maintenance windows, restart control and retries for update-now jobs.
--
-- maintenance_windows: when an organization allows its machines to be changed. A window belongs to the whole
--   organization (group_id NULL) or to one group. A machine with at least one applicable window only receives
--   (real) update jobs inside a window; a machine with none behaves exactly as before. The times are local
--   wall-clock times in the window's own time zone, so "02:00 on Sundays" stays 02:00 across daylight saving.
-- jobs: reboot ('never' | 'if_needed'), ignore_window (an admin chose to run outside the window), attempt /
--   max_attempts / retry_of (automatic retries of temporary failures) and not_before (earliest start of a retry).
-- agents: job_level (1 = agent 0.6/0.7, 2 = agent 0.8.0 which understands windows, restarts and retries) and
--   reboot_enabled (the machine's owner allowed VRAS jobs to restart it). Both are what the AGENT says about itself.
CREATE TABLE IF NOT EXISTS maintenance_windows (
    id               UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id           UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    group_id         UUID,
    name             TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 60),
    days             SMALLINT[] NOT NULL CHECK (cardinality(days) BETWEEN 1 AND 7 AND days <@ ARRAY[0,1,2,3,4,5,6]::smallint[]),
    start_time       TIME NOT NULL,
    duration_minutes INTEGER NOT NULL CHECK (duration_minutes BETWEEN 15 AND 1440),
    timezone         TEXT NOT NULL CHECK (char_length(timezone) BETWEEN 1 AND 64),
    is_active        BOOLEAN NOT NULL DEFAULT TRUE,
    created_by_email TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (group_id, org_id) REFERENCES machine_groups (id, org_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_maintenance_windows_org ON maintenance_windows (org_id);
ALTER TABLE maintenance_windows ENABLE ROW LEVEL SECURITY;

ALTER TABLE jobs
    ADD COLUMN IF NOT EXISTS reboot        TEXT NOT NULL DEFAULT 'never' CHECK (reboot IN ('never', 'if_needed')),
    ADD COLUMN IF NOT EXISTS ignore_window BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS max_attempts  SMALLINT NOT NULL DEFAULT 1 CHECK (max_attempts BETWEEN 1 AND 3),
    ADD COLUMN IF NOT EXISTS attempt       SMALLINT NOT NULL DEFAULT 1 CHECK (attempt BETWEEN 1 AND 3),
    ADD COLUMN IF NOT EXISTS retry_of      UUID,
    ADD COLUMN IF NOT EXISTS not_before    TIMESTAMPTZ;

ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS job_level      SMALLINT NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS reboot_enabled BOOLEAN NOT NULL DEFAULT FALSE;
