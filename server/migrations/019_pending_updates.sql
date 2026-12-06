-- Phase 8j (roadmap item 8): updates a machine's package manager says are waiting (agent 0.4.0 and later).
--
-- machine_update_checks: one row per machine, "the agent looked at <time> with <manager>". Its existence is what
--   tells "no updates pending" apart from "this agent never checked" (agents before 0.4.0, or a machine without a
--   supported package manager).
-- pending_updates: the waiting updates, replaced whenever the list changes (digest tells us when it did not).
-- Package names and versions are asset data, so like installed_packages both tables have row level security on and
-- no policy: only the VRAS API reads them.

CREATE TABLE IF NOT EXISTS machine_update_checks (
    agent_id        UUID PRIMARY KEY,
    org_id          UUID NOT NULL,
    checked_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    manager         TEXT NOT NULL CHECK (manager IN ('apt', 'dnf', 'yum')),
    total           INTEGER NOT NULL CHECK (total >= 0),      -- may exceed the rows kept (the list is capped)
    security_total  INTEGER NOT NULL CHECK (security_total >= 0),
    security_known  BOOLEAN NOT NULL DEFAULT TRUE,            -- FALSE: the package manager could not say which are security fixes
    digest          TEXT NOT NULL,
    FOREIGN KEY (agent_id, org_id) REFERENCES agents (id, org_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_machine_update_checks_org ON machine_update_checks (org_id);
ALTER TABLE machine_update_checks ENABLE ROW LEVEL SECURITY;

CREATE TABLE IF NOT EXISTS pending_updates (
    agent_id           UUID NOT NULL,
    org_id             UUID NOT NULL,
    name               TEXT NOT NULL,
    arch               TEXT NOT NULL DEFAULT '',
    installed_version  TEXT,
    available_version  TEXT NOT NULL,
    is_security        BOOLEAN NOT NULL DEFAULT FALSE,
    repo               TEXT,
    PRIMARY KEY (agent_id, name, arch),
    FOREIGN KEY (agent_id, org_id) REFERENCES agents (id, org_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_pending_updates_org ON pending_updates (org_id);
ALTER TABLE pending_updates ENABLE ROW LEVEL SECURITY;

-- Saved reports gain a "missing updates" report.
ALTER TABLE report_schedules DROP CONSTRAINT IF EXISTS report_schedules_report_type_check;
ALTER TABLE report_schedules ADD CONSTRAINT report_schedules_report_type_check
    CHECK (report_type IN ('vulnerabilities', 'machines', 'software', 'remediation', 'hardware', 'updates'));
