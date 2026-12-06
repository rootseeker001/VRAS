-- Phase 8h (roadmap item 6): saved reports that can be e-mailed on a schedule.
--
-- One row is a saved report: what to put in it (type, optional group, period), and when to e-mail it
-- (frequency none = saved for one-click download only). A GitHub Actions job runs
-- `python -m app.cli send-reports` once a day and sends what is due (see docs/RUNBOOK.md).
-- Recipients are personal data and must be people in the organization, so like webhook_endpoints this
-- table has row level security on and NO policy: only the VRAS API (which checks membership) reads it.

CREATE TABLE IF NOT EXISTS report_schedules (
    id            UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id        UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name          TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
    report_type   TEXT NOT NULL CHECK (report_type IN ('vulnerabilities', 'machines', 'software', 'remediation')),
    group_id      UUID,
    period_days   INTEGER NOT NULL DEFAULT 90 CHECK (period_days BETWEEN 7 AND 400),   -- remediation reports only
    frequency     TEXT NOT NULL DEFAULT 'none' CHECK (frequency IN ('none', 'daily', 'weekly', 'monthly')),
    weekday       SMALLINT CHECK (weekday BETWEEN 0 AND 6),                            -- 0 = Monday
    day_of_month  SMALLINT CHECK (day_of_month BETWEEN 1 AND 28),
    recipients    TEXT[] NOT NULL DEFAULT '{}' CHECK (cardinality(recipients) <= 10),
    is_active     BOOLEAN NOT NULL DEFAULT TRUE,
    created_by    UUID NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_sent_on  DATE,                       -- UTC day of the last successful send (stops double sends)
    last_attempt_at TIMESTAMPTZ,
    last_error    TEXT,                       -- short reason for the last failure, NULL when it worked
    -- A group that is deleted takes its scheduled reports with it: they must never quietly widen to the whole fleet.
    FOREIGN KEY (group_id, org_id) REFERENCES machine_groups (id, org_id) ON DELETE CASCADE,
    CHECK ((frequency = 'weekly') = (weekday IS NOT NULL)),
    CHECK ((frequency = 'monthly') = (day_of_month IS NOT NULL)),
    CHECK (frequency = 'none' OR cardinality(recipients) >= 1)
);
CREATE INDEX IF NOT EXISTS idx_report_schedules_org ON report_schedules (org_id);
ALTER TABLE report_schedules ENABLE ROW LEVEL SECURITY;
