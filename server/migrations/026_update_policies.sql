-- Phase 8r (roadmap item 16): update policies, auto-approval and update rings.
--
-- update_policies: a rule an admin writes once: which waiting updates (security only, or all), whether the request is
--   approved without a person (only allowed for security updates, and when the organization has two or more admins a
--   second admin must confirm it), whether to restart afterwards, how often to retry, which packages never to touch,
--   and how a roll-out moves from ring to ring (soak days and the share of machines that must succeed).
-- update_policy_rings: the ordered rings of a policy; each ring is a machine group (item 3). Ring 1 gets an update
--   first; the next ring only after the previous one has run it successfully for long enough.
-- jobs: which policy and ring made the request, and the exact updates it covers ("name|version"), so the roll-out
--   can see what already happened and never offers the same version to the same machine twice.
-- agents.policy_checked_at: policies are evaluated when a machine asks for work (every 5 minutes); this keeps that
--   to once every 15 minutes per machine.
CREATE TABLE IF NOT EXISTS update_policies (
    id                             UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id                         UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name                           TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 60),
    is_active                      BOOLEAN NOT NULL DEFAULT TRUE,
    scope                          TEXT NOT NULL DEFAULT 'security' CHECK (scope IN ('security', 'all')),
    auto_approve                   BOOLEAN NOT NULL DEFAULT FALSE,
    auto_approve_confirmed_by      TEXT,
    reboot                         BOOLEAN NOT NULL DEFAULT FALSE,
    max_attempts                   SMALLINT NOT NULL DEFAULT 1 CHECK (max_attempts BETWEEN 1 AND 3),
    exclude                        TEXT[] NOT NULL DEFAULT '{}' CHECK (cardinality(exclude) <= 30),
    soak_days                      SMALLINT NOT NULL DEFAULT 2 CHECK (soak_days BETWEEN 0 AND 30),
    min_success_pct                SMALLINT NOT NULL DEFAULT 90 CHECK (min_success_pct BETWEEN 50 AND 100),
    created_by_email               TEXT,
    updated_by                     UUID,
    updated_by_email               TEXT,
    created_at                     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                     TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- automatic approval is only for security updates (a policy for "all" updates always waits for a person)
    CHECK (NOT auto_approve OR scope = 'security')
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_update_policies_name ON update_policies (org_id, lower(name));
ALTER TABLE update_policies ENABLE ROW LEVEL SECURITY;

CREATE TABLE IF NOT EXISTS update_policy_rings (
    policy_id  UUID NOT NULL REFERENCES update_policies(id) ON DELETE CASCADE,
    org_id     UUID NOT NULL,
    position   SMALLINT NOT NULL CHECK (position BETWEEN 1 AND 5),
    group_id   UUID NOT NULL,
    PRIMARY KEY (policy_id, position),
    UNIQUE (policy_id, group_id),
    FOREIGN KEY (group_id, org_id) REFERENCES machine_groups (id, org_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_policy_rings_group ON update_policy_rings (group_id);
ALTER TABLE update_policy_rings ENABLE ROW LEVEL SECURITY;

ALTER TABLE jobs
    ADD COLUMN IF NOT EXISTS policy_id UUID REFERENCES update_policies(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS ring      SMALLINT,
    ADD COLUMN IF NOT EXISTS items     TEXT[] NOT NULL DEFAULT '{}';
CREATE INDEX IF NOT EXISTS idx_jobs_policy ON jobs (policy_id, agent_id) WHERE policy_id IS NOT NULL;

ALTER TABLE agents ADD COLUMN IF NOT EXISTS policy_checked_at TIMESTAMPTZ;
