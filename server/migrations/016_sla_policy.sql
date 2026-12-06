-- Phase 8g (roadmap item 5): the remediation deadline each organization sets for itself.
-- One row per organization; no row means "use the defaults" (7 / 30 / 90 / 180 days, 14 for CISA-listed).
-- A finding's deadline is its first-seen time plus the days for its severity, or the CISA-listed
-- days if that is shorter. The evidence report compares finding_history (migration 013) with it.

CREATE TABLE IF NOT EXISTS sla_policies (
    org_id        UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    critical_days INTEGER NOT NULL DEFAULT 7   CHECK (critical_days BETWEEN 1 AND 730),
    high_days     INTEGER NOT NULL DEFAULT 30  CHECK (high_days     BETWEEN 1 AND 730),
    medium_days   INTEGER NOT NULL DEFAULT 90  CHECK (medium_days   BETWEEN 1 AND 730),
    low_days      INTEGER NOT NULL DEFAULT 180 CHECK (low_days      BETWEEN 1 AND 730),
    kev_days      INTEGER NOT NULL DEFAULT 14  CHECK (kev_days      BETWEEN 1 AND 730),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by    UUID,
    CHECK (critical_days <= high_days AND high_days <= medium_days AND medium_days <= low_days)
);
ALTER TABLE sla_policies ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "members read own sla policy" ON sla_policies;
CREATE POLICY "members read own sla policy" ON sla_policies
    FOR SELECT TO authenticated USING (org_id IN (SELECT private.user_org_ids()));
