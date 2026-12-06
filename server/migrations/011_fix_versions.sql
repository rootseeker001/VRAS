-- Phase 8a: remediation data on findings ("what do I update to, and how").
--
--   fixed_version  the first version that is NOT affected, as far as our data can tell
--   fix_source     where that version comes from:
--                    'distro'   - the Debian/Ubuntu security tracker: the exact package version
--                                 your release ships the fix in (already known to the matcher)
--                    'upstream' - NVD's affected range ends before this version ("fixed in 3.0.14"):
--                                 the project's release number, not necessarily your vendor's
--                  NULL = no fixed version known (fix not released yet, or our data has no end of range)
--
-- The install command is NOT stored: it is built when a finding is read (app/services/remediation.py)
-- from the package, its source and the machine's OS, so a wording change never needs a data migration.
-- Both columns are nullable and filled on the next processing run (machine report or daily rescore),
-- so old code keeps working and this can be applied before the new code is deployed.
-- ------------------------------------------------------------

ALTER TABLE risk_scores
    ADD COLUMN IF NOT EXISTS fixed_version TEXT,
    ADD COLUMN IF NOT EXISTS fix_source    TEXT;

ALTER TABLE risk_scores DROP CONSTRAINT IF EXISTS risk_scores_fix_source_check;
ALTER TABLE risk_scores ADD CONSTRAINT risk_scores_fix_source_check
    CHECK (fix_source IS NULL OR fix_source IN ('distro', 'upstream'));

-- A version without a source (or the reverse) would be shown wrongly: keep them together.
ALTER TABLE risk_scores DROP CONSTRAINT IF EXISTS risk_scores_fix_pair_check;
ALTER TABLE risk_scores ADD CONSTRAINT risk_scores_fix_pair_check
    CHECK ((fixed_version IS NULL) = (fix_source IS NULL));
