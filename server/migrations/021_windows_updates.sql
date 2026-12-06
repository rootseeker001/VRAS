-- Phase 8m (roadmap item 11): updates Windows says are waiting (agent 0.5.0 and later, Windows Update Agent).
--
-- A Windows update has a KB number and a title rather than a package version, and Microsoft may state which CVEs
-- it fixes. We keep those next to the Linux fields, so one list and one report cover both kinds of machine.
-- Same privacy rule as before: row level security stays on with no policy, only the VRAS API reads these tables.

ALTER TABLE machine_update_checks DROP CONSTRAINT IF EXISTS machine_update_checks_manager_check;
ALTER TABLE machine_update_checks ADD CONSTRAINT machine_update_checks_manager_check
    CHECK (manager IN ('apt', 'dnf', 'yum', 'wua'));

ALTER TABLE pending_updates
    ADD COLUMN IF NOT EXISTS title           TEXT,
    ADD COLUMN IF NOT EXISTS severity        TEXT CHECK (severity IN ('Critical', 'Important', 'Moderate', 'Low')),
    ADD COLUMN IF NOT EXISTS cve_ids         TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS reboot_required BOOLEAN;
