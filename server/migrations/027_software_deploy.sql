-- Phase 8s (roadmap item 17): software deployment and uninstall.
--
-- software_catalog: the programs an admin has approved for installing and removing. One row is one program, with
--   the exact package name for each package manager (apt, dnf/yum, winget). Only names written here can ever be
--   sent to a machine, so a request can never name an arbitrary package.
-- jobs: two new kinds (install_software, remove_software). batch_id ties together the jobs made by one "deploy to a
--   group" request so they can be approved together; catalog_item is the program's name at the time.
CREATE TABLE IF NOT EXISTS software_catalog (
    id                UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id            UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name              TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 60),
    apt_name          TEXT CHECK (apt_name   ~ '^[A-Za-z0-9][A-Za-z0-9+._-]{0,99}$'),
    dnf_name          TEXT CHECK (dnf_name   ~ '^[A-Za-z0-9][A-Za-z0-9+._-]{0,99}$'),
    winget_id         TEXT CHECK (winget_id  ~ '^[A-Za-z0-9][A-Za-z0-9+._-]{0,99}$'),
    notes             TEXT CHECK (notes IS NULL OR char_length(notes) <= 300),
    created_by_email  TEXT,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (apt_name IS NOT NULL OR dnf_name IS NOT NULL OR winget_id IS NOT NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_software_catalog_name ON software_catalog (org_id, lower(name));
ALTER TABLE software_catalog ENABLE ROW LEVEL SECURITY;

ALTER TABLE jobs DROP CONSTRAINT IF EXISTS jobs_kind_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_kind_check
    CHECK (kind IN ('upgrade_packages', 'install_windows_updates', 'winget_upgrade', 'install_software', 'remove_software'));
ALTER TABLE jobs
    ADD COLUMN IF NOT EXISTS batch_id     UUID,
    ADD COLUMN IF NOT EXISTS catalog_item TEXT;
CREATE INDEX IF NOT EXISTS idx_jobs_batch ON jobs (batch_id) WHERE batch_id IS NOT NULL;
