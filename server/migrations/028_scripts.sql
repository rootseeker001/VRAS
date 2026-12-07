-- Phase 8t (roadmap item 18): remote script run.
--
-- scripts: the library of saved scripts (bash or PowerShell). Only a saved script can be run, never typed text.
--   `version` goes up whenever the text (or shell) changes; `approved_version` is the version an admin approved, so a
--   changed script cannot run until it is approved again. With two or more admins the approver is not the last editor.
-- agents.scripts_enabled: the machine's owner switched on script runs (a separate switch from update jobs).
-- jobs: new kind run_script; script_name is shown in the job list (the script text itself is in the signed params).
CREATE TABLE IF NOT EXISTS scripts (
    id                UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id            UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name              TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 60),
    shell             TEXT NOT NULL CHECK (shell IN ('bash', 'powershell')),
    description       TEXT CHECK (description IS NULL OR char_length(description) <= 200),
    body              TEXT NOT NULL CHECK (char_length(body) BETWEEN 1 AND 8000),
    sha256            TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    version           INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    author_id         UUID,
    author_email      TEXT,
    approved_version  INTEGER,
    approved_by_email TEXT,
    approved_at       TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_scripts_name ON scripts (org_id, lower(name));
ALTER TABLE scripts ENABLE ROW LEVEL SECURITY;

ALTER TABLE agents ADD COLUMN IF NOT EXISTS scripts_enabled BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE jobs DROP CONSTRAINT IF EXISTS jobs_kind_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_kind_check
    CHECK (kind IN ('upgrade_packages', 'install_windows_updates', 'winget_upgrade', 'install_software',
                    'remove_software', 'run_script'));
ALTER TABLE jobs ADD COLUMN IF NOT EXISTS script_name TEXT;
