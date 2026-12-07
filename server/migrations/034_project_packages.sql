-- 9e: project dependencies (opt-in) and more OSV ecosystems.
--
-- Agent 0.13.0 can, ONLY for folders the machine owner chose with "vras-agent scan-paths add", read the dependency files of
-- a project (requirements.txt, Pipfile.lock, poetry.lock, package-lock.json, go.sum, Cargo.lock, pom.xml) and report the
-- exact libraries and versions in them. They are kept apart from installed_packages on purpose: they never become findings
-- on the Risks page (a library in a source folder is not "installed software"), they only feed the Packages page and SBOM.
--
--   project_packages  one row per (machine, ecosystem, library, version); folders = where it was found (at most 3)
--   project_scans     one row per machine: when it last reported, how many files were read, whether the agent cut the list
--
-- Row level security is on with no policy: only the VRAS server (service role) reads them. Rows go when the machine goes.

CREATE TABLE IF NOT EXISTS project_packages (
    agent_id   UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    ecosystem  TEXT NOT NULL CHECK (ecosystem IN ('PyPI', 'npm', 'Go', 'Maven', 'crates.io')),
    name       TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 214),
    version    TEXT NOT NULL CHECK (char_length(version) BETWEEN 1 AND 128),
    folders    TEXT[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (agent_id, ecosystem, name, version)
);
CREATE INDEX IF NOT EXISTS idx_project_packages_lookup ON project_packages (ecosystem, name, version);

CREATE TABLE IF NOT EXISTS project_scans (
    agent_id    UUID PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
    scanned_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    files       INTEGER NOT NULL DEFAULT 0 CHECK (files >= 0),
    libraries   INTEGER NOT NULL DEFAULT 0 CHECK (libraries >= 0),
    truncated   BOOLEAN NOT NULL DEFAULT FALSE,
    skipped     INTEGER NOT NULL DEFAULT 0 CHECK (skipped >= 0)
);

-- OSV answers may now be about more ecosystems than PyPI and npm.
ALTER TABLE osv_checks DROP CONSTRAINT IF EXISTS osv_checks_ecosystem_check;
ALTER TABLE osv_checks ADD CONSTRAINT osv_checks_ecosystem_check
    CHECK (ecosystem IN ('PyPI', 'npm', 'Go', 'Maven', 'crates.io'));

ALTER TABLE project_packages ENABLE ROW LEVEL SECURITY;
ALTER TABLE project_scans    ENABLE ROW LEVEL SECURITY;
