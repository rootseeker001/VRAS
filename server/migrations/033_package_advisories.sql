-- 9d: language-package scanning with OSV.dev (free, no key).
--
-- OSV.dev knows exactly which versions of a Python (PyPI) or npm package are affected by an advisory, so it is far more
-- precise than guessing from NVD product names. Results live in three GLOBAL tables (shared by every organization, never
-- holding customer data - only public package names, versions and advisory text):
--
--   osv_checks  one row per (ecosystem, package, version) that was asked about, with the time. A version with no row has
--               not been checked yet; a row with no hits means "checked, clean".
--   osv_vulns   the advisory itself (id, summary, severity label, CVE aliases, first fixed version).
--   osv_hits    which checked versions an advisory affects.
--
-- Only package versions that some machine really has are ever stored, so the tables stay small (hundreds of rows).
-- Row level security is on with no policy: only the VRAS server (service role) reads them.

CREATE TABLE IF NOT EXISTS osv_checks (
    ecosystem   TEXT NOT NULL CHECK (ecosystem IN ('PyPI', 'npm')),
    name        TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 214),   -- normalised (PyPI: lower case, - for _ and .)
    version     TEXT NOT NULL CHECK (char_length(version) BETWEEN 1 AND 128),
    checked_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (ecosystem, name, version)
);
CREATE INDEX IF NOT EXISTS idx_osv_checks_checked_at ON osv_checks (checked_at);

CREATE TABLE IF NOT EXISTS osv_vulns (
    osv_id       TEXT PRIMARY KEY CHECK (char_length(osv_id) BETWEEN 3 AND 80),   -- GHSA-xxxx, PYSEC-2023-1, ...
    summary      TEXT NOT NULL DEFAULT '' CHECK (char_length(summary) <= 500),
    severity     TEXT NOT NULL DEFAULT 'UNKNOWN' CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')),
    aliases      TEXT[] NOT NULL DEFAULT '{}',                                     -- CVE ids and other names
    fixed        JSONB NOT NULL DEFAULT '{}',                                      -- {"<normalised package>": "<first fixed version>"}
    published_at TIMESTAMPTZ,
    modified_at  TIMESTAMPTZ,
    fetched_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS osv_hits (
    ecosystem   TEXT NOT NULL,
    name        TEXT NOT NULL,
    version     TEXT NOT NULL,
    osv_id      TEXT NOT NULL REFERENCES osv_vulns(osv_id) ON DELETE CASCADE,
    PRIMARY KEY (ecosystem, name, version, osv_id),
    FOREIGN KEY (ecosystem, name, version) REFERENCES osv_checks (ecosystem, name, version) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_osv_hits_osv ON osv_hits (osv_id);

ALTER TABLE osv_checks ENABLE ROW LEVEL SECURITY;
ALTER TABLE osv_vulns  ENABLE ROW LEVEL SECURITY;
ALTER TABLE osv_hits   ENABLE ROW LEVEL SECURITY;
