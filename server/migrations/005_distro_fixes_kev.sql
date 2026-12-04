-- Phase 4b: distro fix data (Debian / Ubuntu) and the CISA KEV exploit signal.
--
-- 1. distro_fixes: for each (distro, source package, CVE), the version in each
--    release that fixed it ("bookworm=1.2-3|trixie=0|sid=1.3-1"; "0" = never
--    affected). The matcher uses it to drop findings the distro already
--    patched, which NVD's upstream-only version ranges cannot see (backports).
--    One row per (package, CVE) rather than per release keeps this ~4x smaller,
--    which matters on the 500 MB free tier. Only rows that can change a finding are stored: the
--    CVE must be in NVD's data under a product name matching the source package (Ubuntu alone
--    publishes ~90,000 rows a year, almost all irrelevant to NVD matching).
-- 2. sync_jobs / exploit_references: allow the new feed names.
-- ------------------------------------------------------------

CREATE TABLE distro_fixes (
    distro          TEXT NOT NULL CHECK (distro IN ('debian', 'ubuntu')),
    source_package  TEXT NOT NULL,
    cve_id          TEXT NOT NULL,
    fixes           TEXT NOT NULL,
    PRIMARY KEY (distro, source_package, cve_id)
);
ALTER TABLE distro_fixes ENABLE ROW LEVEL SECURITY;   -- backend only: no policies

ALTER TABLE sync_jobs DROP CONSTRAINT IF EXISTS sync_jobs_job_type_check;
ALTER TABLE sync_jobs ADD CONSTRAINT sync_jobs_job_type_check
    CHECK (job_type IN ('nvd', 'epss', 'exploitdb', 'kev', 'debian', 'ubuntu'));

ALTER TABLE exploit_references DROP CONSTRAINT IF EXISTS exploit_references_source_check;
ALTER TABLE exploit_references ADD CONSTRAINT exploit_references_source_check
    CHECK (source IN ('exploitdb', 'metasploit', 'github', 'cisa_kev'));
