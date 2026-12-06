-- Phase 8n (roadmap item 12): fix data for the Red Hat family (RHEL, AlmaLinux, Rocky Linux, CentOS Stream),
-- from the AlmaLinux and Rocky errata that OSV.dev republishes. One distro key, "rhel", serves all four.
-- Package names in this distro's rows are the root of an erratum's binary packages (see feeds/rhel_osv.py),
-- and `fixes` may list several fixed versions per release ("9=v1;v2|8=v3"), one per update or module stream.

ALTER TABLE distro_fixes DROP CONSTRAINT IF EXISTS distro_fixes_distro_check;
ALTER TABLE distro_fixes ADD CONSTRAINT distro_fixes_distro_check CHECK (distro IN ('debian', 'ubuntu', 'rhel'));

-- The daily sync logs one row per feed in sync_jobs.
ALTER TABLE sync_jobs DROP CONSTRAINT IF EXISTS sync_jobs_job_type_check;
ALTER TABLE sync_jobs ADD CONSTRAINT sync_jobs_job_type_check
    CHECK (job_type IN ('nvd', 'epss', 'exploitdb', 'kev', 'debian', 'ubuntu', 'rhel'));
