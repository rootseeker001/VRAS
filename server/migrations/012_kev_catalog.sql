-- Phase 8b: CISA KEV details, for the Actions page ("CISA says fix by 12 Dec").
--
-- Until now KEV was only a flag (an exploit_references row with source 'cisa_kev'). The catalog also
-- says WHEN each CVE must be fixed by US federal agencies (due_date) and whether ransomware groups
-- are known to use it. That deadline is the clearest "do this first" signal a small IT team can get.
--
-- The catalog is small (about 1,500 rows) and replaced wholesale by the daily sync, so there is no
-- foreign key to cves: it also lists CVEs we do not track. Backend only: RLS on, no policies.
-- Until the first sync after deploying, due dates are simply empty; the KEV flag itself still works.
-- ------------------------------------------------------------

CREATE TABLE IF NOT EXISTS kev_catalog (
    cve_id      TEXT PRIMARY KEY,
    name        TEXT,
    date_added  DATE,
    due_date    DATE,
    ransomware  BOOLEAN NOT NULL DEFAULT FALSE
);
ALTER TABLE kev_catalog ENABLE ROW LEVEL SECURITY;
