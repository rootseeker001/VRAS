-- ============================================================
-- VRAS migration 004 - drop an index that duplicates the primary key
-- epss_scores_pkey is already (cve_id, score_date); idx_epss_lookup was the same
-- columns again (only DESC on the date, which a b-tree can also scan backwards).
-- It cost about 10 MB on the free tier and slowed every EPSS load.
-- ============================================================
DROP INDEX IF EXISTS idx_epss_lookup;
