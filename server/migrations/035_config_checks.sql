-- 9h: configuration checks (Phase 2 item 7). Agent 0.14.0 reads, without changing anything, a few dozen security-relevant
-- settings (SSH, firewall, disk encryption, automatic updates, Defender, FileVault ...) and reports a verdict per check.
-- The words (why it matters, how to fix it) live in the server code, so only the id and verdict are stored here.
--
--   config_results  the latest verdict per machine and check (replaced on every report)
--   config_changes  when a check flipped between pass and fail (history for evidence; pruned with the finding history)
--
-- Kept apart from findings on purpose: a setting is not a CVE, so it never feeds Risks, Overview, alerts or Actions.
-- Row level security is on with no policy: only the VRAS server (service role) reads them. Rows go when the machine goes.

CREATE TABLE IF NOT EXISTS config_results (
    agent_id    UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    check_id    TEXT NOT NULL CHECK (check_id ~ '^(lin|win|mac)\.[a-z0-9_]{2,40}$'),
    status      TEXT NOT NULL CHECK (status IN ('pass', 'fail', 'unknown', 'na')),
    detail      TEXT NOT NULL DEFAULT '' CHECK (char_length(detail) <= 200),
    checked_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, check_id)
);
CREATE INDEX IF NOT EXISTS idx_config_results_check ON config_results (check_id, status);

CREATE TABLE IF NOT EXISTS config_changes (
    id           BIGSERIAL PRIMARY KEY,
    agent_id     UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    check_id     TEXT NOT NULL CHECK (check_id ~ '^(lin|win|mac)\.[a-z0-9_]{2,40}$'),
    from_status  TEXT NOT NULL CHECK (from_status IN ('pass', 'fail')),
    to_status    TEXT NOT NULL CHECK (to_status IN ('pass', 'fail')),
    changed_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_config_changes_agent ON config_changes (agent_id, changed_at DESC);
CREATE INDEX IF NOT EXISTS idx_config_changes_time ON config_changes (changed_at);

ALTER TABLE config_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE config_changes ENABLE ROW LEVEL SECURITY;
