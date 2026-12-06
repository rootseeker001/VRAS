-- Phase 8k (roadmap item 9): read-only API keys, so reports and scripts can read VRAS data without a person's login.
--
-- A key is a random 256-bit secret shown ONCE when it is created; only its SHA-256 hash is stored (same as agent
-- tokens), so a database leak does not leak working keys. A key belongs to the organization (not to the admin who
-- made it), acts as a *viewer*, can only call an allow-list of read endpoints (see app/deps.py), and can be revoked
-- at any time. Row level security is on with no policy: only the VRAS API reads this table.

CREATE TABLE IF NOT EXISTS api_keys (
    id            UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id        UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name          TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 60),
    key_prefix    TEXT NOT NULL,                       -- first characters, so a key can be recognised in the list
    key_hash      TEXT NOT NULL UNIQUE,
    created_by    UUID NOT NULL,
    created_by_email TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ,                         -- NULL = never expires
    last_used_at  TIMESTAMPTZ,                         -- updated at most every 10 minutes
    revoked_at    TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_api_keys_org ON api_keys (org_id);
ALTER TABLE api_keys ENABLE ROW LEVEL SECURITY;
