-- Phase 6: teams, owner console, audit log, weekly digest.
--
-- * org_members.email   - shown in the members list (auth.users is not readable from the API's test database)
-- * org_invites         - pending invitations; accepted by signing in with the invited address
-- * platform_admins     - the product owner(s) who may use the owner console
-- * audit_log           - who did what inside an organization
-- * organizations.suspended_at / weekly_digest

ALTER TABLE organizations ADD COLUMN IF NOT EXISTS suspended_at TIMESTAMPTZ;
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS weekly_digest BOOLEAN NOT NULL DEFAULT true;
ALTER TABLE org_members ADD COLUMN IF NOT EXISTS email TEXT;

-- Fill in e-mail addresses for people who joined before this migration (Supabase only).
DO $$
BEGIN
  IF to_regclass('auth.users') IS NOT NULL THEN
    EXECUTE 'UPDATE org_members m SET email = lower(u.email) FROM auth.users u WHERE u.id = m.user_id AND m.email IS NULL';
  END IF;
END $$;

CREATE TABLE IF NOT EXISTS org_invites (
    id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id      UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    email       TEXT NOT NULL CHECK (email = lower(email) AND length(email) BETWEEN 3 AND 254),
    role        TEXT NOT NULL CHECK (role IN ('viewer', 'analyst', 'admin')),
    invited_by  UUID,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,
    accepted_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_org_invites_open ON org_invites (org_id, email) WHERE accepted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_org_invites_email ON org_invites (email) WHERE accepted_at IS NULL;

CREATE TABLE IF NOT EXISTS platform_admins (
    user_id    UUID PRIMARY KEY,
    email      TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS audit_log (
    id          BIGSERIAL PRIMARY KEY,
    org_id      UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    actor_id    UUID,
    actor_email TEXT,
    action      TEXT NOT NULL,
    target      TEXT,
    detail      JSONB,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_audit_log_org_time ON audit_log (org_id, created_at DESC, id DESC);

-- Only the API (which connects with full rights) reads these tables; the public Supabase API must not.
ALTER TABLE org_invites ENABLE ROW LEVEL SECURITY;
ALTER TABLE platform_admins ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
