-- 9i: MSP partner accounts (Phase 2 item 3).
--
-- A partner is a managed-service provider that looks after several client organizations. It has
--   * staff (partner_members): they reach every client organization without being added to each one, at their partner role,
--   * one pooled machine limit shared by all its clients (machine_pool, set by the VRAS owner),
--   * branding for the documents its clients get (name, accent colour, small logo, optional hiding of the VRAS credit),
--   * a short activity log.
-- Client organizations point at their partner through organizations.partner_id.
-- Row level security is on with no policy: only the VRAS server (service role) reads these tables.

CREATE TABLE IF NOT EXISTS partners (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name             TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
    machine_pool     INTEGER NOT NULL DEFAULT 0 CHECK (machine_pool BETWEEN 0 AND 1000000),
    brand_name       TEXT CHECK (brand_name IS NULL OR char_length(brand_name) BETWEEN 1 AND 60),
    brand_color      TEXT CHECK (brand_color IS NULL OR brand_color ~ '^#[0-9a-fA-F]{6}$'),
    brand_logo       BYTEA CHECK (brand_logo IS NULL OR octet_length(brand_logo) <= 102400),
    hide_vras_credit BOOLEAN NOT NULL DEFAULT false,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_partners_name ON partners (lower(name));

CREATE TABLE IF NOT EXISTS partner_members (
    partner_id UUID NOT NULL REFERENCES partners(id) ON DELETE CASCADE,
    user_id    UUID NOT NULL,
    email      TEXT,
    role       TEXT NOT NULL DEFAULT 'viewer' CHECK (role IN ('admin', 'analyst', 'viewer')),
    added_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (partner_id, user_id)
);
-- one partner per person keeps "which partner am I in" unambiguous
CREATE UNIQUE INDEX IF NOT EXISTS idx_partner_members_user ON partner_members (user_id);

CREATE TABLE IF NOT EXISTS partner_log (
    id          BIGSERIAL PRIMARY KEY,
    partner_id  UUID NOT NULL REFERENCES partners(id) ON DELETE CASCADE,
    actor_email TEXT,
    action      TEXT NOT NULL CHECK (char_length(action) <= 60),
    detail      JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_partner_log_partner ON partner_log (partner_id, created_at DESC);

ALTER TABLE organizations ADD COLUMN IF NOT EXISTS partner_id UUID REFERENCES partners(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_organizations_partner ON organizations (partner_id) WHERE partner_id IS NOT NULL;

ALTER TABLE partners        ENABLE ROW LEVEL SECURITY;
ALTER TABLE partner_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE partner_log     ENABLE ROW LEVEL SECURITY;
