-- Phase 9b (Phase 2 item 6): ticket hand-off.
--
-- One row per place an organization sends tickets to, set up once by an admin:
--   github_link  a GitHub repository ("owner/name"); the dashboard opens GitHub's "New issue" page pre-filled. Nothing secret.
--   webhook      a URL that receives the ticket as JSON (Jira Automation incoming webhook, Zapier, n8n ...). The URL is a secret.
--   github_api   a repository plus a personal access token; VRAS creates the issue itself.
--   jira_api     a Jira Cloud site, project key, account e-mail and API token; VRAS creates the issue itself.
-- Tokens are stored ENCRYPTED (AES-256-GCM, key = the SECRETS_KEY setting) in secret_enc. The table has row level security on
-- and no policy, so neither the dashboard login nor the Supabase REST API can read it; the VRAS API never returns a token or
-- a full webhook URL, and the table is left out of "Download my data".

CREATE TABLE IF NOT EXISTS ticket_destinations (
    id            UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id        UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name          TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 60),
    kind          TEXT NOT NULL CHECK (kind IN ('github_link', 'webhook', 'github_api', 'jira_api')),
    target        TEXT NOT NULL CHECK (char_length(target) <= 500),  -- owner/name, webhook URL, or Jira site address
    project_key   TEXT CHECK (project_key IS NULL OR char_length(project_key) <= 20),       -- Jira only
    issue_type    TEXT CHECK (issue_type IS NULL OR char_length(issue_type) <= 40),         -- Jira only
    account_email TEXT CHECK (account_email IS NULL OR char_length(account_email) <= 254),  -- Jira only
    secret_enc    TEXT CHECK (secret_enc IS NULL OR char_length(secret_enc) <= 2000),       -- encrypted token
    created_by    UUID NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at  TIMESTAMPTZ,
    last_ok_at    TIMESTAMPTZ,
    last_error    TEXT,
    UNIQUE (org_id, name),
    CHECK ((kind IN ('github_api', 'jira_api')) = (secret_enc IS NOT NULL)),
    CHECK ((kind = 'jira_api') = (project_key IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_ticket_destinations_org ON ticket_destinations (org_id);
ALTER TABLE ticket_destinations ENABLE ROW LEVEL SECURITY;
