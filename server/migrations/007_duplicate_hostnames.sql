-- Phase 4d: several machines may share a hostname.
-- Default hostnames ("kali", "ubuntu", "DESKTOP-...") are common, and the unique index made the
-- second such machine fail to register with HOSTNAME_TAKEN. Machines are identified by agent id.
DROP INDEX IF EXISTS uq_agents_org_hostname;
