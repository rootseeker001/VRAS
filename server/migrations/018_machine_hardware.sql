-- Phase 8i (roadmap item 7): system and hardware details reported by the agent (agent 0.3.0 and later).
--
-- One row per machine, replaced field by field every time the agent reports (a field the agent could not
-- read this time keeps its last value). Serial numbers and MAC addresses are asset data, so like
-- installed_packages the table has row level security on and no policy: only the VRAS API reads it.

CREATE TABLE IF NOT EXISTS machine_hardware (
    agent_id         UUID PRIMARY KEY,
    org_id           UUID NOT NULL,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    os_name          TEXT,                 -- "Microsoft Windows 11 Pro", "Ubuntu 22.04.5 LTS"
    os_build         TEXT,                 -- Windows build "10.0.22631.4460"; Linux kernel release
    os_edition       TEXT,                 -- Windows EditionID such as "Professional" or "EnterpriseS"
    manufacturer     TEXT,
    model            TEXT,
    serial_number    TEXT,
    cpu_model        TEXT,
    cpu_cores        INTEGER CHECK (cpu_cores BETWEEN 1 AND 4096),
    ram_mb           INTEGER CHECK (ram_mb BETWEEN 1 AND 16000000),
    disks            JSONB,                -- [{"name": "/", "total_gb": 100.0, "free_gb": 40.2}]
    mac_addresses    TEXT[],
    uptime_seconds   BIGINT CHECK (uptime_seconds >= 0),
    reboot_required  BOOLEAN,              -- NULL = the agent cannot tell on this system
    FOREIGN KEY (agent_id, org_id) REFERENCES agents (id, org_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_machine_hardware_org ON machine_hardware (org_id);
ALTER TABLE machine_hardware ENABLE ROW LEVEL SECURITY;

-- Saved reports (migration 017) gain a hardware inventory report.
ALTER TABLE report_schedules DROP CONSTRAINT IF EXISTS report_schedules_report_type_check;
ALTER TABLE report_schedules ADD CONSTRAINT report_schedules_report_type_check
    CHECK (report_type IN ('vulnerabilities', 'machines', 'software', 'remediation', 'hardware'));
