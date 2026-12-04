-- Phase 4e: let admins give a machine a name of their own.
-- Hostnames are not unique and VMs often share an IP (VirtualBox NAT gives every VM 10.0.2.15),
-- so neither identifies a machine. display_name is optional; the dashboard shows it instead of the
-- reported hostname when set.
ALTER TABLE agents ADD COLUMN IF NOT EXISTS display_name TEXT CHECK (display_name IS NULL OR length(display_name) BETWEEN 1 AND 60);
