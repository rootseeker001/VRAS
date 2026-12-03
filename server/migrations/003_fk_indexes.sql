-- ============================================================
-- VRAS migration 003 - indexes for foreign keys flagged by Supabase's advisor
--  * alert_rules.org_id        read on every inventory run (rules of the org)
--  * alert_events.risk_id      checked when stale findings are deleted
--  * inventory_snapshots.agent_id  checked when a machine is removed / snapshots pruned
-- ============================================================
CREATE INDEX idx_alert_rules_org_id ON alert_rules(org_id);
CREATE INDEX idx_alert_events_risk_id ON alert_events(risk_id);
CREATE INDEX idx_snapshots_agent_id ON inventory_snapshots(agent_id);
