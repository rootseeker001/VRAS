-- Phase 8e (roadmap item 3): machine groups.
--
-- A group is a named set of machines ("Production", "Finance laptops", "Kali lab"). A machine can be
-- in several groups, so a group also works as a tag. Groups filter Risks, Actions, Machines,
-- Software, Overview and Report, and later become the update rings (roadmap item 16).
--
-- Tenant safety is enforced by the database, not only by the API: membership rows carry org_id and
-- composite foreign keys force the group and the machine to belong to that same organization.

-- Target of the composite foreign key below (id is already unique, so this adds no restriction).
ALTER TABLE agents ADD CONSTRAINT uq_agents_id_org UNIQUE (id, org_id);

CREATE TABLE IF NOT EXISTS machine_groups (
    id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id      UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name        TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 40),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_machine_groups_id_org UNIQUE (id, org_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_machine_groups_org_name ON machine_groups (org_id, lower(name));

CREATE TABLE IF NOT EXISTS machine_group_members (
    group_id  UUID NOT NULL,
    agent_id  UUID NOT NULL,
    org_id    UUID NOT NULL,
    PRIMARY KEY (group_id, agent_id),
    FOREIGN KEY (group_id, org_id) REFERENCES machine_groups (id, org_id) ON DELETE CASCADE,
    FOREIGN KEY (agent_id, org_id) REFERENCES agents (id, org_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_machine_group_members_agent ON machine_group_members (agent_id);
CREATE INDEX IF NOT EXISTS idx_machine_group_members_org ON machine_group_members (org_id);

ALTER TABLE machine_groups ENABLE ROW LEVEL SECURITY;
ALTER TABLE machine_group_members ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "members read own groups" ON machine_groups;
CREATE POLICY "members read own groups" ON machine_groups
    FOR SELECT TO authenticated USING (org_id IN (SELECT private.user_org_ids()));
DROP POLICY IF EXISTS "members read own group members" ON machine_group_members;
CREATE POLICY "members read own group members" ON machine_group_members
    FOR SELECT TO authenticated USING (org_id IN (SELECT private.user_org_ids()));
