"""Finding history: every finding is recorded from first seen to closed, whatever closes it."""

import os
from pathlib import Path

import asyncpg
from sqlalchemy import text

from app.config import Settings
from app.services.history import prune_history
from app.services.pipeline import rescore_all
from tests.helpers import onboard, pkg, register_machine, submit
from tests.test_distro_pipeline import add_cve, risks

MIGRATION = Path(__file__).resolve().parent.parent / "migrations" / "013_finding_history.sql"


async def history(db, org_id=None):
    async with db.connect() as conn:
        rows = await conn.execute(
            text(
                """SELECT cve_id, hostname, package_name, package_version, severity_label, final_score, was_kev,
                          first_seen_estimated, closed_at, closed_reason, agent_id
                   FROM finding_history ORDER BY first_seen_at, cve_id"""
            )
        )
        return rows.all()


async def setup(client, db, cve="CVE-2099-0301", fixed_before="3.0"):
    await add_cve(db, cve, "acme", "widget", fixed_before)
    admin = await onboard(client)
    agent = await register_machine(client, admin, "web-01", os_version="CentOS Linux 7")
    return admin, agent


async def test_a_new_finding_is_recorded_as_open(client, db):
    admin, agent = await setup(client, db)
    await submit(client, agent, [pkg("widget", "1.0-1", source="rpm")])
    (row,) = await history(db)
    assert (row.cve_id, row.hostname, row.package_name, row.package_version) == (
        "CVE-2099-0301", "web-01", "widget", "1.0-1")  # fmt: skip
    assert row.closed_at is None and row.closed_reason is None
    assert row.first_seen_estimated is False and row.was_kev is False
    assert row.severity_label == "HIGH"


async def test_reporting_the_same_finding_again_adds_nothing(client, db):
    admin, agent = await setup(client, db)
    for _ in range(3):
        await submit(client, agent, [pkg("widget", "1.0-1", source="rpm")])
    assert len(await history(db)) == 1


async def test_updating_the_software_closes_the_finding_as_fixed(client, db):
    admin, agent = await setup(client, db)
    await submit(client, agent, [pkg("widget", "1.0-1", source="rpm")])
    await submit(client, agent, [pkg("widget", "3.1-1", source="rpm")])
    assert (await risks(client, admin))["total"] == 0  # gone from the live list
    (row,) = await history(db)  # but not from history
    assert row.closed_reason == "fixed" and row.closed_at is not None


async def test_removing_the_software_closes_the_finding_as_fixed(client, db):
    admin, agent = await setup(client, db)
    await submit(client, agent, [pkg("widget", "1.0-1", source="rpm"), pkg("bash", "5.0", source="rpm")])
    await submit(client, agent, [pkg("bash", "5.0", source="rpm")])
    assert [r.closed_reason for r in await history(db)] == ["fixed"]


async def test_a_person_resolving_or_reopening_a_finding_is_recorded(client, db):
    admin, agent = await setup(client, db)
    await submit(client, agent, [pkg("widget", "1.0-1", source="rpm")])
    item = (await risks(client, admin))["items"][0]

    async def set_status(status):
        resp = await client.patch(f"/api/v1/risks/{item['id']}", json={"status": status}, headers=admin.h)
        assert resp.status_code == 200, resp.text
        return (await history(db))[0]

    assert (await set_status("acknowledged")).closed_at is None  # acknowledged is still open work
    resolved = await set_status("resolved")
    assert resolved.closed_reason == "resolved" and resolved.closed_at is not None
    reopened = await set_status("open")
    assert reopened.closed_at is None and reopened.closed_reason is None
    assert (await set_status("false_positive")).closed_reason == "false_positive"
    assert len(await history(db)) == 1


async def test_a_person_closing_it_is_not_overwritten_when_the_software_is_updated_later(client, db):
    admin, agent = await setup(client, db)
    await submit(client, agent, [pkg("widget", "1.0-1", source="rpm")])
    item = (await risks(client, admin, status="open"))["items"][0]
    await client.patch(f"/api/v1/risks/{item['id']}", json={"status": "false_positive"}, headers=admin.h)
    before = (await history(db))[0]
    await submit(client, agent, [pkg("widget", "3.1-1", source="rpm")])
    after = (await history(db))[0]
    assert after.closed_reason == "false_positive" and after.closed_at == before.closed_at


async def test_data_changes_are_not_counted_as_fixes(client, db):
    """If the CVE data stops matching, the machine was not patched, so it must not look like a fix."""
    admin, agent = await setup(client, db)
    await submit(client, agent, [pkg("widget", "1.0-1", source="rpm")])
    async with db.begin() as conn:
        await conn.execute(text("DELETE FROM cpe_matches WHERE cve_id = 'CVE-2099-0301'"))
    await rescore_all(db)
    assert (await risks(client, admin))["total"] == 0
    (row,) = await history(db)
    assert row.closed_reason == "no_longer_matches"
    # and the one-off marker did not leak into later closures
    async with db.begin() as conn:
        assert (await conn.execute(text("SELECT current_setting('vras.close_reason', true)"))).scalar() in (None, "")


async def test_deleting_a_machine_keeps_its_history_but_not_as_a_fix(client, db):
    admin, agent = await setup(client, db)
    await submit(client, agent, [pkg("widget", "1.0-1", source="rpm")])
    machines = (await client.get("/api/v1/machines", headers=admin.h)).json()
    machine_id = (machines["items"] if isinstance(machines, dict) else machines)[0]["agent_id"]
    assert (await client.delete(f"/api/v1/machines/{machine_id}", headers=admin.h)).status_code == 204
    (row,) = await history(db)
    assert row.closed_reason == "machine_removed" and row.agent_id is None and row.hostname == "web-01"


async def test_a_finding_that_comes_back_is_a_new_record(client, db):
    admin, agent = await setup(client, db)
    await submit(client, agent, [pkg("widget", "1.0-1", source="rpm")])
    await submit(client, agent, [pkg("widget", "3.1-1", source="rpm")])
    await submit(client, agent, [pkg("widget", "1.0-1", source="rpm")])  # rolled back
    reasons = [r.closed_reason for r in await history(db)]
    assert reasons == ["fixed", None]


async def test_a_changed_score_updates_the_record(client, db):
    admin, agent = await setup(client, db)
    await submit(client, agent, [pkg("widget", "1.0-1", source="rpm")])
    async with db.begin() as conn:
        await conn.execute(text("UPDATE cves SET cvss_v3_score = 3.0 WHERE cve_id = 'CVE-2099-0301'"))
    await rescore_all(db)
    (row,) = await history(db)
    assert row.severity_label == "LOW" and float(row.final_score) < 30


async def test_kev_status_is_recorded(client, db):
    admin, agent = await setup(client, db)
    async with db.begin() as conn:
        await conn.execute(
            text("INSERT INTO exploit_references (cve_id, source, exploit_id) VALUES ('CVE-2099-0301', 'cisa_kev', 'x')")
        )
    await submit(client, agent, [pkg("widget", "1.0-1", source="rpm")])
    assert (await history(db))[0].was_kev is True


async def test_history_is_in_the_organization_export_and_stays_inside_the_org(client, db):
    admin, agent = await setup(client, db)
    await submit(client, agent, [pkg("widget", "1.0-1", source="rpm")])
    other = await onboard(client, "Other")
    data = (await client.get("/api/v1/org/export", headers=admin.h)).json()
    assert [h["cve_id"] for h in data["finding_history"]] == ["CVE-2099-0301"]
    assert (await client.get("/api/v1/org/export", headers=other.h)).json()["finding_history"] == []


async def test_deleting_the_organization_removes_its_history(client, db):
    admin, agent = await setup(client, db)
    await submit(client, agent, [pkg("widget", "1.0-1", source="rpm")])
    resp = await client.request("DELETE", "/api/v1/org", json={"confirm_name": "Acme Corp"}, headers=admin.h)
    assert resp.status_code == 204
    assert await history(db) == []


async def test_old_closed_history_is_pruned_and_open_findings_never_are(client, db):
    admin, agent = await setup(client, db)
    await add_cve(db, "CVE-2099-0302", "acme", "gadget", "3.0")
    await submit(client, agent, [pkg("widget", "1.0-1", source="rpm"), pkg("gadget", "1.0-1", source="rpm")])
    await submit(client, agent, [pkg("widget", "3.1-1", source="rpm"), pkg("gadget", "1.0-1", source="rpm")])
    async with db.begin() as conn:  # make the closed one old
        await conn.execute(text("UPDATE finding_history SET closed_at = now() - interval '500 days' WHERE closed_at IS NOT NULL"))
        await conn.execute(text("UPDATE finding_history SET first_seen_at = now() - interval '900 days'"))
    assert await prune_history(db, Settings(history_keep_days=0)) == 0  # 0 = keep forever
    assert await prune_history(db, Settings(history_keep_days=400)) == 1
    (row,) = await history(db)
    assert row.cve_id == "CVE-2099-0302" and row.closed_at is None


async def test_findings_that_existed_before_the_table_are_backfilled_and_marked_estimated():
    """Run the migration again against a database that has findings but no history (the live situation)."""
    conn = await asyncpg.connect(os.environ["DATABASE_URL"])
    try:
        org = await conn.fetchval("INSERT INTO organizations (name, slug) VALUES ('Old', 'old-org') RETURNING id")
        agent = await conn.fetchval(
            """INSERT INTO agents (org_id, token_hash, hostname, os_type) VALUES ($1, 'h', 'old-host', 'linux') RETURNING id""",
            org,
        )
        await conn.execute("INSERT INTO cves (cve_id, description, cvss_v3_score, severity) VALUES ('CVE-2099-0399', 'x', 5, 'MEDIUM')")
        snap = await conn.fetchval("INSERT INTO inventory_snapshots (agent_id, package_count) VALUES ($1, 1) RETURNING id", agent)
        pid = await conn.fetchval(
            """INSERT INTO installed_packages (agent_id, snapshot_id, name, version, install_source)
               VALUES ($1, $2, 'oldpkg', '1', 'dpkg') RETURNING id""",
            agent, snap,
        )  # fmt: skip
        await conn.execute("ALTER TABLE risk_scores DISABLE TRIGGER USER")
        await conn.execute(
            """INSERT INTO risk_scores (org_id, agent_id, package_id, cve_id, final_score, severity_label, status, resolved_at)
               VALUES ($1, $2, $3, 'CVE-2099-0399', 50, 'MEDIUM', 'resolved', now())""",
            org, agent, pid,
        )  # fmt: skip
        await conn.execute("ALTER TABLE risk_scores ENABLE TRIGGER USER")
        assert await conn.fetchval("SELECT count(*) FROM finding_history WHERE org_id = $1", org) == 0
        await conn.execute(MIGRATION.read_text())  # idempotent
        await conn.execute(MIGRATION.read_text())
        rows = await conn.fetch("SELECT * FROM finding_history WHERE org_id = $1", org)
        assert len(rows) == 1
        assert rows[0]["first_seen_estimated"] is True and rows[0]["closed_reason"] == "resolved"
        assert rows[0]["hostname"] == "old-host" and rows[0]["package_name"] == "oldpkg"
        await conn.execute("DELETE FROM organizations WHERE id = $1", org)
    finally:
        await conn.close()
