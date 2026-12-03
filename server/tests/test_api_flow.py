"""The product, end to end: onboard -> register a machine -> submit inventory ->
findings appear -> triage -> upgrade fixes it. Runs against a real PostgreSQL."""

from sqlalchemy import text

from tests.helpers import onboard, pkg, register_machine, seed_threat_data, submit

LOG4J_VULNERABLE = pkg("log4j-core", "2.14.1", "manual")
VIM_OLD = pkg("vim", "8.0-1")  # exact-version match for the old vim CVE in the fixtures
SAFE = [pkg("bash", "5.1-6ubuntu1"), pkg("openssl", "3.0.13-0ubuntu3.4", source_package="openssl")]


async def test_full_flow(client, db):
    await seed_threat_data(db)
    admin = await onboard(client)
    agent = await register_machine(client, admin)

    accepted = await submit(client, agent, [LOG4J_VULNERABLE, VIM_OLD, *SAFE])
    assert accepted["packages_received"] == 4

    risks = (await client.get("/api/v1/risks", headers=admin.h)).json()
    assert risks["total"] == 2
    top, second = risks["items"]
    # Log4Shell: CVSS 10 (70 pts) + EPSS .97565 (195 pts) + public exploit (10 pts) -> capped at 100
    assert (top["cve_id"], top["final_score"], top["severity_label"]) == ("CVE-2021-44228", 100.0, "CRITICAL")
    assert top["has_exploit"] is True and top["epss_score"] == 0.97565 and top["cvss_score"] == 10.0
    assert (top["package_name"], top["package_version"], top["hostname"]) == ("log4j-core", "2.14.1", "web-01")
    assert top["cve_description"].startswith("Apache Log4j2")
    # Old vim CVE: CVSS v2 5.0 (35 pts) + tiny EPSS, no exploit
    assert second["cve_id"] == "CVE-2019-0001" and second["severity_label"] == "MEDIUM"
    assert second["has_exploit"] is False and 35 < second["final_score"] < 36

    summary = (await client.get("/api/v1/dashboard/summary", headers=admin.h)).json()
    assert (summary["total_machines"], summary["active_machines"]) == (1, 1)
    assert summary["open_risks"] == {"critical": 1, "high": 0, "medium": 1, "low": 0}
    assert summary["top_cves"][0]["cve_id"] == "CVE-2021-44228"
    assert summary["top_cves"][0]["affected_machines"] == 1
    assert len(summary["risk_trend"]) == 1 and summary["risk_trend"][0]["critical"] == 1

    machines = (await client.get("/api/v1/machines", headers=admin.h)).json()
    assert machines["total"] == 1
    m = machines["items"][0]
    assert m["hostname"] == "web-01" and m["ip_address"] == "10.0.1.42" and m["last_seen_at"]
    assert m["risk_summary"] == {"critical": 1, "high": 0, "medium": 1, "low": 0}

    # Triage: acknowledge, then resolve the Log4Shell finding
    rid = top["id"]
    ack = await client.patch(f"/api/v1/risks/{rid}", json={"status": "acknowledged"}, headers=admin.h)
    assert ack.status_code == 200 and ack.json()["status"] == "acknowledged"
    res = await client.patch(f"/api/v1/risks/{rid}", json={"status": "resolved"}, headers=admin.h)
    assert res.json()["status"] == "resolved" and res.json()["resolved_at"]
    summary = (await client.get("/api/v1/dashboard/summary", headers=admin.h)).json()
    assert summary["open_risks"]["critical"] == 0  # resolved findings are no longer "open"
    assert summary["risk_trend"][-1]["critical"] == 0  # and today's trend point follows at once
    live = (await client.get("/api/v1/machines", headers=admin.h)).json()["items"][0]["risk_summary"]
    assert live == {"critical": 0, "high": 0, "medium": 1, "low": 0}

    # Upgrading log4j fixes the finding: the next inventory no longer contains the old version
    await submit(client, agent, [pkg("log4j-core", "2.17.1", "manual"), VIM_OLD, *SAFE])
    risks = (await client.get("/api/v1/risks", headers=admin.h)).json()
    assert [r["cve_id"] for r in risks["items"]] == ["CVE-2019-0001"]


async def test_resubmitting_the_same_inventory_is_stable(client, db):
    await seed_threat_data(db)
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    for _ in range(3):
        await submit(client, agent, [LOG4J_VULNERABLE, *SAFE])
    async with db.begin() as conn:
        findings = (await conn.execute(text("SELECT count(*) FROM risk_scores"))).scalar()
        packages = (await conn.execute(text("SELECT count(*) FROM installed_packages"))).scalar()
        snapshots = (await conn.execute(text("SELECT count(*) FROM inventory_snapshots"))).scalar()
    assert (findings, packages, snapshots) == (1, 3, 3)  # history kept as snapshots, no row explosion


async def test_triage_status_survives_reprocessing(client, db):
    await seed_threat_data(db)
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    await submit(client, agent, [LOG4J_VULNERABLE])
    rid = (await client.get("/api/v1/risks", headers=admin.h)).json()["items"][0]["id"]
    await client.patch(f"/api/v1/risks/{rid}", json={"status": "false_positive"}, headers=admin.h)
    await submit(client, agent, [LOG4J_VULNERABLE])  # same package again
    item = (await client.get("/api/v1/risks", headers=admin.h)).json()["items"][0]
    assert item["id"] == rid and item["status"] == "false_positive"


async def test_new_feed_data_is_picked_up_by_rescoring(client, db):
    from app.services.pipeline import rescore_all

    admin = await onboard(client)
    agent = await register_machine(client, admin)
    await submit(client, agent, [LOG4J_VULNERABLE])  # no CVE data loaded yet
    assert (await client.get("/api/v1/risks", headers=admin.h)).json()["total"] == 0

    await seed_threat_data(db)  # tonight's feed sync
    assert await rescore_all(db) == 1
    risks = (await client.get("/api/v1/risks", headers=admin.h)).json()
    assert [r["cve_id"] for r in risks["items"]] == ["CVE-2021-44228"]


async def test_epss_and_exploit_changes_raise_the_score(client, db):
    from app.services.pipeline import rescore_all

    await seed_threat_data(db, with_epss=False, with_exploits=False)
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    await submit(client, agent, [LOG4J_VULNERABLE, VIM_OLD])
    before = {r["cve_id"]: r for r in (await client.get("/api/v1/risks", headers=admin.h)).json()["items"]}
    assert before["CVE-2021-44228"]["final_score"] == 70.0 and before["CVE-2021-44228"]["severity_label"] == "HIGH"

    await seed_threat_data(db)  # EPSS + exploit data arrive
    await rescore_all(db)
    after = {r["cve_id"]: r for r in (await client.get("/api/v1/risks", headers=admin.h)).json()["items"]}
    assert after["CVE-2021-44228"]["final_score"] == 100.0
    assert after["CVE-2021-44228"]["severity_label"] == "CRITICAL"
    assert after["CVE-2021-44228"]["id"] == before["CVE-2021-44228"]["id"]  # same finding, updated


async def test_risk_list_filters_search_and_paging(client, db):
    await seed_threat_data(db)
    admin = await onboard(client)
    agent = await register_machine(client, admin)
    await submit(client, agent, [LOG4J_VULNERABLE, VIM_OLD])

    def get(**params):
        return client.get("/api/v1/risks", params=params, headers=admin.h)

    assert (await get(severity="CRITICAL")).json()["total"] == 1
    assert (await get(severity="LOW")).json()["total"] == 0
    assert (await get(status="open")).json()["total"] == 2
    assert (await get(status="resolved")).json()["total"] == 0
    assert (await get(search="log4j")).json()["total"] == 1
    assert (await get(search="CVE-2019")).json()["total"] == 1
    assert (await get(search="%")).json()["total"] == 0  # % is a literal, not a wildcard
    assert (await get(agent_id=agent["agent_id"])).json()["total"] == 2
    assert (await get(agent_id="6f6b3a64-0000-4000-8000-000000000000")).json()["total"] == 0
    assert (await get(page_size=5)).status_code == 422  # below the allowed minimum
    assert (await get(severity="URGENT")).status_code == 422
    page = (await get(page=2, page_size=10)).json()
    assert page["items"] == [] and page["total"] == 2 and page["page"] == 2
