"""Alert rules, the alert log, and the email digest."""

import httpx
from sqlalchemy import text

from app.config import Settings
from app.services import notifier
from tests.helpers import (
    add_member,
    onboard,
    pkg,
    register_machine,
    seed_threat_data,
    submit,
)

API = "/api/v1"
LOG4J = pkg("log4j-core", "2.14.1", "manual")  # CRITICAL in the fixtures
VIM = pkg("vim", "8.0-1")  # MEDIUM in the fixtures


def rule(name="Critical only", threshold="CRITICAL", emails=("ops@example.com",)):
    return {"name": name, "severity_threshold": threshold, "notify_email": list(emails)}


# ---------------------------------------------------------------- rules CRUD


async def test_create_list_and_delete_rules(client, db):
    admin = await onboard(client)
    created = await client.post(f"{API}/alerts/rules", json=rule(), headers=admin.h)
    assert created.status_code == 201
    rule_id = created.json()["id"]

    listed = (await client.get(f"{API}/alerts/rules", headers=admin.h)).json()
    assert len(listed) == 1
    assert listed[0]["name"] == "Critical only" and listed[0]["notify_email"] == ["ops@example.com"]
    assert listed[0]["is_active"] is True

    assert (await client.delete(f"{API}/alerts/rules/{rule_id}", headers=admin.h)).status_code == 204
    assert (await client.delete(f"{API}/alerts/rules/{rule_id}", headers=admin.h)).status_code == 404
    assert (await client.get(f"{API}/alerts/rules", headers=admin.h)).json() == []


async def test_rule_validation(client, db):
    admin = await onboard(client)

    def post(body):
        return client.post(f"{API}/alerts/rules", json=body, headers=admin.h)

    assert (await post(rule(threshold="URGENT"))).status_code == 422
    assert (await post(rule(emails=[]))).status_code == 422
    assert (await post(rule(emails=["not-an-email"]))).status_code == 422
    assert (await post(rule(name="  "))).status_code == 422
    assert (await post(rule(emails=[f"u{i}@example.com" for i in range(21)]))).status_code == 422


async def test_rule_count_is_capped(client, db):
    admin = await onboard(client)
    async with db.begin() as conn:
        await conn.execute(
            text(
                """INSERT INTO alert_rules (org_id, name, severity_threshold, notify_email, created_by)
                   SELECT :o, 'r' || g, 'HIGH', ARRAY['a@example.com'], :u FROM generate_series(1, 50) g"""
            ),
            {"o": admin.org_id, "u": admin.id},
        )
    resp = await client.post(f"{API}/alerts/rules", json=rule(), headers=admin.h)
    assert resp.status_code == 409 and resp.json()["code"] == "TOO_MANY_RULES"


async def test_rules_are_private_to_their_org(client, db):
    alice, bob = await onboard(client, "Alice"), await onboard(client, "Bob")
    rule_id = (await client.post(f"{API}/alerts/rules", json=rule(), headers=alice.h)).json()["id"]
    assert (await client.get(f"{API}/alerts/rules", headers=bob.h)).json() == []
    assert (await client.delete(f"{API}/alerts/rules/{rule_id}", headers=bob.h)).status_code == 404
    assert len((await client.get(f"{API}/alerts/rules", headers=alice.h)).json()) == 1


# ---------------------------------------------------------------- firing


async def test_new_findings_fire_matching_rules_once(client, db):
    await seed_threat_data(db)
    admin = await onboard(client)
    viewer = await add_member(db, admin.org_id, "viewer")
    await client.post(f"{API}/alerts/rules", json=rule("crit", "CRITICAL"), headers=admin.h)
    await client.post(f"{API}/alerts/rules", json=rule("medium+", "MEDIUM"), headers=admin.h)
    agent = await register_machine(client, admin)

    await submit(client, agent, [LOG4J, VIM])
    events = (await client.get(f"{API}/alerts/events", headers=viewer.h)).json()
    fired = sorted((e["rule_name"], e["cve_id"]) for e in events)
    # "crit" matches only Log4Shell; "medium+" matches both findings
    assert fired == [
        ("crit", "CVE-2021-44228"),
        ("medium+", "CVE-2019-0001"),
        ("medium+", "CVE-2021-44228"),
    ]
    assert all(e["hostname"] == "web-01" for e in events)

    # The same findings on later syncs do not alert again, nor does triage
    await submit(client, agent, [LOG4J, VIM])
    risk_id = (await client.get(f"{API}/risks", headers=admin.h)).json()["items"][0]["id"]
    await client.patch(f"{API}/risks/{risk_id}", json={"status": "acknowledged"}, headers=admin.h)
    await submit(client, agent, [LOG4J, VIM])
    assert len((await client.get(f"{API}/alerts/events", headers=admin.h)).json()) == 3


async def test_a_new_finding_on_an_existing_machine_alerts(client, db):
    await seed_threat_data(db)
    admin = await onboard(client)
    await client.post(f"{API}/alerts/rules", json=rule("any", "LOW"), headers=admin.h)
    agent = await register_machine(client, admin)
    await submit(client, agent, [VIM])
    assert len((await client.get(f"{API}/alerts/events", headers=admin.h)).json()) == 1
    await submit(client, agent, [VIM, LOG4J])  # a new vulnerable package appears
    events = (await client.get(f"{API}/alerts/events", headers=admin.h)).json()
    assert sorted(e["cve_id"] for e in events) == ["CVE-2019-0001", "CVE-2021-44228"]


async def test_inactive_rules_and_other_orgs_do_not_fire(client, db):
    await seed_threat_data(db)
    admin, other = await onboard(client), await onboard(client, "Other")
    await client.post(f"{API}/alerts/rules", json=rule("off", "LOW"), headers=admin.h)
    await client.post(f"{API}/alerts/rules", json=rule("theirs", "LOW"), headers=other.h)
    async with db.begin() as conn:
        await conn.execute(text("UPDATE alert_rules SET is_active = false WHERE name = 'off'"))
    agent = await register_machine(client, admin)
    await submit(client, agent, [LOG4J])
    assert (await client.get(f"{API}/alerts/events", headers=admin.h)).json() == []
    assert (await client.get(f"{API}/alerts/events", headers=other.h)).json() == []


async def test_events_limit_parameter(client, db):
    admin = await onboard(client)
    assert (await client.get(f"{API}/alerts/events", params={"limit": 0}, headers=admin.h)).status_code == 422
    assert (await client.get(f"{API}/alerts/events", params={"limit": 201}, headers=admin.h)).status_code == 422
    assert (await client.get(f"{API}/alerts/events", params={"limit": 5}, headers=admin.h)).json() == []


async def test_email_is_sent_once_per_rule_and_marked_on_the_event(client, db, monkeypatch):
    await seed_threat_data(db)
    sent = []

    async def fake_send(settings, to, subject, html, client=None):
        sent.append((to, subject, html))
        return True

    monkeypatch.setattr(notifier, "send_email", fake_send)
    admin = await onboard(client)
    await client.post(f"{API}/alerts/rules", json=rule("mail me", "MEDIUM", ["a@example.com", "b@example.com"]), headers=admin.h)
    agent = await register_machine(client, admin)
    await submit(client, agent, [LOG4J, VIM])

    assert len(sent) == 1  # one digest covering both findings, not one email per finding
    to, subject, html = sent[0]
    assert to == ["a@example.com", "b@example.com"]
    assert "2 new finding(s)" in subject
    assert "CVE-2021-44228" in html and "CVE-2019-0001" in html and "web-01" in html
    events = (await client.get(f"{API}/alerts/events", headers=admin.h)).json()
    assert [e["channels"] for e in events] == [["email"], ["email"]]

    await submit(client, agent, [LOG4J, VIM])
    assert len(sent) == 1  # nothing new, nothing sent


async def test_failed_email_still_records_the_alert(client, db, monkeypatch):
    await seed_threat_data(db)

    async def failing_send(*args, **kwargs):
        return False

    monkeypatch.setattr(notifier, "send_email", failing_send)
    admin = await onboard(client)
    await client.post(f"{API}/alerts/rules", json=rule(), headers=admin.h)
    agent = await register_machine(client, admin)
    await submit(client, agent, [LOG4J])
    events = (await client.get(f"{API}/alerts/events", headers=admin.h)).json()
    assert len(events) == 1 and events[0]["channels"] == []  # visible in the dashboard, not emailed


# ---------------------------------------------------------------- notifier unit tests


def test_digest_escapes_html_and_truncates():
    finding = {"severity": "HIGH", "cve_id": "CVE-1", "hostname": "<script>x</script>", "package": "a&b", "score": 61.234}
    subject, html = notifier.build_digest("Rule <b>1</b>", [finding] * 3, limit=2)
    assert "3 new finding(s)" in subject
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert "a&amp;b" in html and "61.2" in html
    assert "...and 1 more." in html and html.count("<td>CVE-1</td>") == 2


async def test_send_email_skips_without_key_or_recipients():
    no_key = Settings(resend_api_key="", database_url="postgresql://x/y")
    assert await notifier.send_email(no_key, ["a@example.com"], "s", "h") is False
    with_key = Settings(resend_api_key="re_test", database_url="postgresql://x/y")
    assert await notifier.send_email(with_key, [], "s", "h") is False


async def test_send_email_calls_resend_and_reports_failures():
    settings = Settings(resend_api_key="re_test", alert_from_email="VRAS <alerts@example.com>", database_url="postgresql://x/y")
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"id": "1"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        assert await notifier.send_email(settings, ["a@example.com"], "Subj", "<p>hi</p>", client=http) is True
    req = seen[0]
    assert str(req.url) == "https://api.resend.com/emails"
    assert req.headers["authorization"] == "Bearer re_test"
    body = httpx.Response(200, content=req.content).json()
    assert body == {"from": "VRAS <alerts@example.com>", "to": ["a@example.com"], "subject": "Subj", "html": "<p>hi</p>"}

    for transport in (
        httpx.MockTransport(lambda r: httpx.Response(422, text="bad")),
        httpx.MockTransport(lambda r: (_ for _ in ()).throw(httpx.ConnectError("down"))),
    ):
        async with httpx.AsyncClient(transport=transport) as http:
            assert await notifier.send_email(settings, ["a@example.com"], "s", "h", client=http) is False
