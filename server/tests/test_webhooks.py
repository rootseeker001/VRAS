"""Webhook alerts: the safety rules, the messages, the settings API and when messages are sent."""

import httpx
import pytest
from sqlalchemy import text

from app.config import Settings
from app.services import webhooks
from tests.helpers import add_member, onboard, pkg, register_machine, seed_threat_data, submit

API = "/api/v1"
PUBLIC = ["93.184.216.34"]
SECRET_URL = "https://hooks.slack.com/services/T000/B000/SECRETTOKEN1234"
LOG4J = pkg("log4j-core", "2.14.1", "manual")  # CRITICAL in the fixtures
VIM = pkg("vim", "8.0-1")  # MEDIUM in the fixtures


async def public_resolver(host):
    return PUBLIC


def recorder(monkeypatch, result=(True, "ok")):
    """Replace the network call; returns the list of (url, payload) it was asked to send."""
    sent = []

    async def fake(url, payload, **kw):
        sent.append((url, payload))
        return result

    monkeypatch.setattr(webhooks, "post_json", fake)
    return sent


@pytest.fixture(autouse=True)
def fake_dns(monkeypatch):
    """Every host name resolves to a public address, so tests never touch the network."""
    monkeypatch.setattr(webhooks, "_system_resolver", public_resolver)


# ------------------------------------------------------------------ address rules (no database)


@pytest.mark.parametrize(
    "ip",
    ["10.0.0.1", "127.0.0.1", "169.254.169.254", "192.168.1.1", "172.16.5.4", "100.64.0.1", "0.0.0.0", "224.0.0.1",
     "255.255.255.255", "::1", "fe80::1", "fc00::1", "::ffff:10.0.0.1", "::ffff:127.0.0.1", "64:ff9b::a00:1",
     "2002:a00:1::", "2001::1", "::", "not an ip"],
)  # fmt: skip
def test_private_and_special_addresses_are_refused(ip):
    assert webhooks.is_public_ip(ip) is False


@pytest.mark.parametrize("ip", ["8.8.8.8", "93.184.216.34", "2606:4700:4700::1111", "::ffff:8.8.8.8"])
def test_public_addresses_are_allowed(ip):
    assert webhooks.is_public_ip(ip) is True


@pytest.mark.parametrize(
    "url",
    [
        "http://hooks.slack.com/x", "ftp://hooks.slack.com/x", "hooks.slack.com/x", "https://user:pw@hooks.slack.com/x",
        "https://hooks.slack.com@evil.example.com/x", "https://hooks.slack.com:8443/x", "https://hooks.slack.com:80/x",
        "https://127.0.0.1/x", "https://10.1.2.3/x", "https://[::1]/x", "https://169.254.169.254/latest/meta-data",
        "https://localhost/x", "https://intranet/x", "https://hooks.slack.com/x y", "https://hooks.slack.com/x#frag",
        "https://", "", "https://hooks.slack.com/" + "a" * 500, "https://2130706433/x",
    ],
)  # fmt: skip
def test_unsafe_or_malformed_addresses_are_refused(url):
    with pytest.raises(webhooks.UnsafeUrl):
        webhooks.check_url(url)


def test_a_normal_address_is_accepted_and_normalised():
    assert webhooks.check_url("https://Hooks.Slack.com./services/T/B/x?a=1") == ("hooks.slack.com", "/services/T/B/x?a=1")
    assert webhooks.check_url("https://discord.com:443/api/webhooks/1/2") == ("discord.com", "/api/webhooks/1/2")


async def test_every_address_a_name_resolves_to_must_be_public():
    async def mixed(host):
        return ["93.184.216.34", "10.0.0.5"]

    async def broken(host):
        raise OSError("no such host")

    async def empty(host):
        return []

    for resolver in (mixed, broken, empty):
        with pytest.raises(webhooks.UnsafeUrl):
            await webhooks.resolve_public("example.com", resolver)
    assert await webhooks.resolve_public("example.com", public_resolver) == PUBLIC


# ------------------------------------------------------------------ the network call (fake transport)


def transport(handler):
    return httpx.MockTransport(handler)


async def test_the_checked_address_is_what_gets_connected_to():
    seen = []

    def handler(request: httpx.Request):
        seen.append(request)
        return httpx.Response(200, text="ok")

    ok, why = await webhooks.post_json(
        SECRET_URL, {"text": "hi"}, resolver=public_resolver, transport=transport(handler)
    )
    assert (ok, why) == (True, "ok")
    (req,) = seen
    assert req.url.host == "93.184.216.34"  # not looked up a second time
    assert req.headers["host"] == "hooks.slack.com"
    assert req.extensions["sni_hostname"] == "hooks.slack.com"  # certificate checked against the real name
    assert req.url.path == "/services/T000/B000/SECRETTOKEN1234"
    assert req.read() == b'{"text":"hi"}'


async def test_ipv6_addresses_are_bracketed():
    seen = []

    async def v6(host):
        return ["2606:4700:4700::1111"]

    def handler(request):
        seen.append(request)
        return httpx.Response(204)

    ok, _ = await webhooks.post_json(SECRET_URL, {}, resolver=v6, transport=transport(handler))
    assert ok and seen[0].url.host == "2606:4700:4700::1111"


async def test_nothing_is_sent_when_the_name_points_inside_the_network():
    called = []

    async def inside(host):
        return ["169.254.169.254"]

    ok, why = await webhooks.post_json(
        SECRET_URL, {}, resolver=inside, transport=transport(lambda r: called.append(r) or httpx.Response(200))
    )
    assert ok is False and "private network" in why and called == []


async def test_redirects_are_not_followed():
    hits = []

    def handler(request):
        hits.append(str(request.url))
        return httpx.Response(302, headers={"location": "https://169.254.169.254/"})

    ok, why = await webhooks.post_json(SECRET_URL, {}, resolver=public_resolver, transport=transport(handler))
    assert ok is False and "redirect" in why and len(hits) == 1


async def test_errors_are_reported_briefly_and_never_raise():
    def status(code):
        return transport(lambda r: httpx.Response(code, text="x" * 100_000))

    ok, why = await webhooks.post_json(SECRET_URL, {}, resolver=public_resolver, transport=status(404))
    assert ok is False and "HTTP 404" in why and "x" * 20 not in why

    def timeout(request):
        raise httpx.ReadTimeout("slow")

    ok, why = await webhooks.post_json(SECRET_URL, {}, resolver=public_resolver, transport=transport(timeout))
    assert ok is False and "seconds" in why

    ok, why = await webhooks.post_json("http://hooks.slack.com/x", {}, resolver=public_resolver)
    assert ok is False and "https" in why


async def test_a_bad_certificate_is_named_and_not_retried_on_another_address():
    tried = []

    async def two(host):
        return ["93.184.216.34", "93.184.216.35"]

    def handler(request):
        tried.append(request.url.host)
        raise httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")

    ok, why = await webhooks.post_json(SECRET_URL, {}, resolver=two, transport=transport(handler))
    assert ok is False and "certificate" in why and len(tried) == 1


async def test_a_second_address_is_tried_when_the_first_cannot_be_reached():
    tried = []

    async def two(host):
        return ["93.184.216.34", "93.184.216.35"]

    def handler(request):
        tried.append(request.url.host)
        if request.url.host.endswith(".34"):
            raise httpx.ConnectError("refused")
        return httpx.Response(200)

    ok, _ = await webhooks.post_json(SECRET_URL, {}, resolver=two, transport=transport(handler))
    assert ok and tried == ["93.184.216.34", "93.184.216.35"]


# ------------------------------------------------------------------ messages


def sample(**kw):
    base = {"severity": "CRITICAL", "cve_id": "CVE-2021-44228", "package": "log4j-core 2.14.1", "score": 91.2, "kev": True}
    return {**base, **kw}


def test_findings_message_lists_the_worst_first_and_counts_the_rest():
    many = [sample(cve_id=f"CVE-2099-{i:04d}", severity="LOW", score=10 + i, kev=False) for i in range(14)]
    m = webhooks.findings_message("web-01", many + [sample()], "https://x.example/risks")
    assert m.title == "VRAS: 15 new findings on web-01 (1 critical)"
    assert m.lines[0].startswith("CRITICAL 91 · CVE-2021-44228") and "CISA" in m.lines[0]
    assert len(m.lines) == webhooks.MAX_LINES and m.more == 5
    one = webhooks.findings_message("web-01", [sample(kev=False)], None)
    assert one.title == "VRAS: 1 new finding on web-01 (1 critical)" and "CISA" not in one.lines[0]


def test_text_from_machines_is_cleaned_and_cut():
    nasty = webhooks.findings_message("web\n01\x00", [sample(package="a" * 500 + "\r\nINJECTED")], None)
    assert "\n" not in nasty.title and "\x00" not in nasty.title
    assert len(nasty.lines[0]) < 200 and "INJECTED" not in nasty.lines[0]


def test_slack_text_cannot_ping_everyone_or_make_links():
    m = webhooks.findings_message("<!channel> & <http://evil|click>", [sample(package="<!here>")], "https://x.example/risks")
    text_ = webhooks.payload_for("slack", "Acme", m)["text"]
    assert "<!channel>" not in text_ and "<!here>" not in text_ and "&lt;!channel&gt;" in text_
    assert text_.endswith("<https://x.example/risks|Open VRAS>")


def test_discord_never_pings_and_stays_under_its_length_limit():
    m = webhooks.findings_message("@everyone", [sample()] * 40, "https://x.example/risks")
    p = webhooks.payload_for("discord", "Acme", m)
    assert p["allowed_mentions"] == {"parse": []} and len(p["content"]) <= 1900


def test_teams_gets_an_adaptive_card_and_generic_gets_plain_json():
    m = webhooks.stale_message(["web-01", "db-02"], "https://x.example/machines")
    card = webhooks.payload_for("teams", "Acme", m)["attachments"][0]
    assert card["contentType"] == "application/vnd.microsoft.card.adaptive"
    assert card["content"]["body"][0]["text"] == "VRAS: 2 machines have stopped reporting (over 2 days)"
    assert card["content"]["actions"][0]["url"] == "https://x.example/machines"
    g = webhooks.payload_for("generic", "Acme", m)
    assert g["event"] == "machine_stale" and g["organization"] == "Acme" and g["items"] == ["web-01", "db-02"]
    assert webhooks.stale_message(["only"], None).title == "VRAS: 1 machine has stopped reporting (over 2 days)"


# ------------------------------------------------------------------ settings API


def hook(**kw):
    return {"name": "Ops channel", "kind": "slack", "url": SECRET_URL, **kw}


async def create(client, admin, **kw):
    resp = await client.post(f"{API}/webhooks", json=hook(**kw), headers=admin.h)
    assert resp.status_code == 201, resp.text
    return resp.json()


async def test_create_list_pause_and_delete_without_ever_returning_the_address(client, db):
    admin = await onboard(client)
    made = await create(client, admin, on_new_kev=True, on_machine_stale=True, severity_threshold="HIGH")
    assert made["url_masked"] == "https://hooks.slack.com/…1234"
    assert made["is_active"] and made["failures"] == 0 and made["last_error"] is None
    assert (made["on_new_finding"], made["severity_threshold"], made["on_new_kev"], made["on_machine_stale"]) == (True, "HIGH", True, True)
    for body in (
        (await client.get(f"{API}/webhooks", headers=admin.h)).text,
        (await client.patch(f"{API}/webhooks/{made['id']}", json={"is_active": False}, headers=admin.h)).text,
    ):
        assert "SECRETTOKEN" not in body and "T000" not in body
    paused = (await client.get(f"{API}/webhooks", headers=admin.h)).json()[0]
    assert paused["is_active"] is False
    resumed = await client.patch(f"{API}/webhooks/{made['id']}", json={"is_active": True}, headers=admin.h)
    assert resumed.json()["is_active"] is True
    assert (await client.delete(f"{API}/webhooks/{made['id']}", headers=admin.h)).status_code == 204
    assert (await client.delete(f"{API}/webhooks/{made['id']}", headers=admin.h)).status_code == 404
    assert (await client.get(f"{API}/webhooks", headers=admin.h)).json() == []


async def test_the_address_is_stored_in_full_but_the_table_is_closed_to_the_dashboard_login(client, db):
    admin = await onboard(client)
    await create(client, admin)
    async with db.connect() as conn:
        assert (await conn.execute(text("SELECT url FROM webhook_endpoints"))).scalar_one() == SECRET_URL
        rls = (await conn.execute(text("SELECT relrowsecurity FROM pg_class WHERE relname = 'webhook_endpoints'"))).scalar_one()
        policies = (await conn.execute(text("SELECT count(*) FROM pg_policies WHERE tablename = 'webhook_endpoints'"))).scalar_one()
    assert rls is True and policies == 0  # row level security on, nobody but the API can read it


async def test_unsafe_addresses_and_empty_choices_are_rejected_with_a_reason(client, db, monkeypatch):
    admin = await onboard(client)

    async def inside(host):
        return ["10.0.0.7"]

    def post(body):
        return client.post(f"{API}/webhooks", json=body, headers=admin.h)

    for url in ("http://hooks.slack.com/x", "https://127.0.0.1/x", "https://localhost/x", "https://user@hooks.slack.com/x"):
        resp = await post(hook(url=url))
        assert resp.status_code == 400 and resp.json()["code"] == "WEBHOOK_URL_REJECTED", url
    monkeypatch.setattr(webhooks, "_system_resolver", inside)
    resp = await post(hook())
    assert resp.status_code == 400 and "private network" in resp.json()["detail"]
    assert (await post(hook(on_new_finding=False))).json()["code"] == "NO_EVENTS"
    assert (await post(hook(kind="teams2"))).status_code == 422
    assert (await post(hook(name="  "))).status_code == 422
    assert (await post(hook(severity_threshold="URGENT"))).status_code == 422
    assert (await client.get(f"{API}/webhooks", headers=admin.h)).json() == []


async def test_at_most_ten_webhooks(client, db):
    admin = await onboard(client)
    for i in range(webhooks.MAX_ENDPOINTS):
        await create(client, admin, name=f"hook {i}")
    resp = await client.post(f"{API}/webhooks", json=hook(), headers=admin.h)
    assert resp.status_code == 409 and resp.json()["code"] == "TOO_MANY_WEBHOOKS"


async def test_only_admins_change_webhooks_and_other_organizations_cannot_see_them(client, db):
    admin = await onboard(client)
    made = await create(client, admin)
    viewer = await add_member(db, admin.org_id, "viewer", "v@example.com")
    analyst = await add_member(db, admin.org_id, "analyst", "a@example.com")
    for user in (viewer, analyst):
        assert len((await client.get(f"{API}/webhooks", headers=user.h)).json()) == 1  # may look, addresses are masked
        assert (await client.post(f"{API}/webhooks", json=hook(), headers=user.h)).status_code == 403
        assert (await client.patch(f"{API}/webhooks/{made['id']}", json={"is_active": False}, headers=user.h)).status_code == 403
        assert (await client.delete(f"{API}/webhooks/{made['id']}", headers=user.h)).status_code == 403
        assert (await client.post(f"{API}/webhooks/{made['id']}/test", headers=user.h)).status_code == 403
    other = await onboard(client, "Other")
    assert (await client.get(f"{API}/webhooks", headers=other.h)).json() == []
    for call in (
        client.patch(f"{API}/webhooks/{made['id']}", json={"is_active": False}, headers=other.h),
        client.delete(f"{API}/webhooks/{made['id']}", headers=other.h),
        client.post(f"{API}/webhooks/{made['id']}/test", headers=other.h),
    ):
        assert (await call).status_code == 404
    assert (await client.get(f"{API}/webhooks")).status_code in (401, 403)


async def test_send_test_reports_what_happened_and_remembers_it(client, db, monkeypatch):
    admin = await onboard(client)
    made = await create(client, admin, kind="discord", url="https://discord.com/api/webhooks/1/abcd")
    sent = recorder(monkeypatch)
    resp = await client.post(f"{API}/webhooks/{made['id']}/test", headers=admin.h)
    assert resp.json() == {"ok": True, "detail": "Message delivered."}
    url, payload = sent[0]
    assert url == "https://discord.com/api/webhooks/1/abcd" and "test message" in payload["content"]
    row = (await client.get(f"{API}/webhooks", headers=admin.h)).json()[0]
    assert row["last_ok_at"] and row["last_attempt_at"] and row["last_error"] is None and row["failures"] == 0

    recorder(monkeypatch, (False, "The receiver answered HTTP 404."))
    resp = await client.post(f"{API}/webhooks/{made['id']}/test", headers=admin.h)
    assert resp.json() == {"ok": False, "detail": "The receiver answered HTTP 404."}
    resp = await client.post(f"{API}/webhooks/{made['id']}/test", headers=admin.h)
    row = (await client.get(f"{API}/webhooks", headers=admin.h)).json()[0]
    assert row["failures"] == 2 and row["last_error"] == "The receiver answered HTTP 404." and row["last_ok_at"]

    recorder(monkeypatch)
    await client.post(f"{API}/webhooks/{made['id']}/test", headers=admin.h)
    row = (await client.get(f"{API}/webhooks", headers=admin.h)).json()[0]
    assert row["failures"] == 0 and row["last_error"] is None  # one success clears the failure count


async def test_changes_are_audited_and_exported_without_the_address(client, db, monkeypatch):
    admin = await onboard(client)
    made = await create(client, admin)
    recorder(monkeypatch)
    await client.post(f"{API}/webhooks/{made['id']}/test", headers=admin.h)
    await client.patch(f"{API}/webhooks/{made['id']}", json={"is_active": False}, headers=admin.h)
    await client.patch(f"{API}/webhooks/{made['id']}", json={"is_active": True}, headers=admin.h)
    await client.delete(f"{API}/webhooks/{made['id']}", headers=admin.h)
    actions = [e["action"] for e in (await client.get(f"{API}/org/audit", headers=admin.h)).json()["items"]]
    for expected in ("webhook.create", "webhook.test", "webhook.pause", "webhook.resume", "webhook.delete"):
        assert expected in actions
    await create(client, admin, name="Kept")
    export = (await client.get(f"{API}/org/export", headers=admin.h)).json()
    assert [w["name"] for w in export["webhooks"]] == ["Kept"] and "SECRETTOKEN" not in str(export)


# ------------------------------------------------------------------ when messages are sent


async def fleet(client, db, **hook_kw):
    await seed_threat_data(db)
    admin = await onboard(client)
    await create(client, admin, **hook_kw)
    return admin, await register_machine(client, admin)


async def test_a_new_critical_finding_sends_one_message_and_the_same_finding_is_not_repeated(client, db, monkeypatch):
    admin, agent = await fleet(client, db)
    sent = recorder(monkeypatch)
    await submit(client, agent, [LOG4J, VIM])  # the medium one is below the CRITICAL threshold
    assert len(sent) == 1
    url, payload = sent[0]
    assert url == SECRET_URL and "1 new finding on web-01 (1 critical)" in payload["text"]
    assert "CVE-2021-44228" in payload["text"] and "CVE-2019-0001" not in payload["text"]
    await submit(client, agent, [LOG4J, VIM])
    assert len(sent) == 1  # not new any more


async def test_the_severity_threshold_decides_what_is_sent(client, db, monkeypatch):
    admin, agent = await fleet(client, db, severity_threshold="MEDIUM")
    sent = recorder(monkeypatch)
    await submit(client, agent, [LOG4J, VIM])
    assert len(sent) == 1 and "2 new findings" in sent[0][1]["text"]


async def test_cisa_listed_findings_are_sent_even_below_the_threshold(client, db, monkeypatch):
    admin, agent = await fleet(client, db, on_new_finding=False, on_new_kev=True)
    async with db.begin() as conn:
        await conn.execute(text("INSERT INTO exploit_references (cve_id, source) VALUES ('CVE-2019-0001', 'cisa_kev')"))
    sent = recorder(monkeypatch)
    await submit(client, agent, [LOG4J, VIM])  # only the vim finding (medium) is on the CISA list
    assert len(sent) == 1
    text_ = sent[0][1]["text"]
    assert "CVE-2019-0001" in text_ and "CISA: exploited in the wild" in text_ and "CVE-2021-44228" not in text_


async def test_paused_and_other_organizations_webhooks_stay_silent(client, db, monkeypatch):
    admin, agent = await fleet(client, db)
    other = await onboard(client, "Other")
    await create(client, other, name="theirs")
    hooks = (await client.get(f"{API}/webhooks", headers=admin.h)).json()
    await client.patch(f"{API}/webhooks/{hooks[0]['id']}", json={"is_active": False}, headers=admin.h)
    sent = recorder(monkeypatch)
    await submit(client, agent, [LOG4J])
    assert sent == []


async def test_a_failing_webhook_does_not_break_the_upload_and_is_marked(client, db, monkeypatch):
    admin, agent = await fleet(client, db)
    recorder(monkeypatch, (False, "Could not connect."))
    await submit(client, agent, [LOG4J])
    row = (await client.get(f"{API}/webhooks", headers=admin.h)).json()[0]
    assert row["failures"] == 1 and row["last_error"] == "Could not connect."
    assert (await client.get(f"{API}/risks", headers=admin.h)).json()["total"] == 1  # findings were stored anyway

    async def explode(url, payload, **kw):
        raise RuntimeError("boom")

    monkeypatch.setattr(webhooks, "post_json", explode)
    await submit(client, agent, [LOG4J, VIM])  # must not raise
    assert (await client.get(f"{API}/risks", headers=admin.h)).json()["total"] == 2


async def test_each_destination_gets_its_own_format(client, db, monkeypatch):
    await seed_threat_data(db)
    admin = await onboard(client)
    await create(client, admin, name="s", kind="slack")
    await create(client, admin, name="t", kind="teams", url="https://acme.webhook.office.com/webhookb2/abc/def")
    await create(client, admin, name="d", kind="discord", url="https://discord.com/api/webhooks/1/2")
    await create(client, admin, name="g", kind="generic", url="https://example.com/hooks/1")
    agent = await register_machine(client, admin)
    sent = recorder(monkeypatch)
    await submit(client, agent, [LOG4J])
    by_host = {url.split("/")[2]: payload for url, payload in sent}
    assert "text" in by_host["hooks.slack.com"]
    assert by_host["acme.webhook.office.com"]["type"] == "message"
    assert "content" in by_host["discord.com"]
    assert by_host["example.com"]["event"] == "new_findings"


# ------------------------------------------------------------------ machines that stopped reporting


async def silence(db, agent_id, hours):
    async with db.begin() as conn:
        await conn.execute(
            text("UPDATE agents SET last_seen_at = now() - make_interval(hours => :h) WHERE id = CAST(:a AS uuid)"),
            {"h": hours, "a": agent_id},
        )


async def stale_setup(client, db, **hook_kw):
    admin = await onboard(client)
    await create(client, admin, on_new_finding=False, on_machine_stale=True, **hook_kw)
    return admin, await register_machine(client, admin, "web-01")


async def test_a_silent_machine_is_announced_once_until_it_reports_again(client, db, monkeypatch):
    admin, agent = await stale_setup(client, db)
    sent = recorder(monkeypatch)
    settings = Settings()
    await silence(db, agent["agent_id"], 30)
    assert await webhooks.notify_stale_machines(db, settings) == 0  # only 30 hours: not stale yet
    await silence(db, agent["agent_id"], 60)
    assert await webhooks.notify_stale_machines(db, settings) == 1
    assert len(sent) == 1 and "1 machine has stopped reporting" in sent[0][1]["text"] and "web-01" in sent[0][1]["text"]
    assert await webhooks.notify_stale_machines(db, settings) == 0  # same silence: no repeat
    assert len(sent) == 1
    await submit(client, agent, [VIM])  # reports again...
    await silence(db, agent["agent_id"], 70)  # ...and goes quiet again
    assert await webhooks.notify_stale_machines(db, settings) == 1 and len(sent) == 2


async def test_stale_alerts_skip_gone_inactive_and_unwatched_machines(client, db, monkeypatch):
    admin, agent = await stale_setup(client, db)
    old = await register_machine(client, admin, "long-gone")
    off = await register_machine(client, admin, "switched-off")
    await silence(db, agent["agent_id"], 60)
    await silence(db, old["agent_id"], 24 * 60)  # silent for 60 days: assumed decommissioned
    await silence(db, off["agent_id"], 60)
    async with db.begin() as conn:
        await conn.execute(text("UPDATE agents SET is_active = false WHERE hostname = 'switched-off'"))
    sent = recorder(monkeypatch)
    assert await webhooks.notify_stale_machines(db, Settings()) == 1
    assert "web-01" in sent[0][1]["text"] and "long-gone" not in sent[0][1]["text"] and "switched-off" not in sent[0][1]["text"]


async def test_stale_alerts_are_retried_when_delivery_failed_and_need_the_option_switched_on(client, db, monkeypatch):
    admin, agent = await stale_setup(client, db)
    await silence(db, agent["agent_id"], 60)
    recorder(monkeypatch, (False, "Could not connect."))
    assert await webhooks.notify_stale_machines(db, Settings()) == 0
    sent = recorder(monkeypatch)
    assert await webhooks.notify_stale_machines(db, Settings()) == 1 and len(sent) == 1  # next day it works

    other = await onboard(client, "No stale option")
    await create(client, other, on_new_finding=True, on_machine_stale=False)
    quiet = await register_machine(client, other, "quiet-box")
    await silence(db, quiet["agent_id"], 60)
    sent = recorder(monkeypatch)
    assert await webhooks.notify_stale_machines(db, Settings()) == 0 and sent == []


async def test_the_cli_command_runs(client, db, monkeypatch, capsys):
    from app import cli

    admin, agent = await stale_setup(client, db)
    await silence(db, agent["agent_id"], 60)
    recorder(monkeypatch)
    assert await cli._run(cli.argparse.Namespace(command="check-stale")) == 0
    assert "announced 1 silent machine(s)" in capsys.readouterr().out
