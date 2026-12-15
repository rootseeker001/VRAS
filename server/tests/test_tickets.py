"""Ticket hand-off (Phase 2): destinations, the ticket text, and the four ways of sending it."""

import base64
import json
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from sqlalchemy import text

from app.config import get_settings
from app.deps import API_KEY_ROUTES
from app.errors import ApiError
from app.services import secrets_box, tickets, webhooks
from app.services.actions import FindingRow, build_actions
from tests.helpers import add_member
from tests.test_distro_pipeline import add_cve
from tests.test_groups import call, fleet, make_group
from tests.test_webhooks import SECRET_URL, public_resolver, recorder  # noqa: F401

TOKEN = "ghp_SUPERSECRETTOKEN0123456789"
JIRA_TOKEN = "ATATT3xFfGF0SECRETJIRA"


@pytest.fixture(autouse=True)
def fake_dns(monkeypatch):
    monkeypatch.setattr(webhooks, "_system_resolver", public_resolver)


def fake_http(monkeypatch, status=200, body=b"{}", error=None):
    """Replace request_json (GitHub / Jira calls); returns the list of requests it was given."""
    calls = []

    async def fake(method, url, payload=None, **kw):
        calls.append({"method": method, "url": url, "payload": payload, "headers": kw.get("headers") or {}})
        responder = status(method, url) if callable(status) else (status, body)
        return webhooks.HttpResult(status=responder[0], body=responder[1], error=error)

    monkeypatch.setattr(webhooks, "request_json", fake)
    return calls


def row(host="web-01", cve="CVE-1", fixed="2.0", **kw):
    base = dict(agent_id=host, hostname=host, cve_id=cve, score=90.0, severity="CRITICAL", fixed_version=fixed,
                fix_source="upstream" if fixed else None, name="widget", source_package=None, version="1.0",
                source_version=None, install_source="rpm", os_type="linux", in_kev=False, kev_due=None, ransomware=False)  # fmt: skip
    base.update(kw)
    return FindingRow(**base)


# ------------------------------------------------------------------ the text (no database)


def test_the_ticket_names_the_update_the_risk_the_machines_and_the_command():
    from datetime import date

    out = build_actions([row("web-01", in_kev=True, kev_due=date(2026, 12, 25), ransomware=True), row("web-02")])
    t = tickets.build(out["actions"][0], "Acme", "https://dash.example.com")
    assert t.title == "[CRITICAL] Update widget 1.0 → 2.0+ on 2 machines"
    for expected in ("web-01, web-02", "CISA due date 2026-12-25", "ransomware", "CVE-1", "Run on each machine",
                     "https://dash.example.com/actions", "Created by VRAS for Acme"):  # fmt: skip
        assert expected in t.body, expected
    assert "```" in t.body and len(t.email_body) <= 1500 and "**" not in t.email_body


def test_a_package_with_no_fix_says_there_is_nothing_to_install():
    out = build_actions([row(fixed=None)])
    t = tickets.build(out["no_fix"][0], "Acme", None)
    assert "no fix released yet" in t.title and "nothing to install" in t.body.lower() and "```" not in t.body


def test_the_github_address_fits_the_limit_and_round_trips():
    rows = [row(f"server-with-a-rather-long-host-name-{i:03d}.corp.example.com", cve=f"CVE-{i}") for i in range(60)]
    action = build_actions(rows)["actions"][0]
    url = tickets.github_new_issue_url("acme/sec-tasks", action, "Acme & Sons", "https://dash.example.com")
    assert len(url) <= tickets.MAX_URL_LENGTH
    parts = urlsplit(url)
    assert (parts.scheme, parts.netloc, parts.path) == ("https", "github.com", "/acme/sec-tasks/issues/new")
    q = parse_qs(parts.query)
    assert q["title"][0].startswith("[CRITICAL] Update widget") and "Created by VRAS" in q["body"][0]


def test_jira_text_becomes_paragraphs_and_a_code_block():
    doc = tickets._adf("**Severity:** HIGH\n\nRun on each machine:\n\n```\nsudo apt-get install --only-upgrade x\n```")
    kinds = [b["type"] for b in doc["content"]]
    assert doc["type"] == "doc" and kinds == ["paragraph", "paragraph", "codeBlock"]
    assert doc["content"][0]["content"][0]["text"] == "Severity: HIGH"


# ------------------------------------------------------------------ the secret box (no database)


def test_a_token_is_encrypted_and_only_opens_in_its_own_context():
    sealed = secrets_box.seal(TOKEN, "org-1:dest-1")
    assert TOKEN not in sealed and TOKEN not in base64.b64decode(sealed).decode("latin-1")
    assert secrets_box.unseal(sealed, "org-1:dest-1") == TOKEN
    assert secrets_box.seal(TOKEN, "org-1:dest-1") != sealed  # a fresh nonce every time
    with pytest.raises(ApiError) as e:
        secrets_box.unseal(sealed, "org-1:dest-2")  # copied to another row
    assert e.value.code == "TICKET_SECRET_UNREADABLE"
    with pytest.raises(ApiError):
        secrets_box.unseal("not base64!!", "x")


def test_without_a_key_sealing_is_off(monkeypatch):
    monkeypatch.setattr(get_settings(), "secrets_key", "")
    assert secrets_box.configured() is False
    with pytest.raises(ApiError) as e:
        secrets_box.seal("x", "y")
    assert e.value.status_code == 503 and e.value.code == "TICKET_SECRETS_NOT_CONFIGURED"
    monkeypatch.setattr(get_settings(), "secrets_key", "short")
    with pytest.raises(ApiError):
        secrets_box.seal("x", "y")


def test_the_generated_key_works_and_the_command_prints_it(capsys):
    from app import cli

    assert cli.main(["gen-secrets-key"]) == 0
    line = next(x for x in capsys.readouterr().out.splitlines() if "SECRETS_KEY=" in x)
    assert len(base64.b64decode(line.split("=", 1)[1])) == 32


# ------------------------------------------------------------------ the safe sender with headers


async def test_request_json_sends_headers_to_the_checked_address_and_reads_the_answer():
    seen = []

    def handler(request: httpx.Request):
        seen.append(request)
        return httpx.Response(201, json={"html_url": "https://github.com/a/b/issues/1"})

    res = await webhooks.request_json(
        "POST", "https://api.github.com/repos/a/b/issues", {"title": "t"},
        headers={"Authorization": "Bearer abc", "Host": "evil.example.com"}, max_body=4096,
        resolver=public_resolver, transport=httpx.MockTransport(handler),
    )  # fmt: skip
    assert res.status == 201 and b"html_url" in res.body and res.error is None
    (req,) = seen
    assert req.url.host == "93.184.216.34" and req.headers["host"] == "api.github.com"  # a caller cannot change the Host
    assert req.headers["authorization"] == "Bearer abc" and req.extensions["sni_hostname"] == "api.github.com"


async def test_request_json_refuses_private_addresses_and_does_not_follow_redirects():
    async def private(host):
        return ["10.0.0.9"]

    res = await webhooks.request_json("GET", "https://jira.example.com/x", resolver=private)
    assert res.status is None and "private network" in res.error
    res = await webhooks.request_json(
        "GET", "https://jira.example.com/x", resolver=public_resolver,
        transport=httpx.MockTransport(lambda r: httpx.Response(302, headers={"Location": "https://169.254.169.254/"})),
    )  # fmt: skip
    assert res.status == 302  # reported, never followed


# ------------------------------------------------------------------ destinations


def gh_link(**kw):
    return {"name": "Security board", "kind": "github_link", "repo": "acme/security-tasks", **kw}


async def test_a_github_link_destination_needs_no_secret_and_no_server_key(client, db, monkeypatch):
    monkeypatch.setattr(get_settings(), "secrets_key", "")
    admin, *_ = await fleet(client, db)
    made = await call(client, admin, "POST", "/tickets/destinations", 201, json=gh_link())
    assert (made["kind"], made["target_label"]) == ("github_link", "acme/security-tasks")
    listed = await call(client, admin, "GET", "/tickets/destinations", 200)
    assert listed["tokens_available"] is False and [d["name"] for d in listed["destinations"]] == ["Security board"]


@pytest.mark.parametrize("repo", ["acme", "acme/", "/repo", "acme/re po", "https://github.com/acme/repo", "-a/b", "a/b/c"])
async def test_a_malformed_repository_is_refused(client, db, repo):
    admin, *_ = await fleet(client, db)
    await call(client, admin, "POST", "/tickets/destinations", 422, json=gh_link(repo=repo))


async def test_names_are_unique_and_the_number_of_destinations_is_limited(client, db):
    admin, *_ = await fleet(client, db)
    await call(client, admin, "POST", "/tickets/destinations", 201, json=gh_link())
    dup = await call(client, admin, "POST", "/tickets/destinations", 409, json=gh_link())
    assert dup["code"] == "TICKET_DESTINATION_EXISTS"
    for i in range(tickets.MAX_DESTINATIONS - 1):
        await call(client, admin, "POST", "/tickets/destinations", 201, json=gh_link(name=f"b{i}"))
    full = await call(client, admin, "POST", "/tickets/destinations", 409, json=gh_link(name="one too many"))
    assert full["code"] == "TOO_MANY_TICKET_DESTINATIONS"


async def test_only_admins_manage_destinations_but_everyone_can_list_them(client, db):
    admin, *_ = await fleet(client, db)
    made = await call(client, admin, "POST", "/tickets/destinations", 201, json=gh_link())
    for role in ("viewer", "analyst"):
        user = await add_member(db, admin.org_id, role)
        await call(client, user, "POST", "/tickets/destinations", 403, json=gh_link(name="x"))
        await call(client, user, "DELETE", f"/tickets/destinations/{made['id']}", 403)
        assert len((await call(client, user, "GET", "/tickets/destinations", 200))["destinations"]) == 1


async def test_a_webhook_destination_is_checked_masked_and_kept_secret(client, db):
    admin, *_ = await fleet(client, db)
    body = {"name": "Jira automation", "kind": "webhook", "url": SECRET_URL}
    made = await call(client, admin, "POST", "/tickets/destinations", 201, json=body)
    assert made["target_label"] == "https://hooks.slack.com/…1234"
    assert "SECRETTOKEN" not in json.dumps(await call(client, admin, "GET", "/tickets/destinations", 200))
    for bad in ("http://example.com/x", "https://127.0.0.1/x", "https://localhost/x"):
        rejected = await call(client, admin, "POST", "/tickets/destinations", 400, json={**body, "name": bad[:20], "url": bad})
        assert rejected["code"] == "TICKET_DESTINATION_REJECTED"
    await call(client, admin, "POST", "/tickets/destinations", 422, json={"name": "no url", "kind": "webhook"})


async def test_the_table_is_locked_down_and_left_out_of_the_data_export(client, db):
    admin, *_ = await fleet(client, db)
    await call(client, admin, "POST", "/tickets/destinations", 201, json={"name": "hook", "kind": "webhook", "url": SECRET_URL})
    async with db.begin() as conn:
        assert (await conn.execute(text("SELECT target FROM ticket_destinations"))).scalar_one() == SECRET_URL
        rls = (await conn.execute(text("SELECT relrowsecurity FROM pg_class WHERE relname = 'ticket_destinations'"))).scalar_one()
        policies = (await conn.execute(text("SELECT count(*) FROM pg_policies WHERE tablename = 'ticket_destinations'"))).scalar_one()
    assert rls is True and policies == 0
    assert "SECRETTOKEN" not in (await client.get("/api/v1/org/export", headers=admin.h)).text


async def test_a_token_destination_is_verified_then_stored_encrypted_and_never_returned(client, db, monkeypatch):
    admin, *_ = await fleet(client, db)
    calls = fake_http(monkeypatch, 200, b'{"has_issues": true}')
    body = {"name": "GitHub issues", "kind": "github_api", "repo": "acme/security-tasks", "token": TOKEN}
    made = await call(client, admin, "POST", "/tickets/destinations", 201, json=body)
    assert calls[0]["method"] == "GET" and calls[0]["url"] == "https://api.github.com/repos/acme/security-tasks"
    assert calls[0]["headers"]["Authorization"] == f"Bearer {TOKEN}"
    async with db.begin() as conn:
        stored = (await conn.execute(text("SELECT secret_enc FROM ticket_destinations"))).scalar_one()
    assert stored and TOKEN not in stored and secrets_box.unseal(stored, f"{admin.org_id}:{made['id']}") == TOKEN
    everything = json.dumps(made) + (await client.get("/api/v1/org/export", headers=admin.h)).text
    everything += json.dumps(await call(client, admin, "GET", "/tickets/destinations", 200))
    assert TOKEN not in everything


@pytest.mark.parametrize(
    ("status", "words"),
    [(401, "did not accept the token"), (404, "cannot find this repository"), (403, "lacks permission")],
)
async def test_a_token_that_does_not_work_is_refused_and_nothing_is_saved(client, db, monkeypatch, status, words):
    admin, *_ = await fleet(client, db)
    fake_http(monkeypatch, status, b"{}")
    body = {"name": "GitHub issues", "kind": "github_api", "repo": "acme/security-tasks", "token": TOKEN}
    refused = await call(client, admin, "POST", "/tickets/destinations", 400, json=body)
    assert words in refused["detail"] and TOKEN not in json.dumps(refused)
    assert (await call(client, admin, "GET", "/tickets/destinations", 200))["destinations"] == []


async def test_a_repository_with_issues_switched_off_is_refused(client, db, monkeypatch):
    admin, *_ = await fleet(client, db)
    fake_http(monkeypatch, 200, b'{"has_issues": false}')
    body = {"name": "GitHub issues", "kind": "github_api", "repo": "acme/security-tasks", "token": TOKEN}
    assert "switched off" in (await call(client, admin, "POST", "/tickets/destinations", 400, json=body))["detail"]


async def test_token_destinations_say_so_when_the_server_has_no_key(client, db, monkeypatch):
    admin, *_ = await fleet(client, db)
    monkeypatch.setattr(get_settings(), "secrets_key", "")
    calls = fake_http(monkeypatch)
    body = {"name": "GitHub issues", "kind": "github_api", "repo": "acme/security-tasks", "token": TOKEN}
    off = await call(client, admin, "POST", "/tickets/destinations", 503, json=body)
    assert off["code"] == "TICKET_SECRETS_NOT_CONFIGURED" and calls == []  # the token is not even sent anywhere
    await call(client, admin, "POST", "/tickets/destinations", 422, json={**body, "token": None})


def jira(**kw):
    return {"name": "Jira SEC", "kind": "jira_api", "site": "https://Acme.atlassian.net/", "project_key": "sec",
            "email": "admin@acme.com", "token": JIRA_TOKEN, **kw}  # fmt: skip


async def test_a_jira_destination_is_normalised_and_verified_with_basic_auth(client, db, monkeypatch):
    admin, *_ = await fleet(client, db)
    calls = fake_http(monkeypatch, 200, b"{}")
    made = await call(client, admin, "POST", "/tickets/destinations", 201, json=jira())
    assert made["target_label"] == "acme.atlassian.net · SEC"
    assert calls[0]["url"] == "https://acme.atlassian.net/rest/api/3/project/SEC"
    assert base64.b64decode(calls[0]["headers"]["Authorization"].split()[1]).decode() == f"admin@acme.com:{JIRA_TOKEN}"
    assert JIRA_TOKEN not in json.dumps(made)
    for bad in (jira(name="a", project_key="1x"), jira(name="b", email="nope"), jira(name="c", project_key=None), jira(name="d", email=None)):
        await call(client, admin, "POST", "/tickets/destinations", 422, json=bad)
    await call(client, admin, "POST", "/tickets/destinations", 400, json=jira(name="e", site="https://10.0.0.5/"))
    await call(client, admin, "POST", "/tickets/destinations", 400, json=jira(name="f", site="http://acme.atlassian.net"))


async def test_deleting_a_destination_removes_it_and_is_audited(client, db):
    admin, *_ = await fleet(client, db)
    made = await call(client, admin, "POST", "/tickets/destinations", 201, json=gh_link())
    await call(client, admin, "DELETE", f"/tickets/destinations/{made['id']}", 204)
    await call(client, admin, "DELETE", f"/tickets/destinations/{made['id']}", 404)
    actions = await audit_actions(client, admin)
    assert "ticket_destination.create" in actions and "ticket_destination.delete" in actions


# ------------------------------------------------------------------ tickets


async def first_action(client, user, **params):
    query = "&".join(f"{k}={v}" for k, v in params.items())
    actions = (await call(client, user, "GET", f"/actions?{query}", 200))["actions"]
    return next(a for a in actions if a["package_name"] == "curl")


async def audit_actions(client, admin):
    log = await call(client, admin, "GET", "/org/audit", 200)
    return [e["action"] for e in log["items"]]


async def test_the_text_comes_from_the_current_action_and_a_gone_action_is_a_404(client, db):
    admin, *_ = await fleet(client, db)
    a = await first_action(client, admin)
    t = await call(client, admin, "GET", f"/actions/{a['key']}/ticket", 200)
    assert t["title"].startswith("[HIGH] Update curl 7.81.0") and "web-01" in t["body"] and "web-02" not in t["body"]
    assert "Created by VRAS for Acme Corp" in t["body"]
    gone = await call(client, admin, "GET", "/actions/deadbeef0000/ticket", 404)
    assert gone["code"] == "ACTION_NOT_FOUND"
    viewer = await add_member(db, admin.org_id, "viewer")
    await call(client, viewer, "GET", f"/actions/{a['key']}/ticket", 403)  # a viewer reads the screen, not the hand-off
    analyst = await add_member(db, admin.org_id, "analyst")
    await call(client, analyst, "GET", f"/actions/{a['key']}/ticket", 200)


async def test_the_ticket_lists_the_machines_of_the_group_the_page_was_filtered_to(client, db):
    admin, web1, web2, win = await fleet(client, db)
    await add_cve(db, "CVE-2099-0702", "curl", "curl", "9.0.0")
    group = await make_group(client, admin, "Prod", [web1])
    a = await first_action(client, admin, group_id=group["id"])
    t = await call(client, admin, "GET", f"/actions/{a['key']}/ticket?group_id={group['id']}", 200)
    assert "web-01" in t["body"]
    dest = await call(client, admin, "POST", "/tickets/destinations", 201, json=gh_link())
    sent = await call(client, admin, "POST", f"/actions/{a['key']}/ticket", 200,
                      json={"destination_id": dest["id"], "group_id": group["id"]})  # fmt: skip
    assert sent["open_url"].startswith("https://github.com/acme/security-tasks/issues/new?title=")


async def test_a_github_link_sends_nothing_and_opens_the_prefilled_page(client, db, monkeypatch):
    admin, *_ = await fleet(client, db)
    calls = fake_http(monkeypatch)
    sent = recorder(monkeypatch)
    dest = await call(client, admin, "POST", "/tickets/destinations", 201, json=gh_link())
    a = await first_action(client, admin)
    out = await call(client, admin, "POST", f"/actions/{a['key']}/ticket", 200, json={"destination_id": dest["id"]})
    assert out["ok"] and out["ticket_url"] is None
    q = parse_qs(urlsplit(out["open_url"]).query)
    assert q["title"][0].startswith("[HIGH] Update curl") and "web-01" in q["body"][0]
    assert calls == [] and sent == []
    assert "ticket.open" in await audit_actions(client, admin)


async def test_a_webhook_gets_the_ticket_as_json_and_the_outcome_is_recorded(client, db, monkeypatch):
    admin, *_ = await fleet(client, db)
    dest = await call(client, admin, "POST", "/tickets/destinations", 201, json={"name": "Zap", "kind": "webhook", "url": SECRET_URL})
    a = await first_action(client, admin)
    sent = recorder(monkeypatch)
    out = await call(client, admin, "POST", f"/actions/{a['key']}/ticket", 200, json={"destination_id": dest["id"]})
    assert out == {"ok": True, "detail": "Ticket sent.", "open_url": None, "ticket_url": None, "ticket_ref": None}
    (url, payload), = sent
    assert url == SECRET_URL and payload["event"] == "vras.ticket" and payload["package"] == "curl"
    assert payload["machines"] == ["web-01"] and payload["severity"] == "HIGH" and payload["title"] == payload["summary"]
    assert payload["fix_command"] and payload["organization"] == "Acme Corp"

    recorder(monkeypatch, result=(False, "The receiver answered HTTP 500."))
    bad = await call(client, admin, "POST", f"/actions/{a['key']}/ticket", 200, json={"destination_id": dest["id"]})
    assert bad["ok"] is False and bad["detail"] == "The receiver answered HTTP 500."
    listed = (await call(client, admin, "GET", "/tickets/destinations", 200))["destinations"][0]
    assert listed["last_error"] == "The receiver answered HTTP 500." and listed["last_ok_at"] and listed["last_used_at"]
    assert {"ticket.create", "ticket.failed"} <= set(await audit_actions(client, admin))


async def test_github_creates_the_issue_with_the_token_and_returns_its_address(client, db, monkeypatch):
    admin, *_ = await fleet(client, db)
    fake_http(monkeypatch, 200, b'{"has_issues": true}')
    body = {"name": "GitHub issues", "kind": "github_api", "repo": "acme/security-tasks", "token": TOKEN}
    dest = await call(client, admin, "POST", "/tickets/destinations", 201, json=body)
    a = await first_action(client, admin)
    calls = fake_http(monkeypatch, 201, b'{"html_url": "https://github.com/acme/security-tasks/issues/12", "number": 12}')
    out = await call(client, admin, "POST", f"/actions/{a['key']}/ticket", 200, json={"destination_id": dest["id"]})
    assert out["ok"] and out["ticket_url"] == "https://github.com/acme/security-tasks/issues/12" and out["ticket_ref"] == "#12"
    (req,) = calls
    assert req["method"] == "POST" and req["url"] == "https://api.github.com/repos/acme/security-tasks/issues"
    assert req["headers"]["Authorization"] == f"Bearer {TOKEN}"
    assert req["payload"]["title"].startswith("[HIGH] Update curl") and "web-01" in req["payload"]["body"]
    assert TOKEN not in json.dumps(await audit_actions(client, admin)) and TOKEN not in json.dumps(out)


async def test_a_github_refusal_is_reported_in_plain_words(client, db, monkeypatch):
    admin, *_ = await fleet(client, db)
    fake_http(monkeypatch, 200, b'{"has_issues": true}')
    dest = await call(client, admin, "POST", "/tickets/destinations", 201,
                      json={"name": "GH", "kind": "github_api", "repo": "acme/security-tasks", "token": TOKEN})  # fmt: skip
    a = await first_action(client, admin)
    fake_http(monkeypatch, 403, b'{"message": "Resource not accessible"}')
    out = await call(client, admin, "POST", f"/actions/{a['key']}/ticket", 200, json={"destination_id": dest["id"]})
    assert out["ok"] is False and "lacks permission" in out["detail"] and out["ticket_url"] is None
    fake_http(monkeypatch, error="No answer within 5 seconds.")
    out = await call(client, admin, "POST", f"/actions/{a['key']}/ticket", 200, json={"destination_id": dest["id"]})
    assert out == {**out, "ok": False, "detail": "No answer within 5 seconds."}


async def test_jira_creates_the_issue_in_the_project_with_a_formatted_description(client, db, monkeypatch):
    admin, *_ = await fleet(client, db)
    fake_http(monkeypatch, 200, b"{}")
    dest = await call(client, admin, "POST", "/tickets/destinations", 201, json=jira(issue_type="Bug"))
    a = await first_action(client, admin)
    calls = fake_http(monkeypatch, 201, b'{"id": "10001", "key": "SEC-45"}')
    out = await call(client, admin, "POST", f"/actions/{a['key']}/ticket", 200, json={"destination_id": dest["id"]})
    assert out["ok"] and out["ticket_ref"] == "SEC-45" and out["ticket_url"] == "https://acme.atlassian.net/browse/SEC-45"
    (req,) = calls
    assert req["url"] == "https://acme.atlassian.net/rest/api/3/issue"
    fields = req["payload"]["fields"]
    assert fields["project"] == {"key": "SEC"} and fields["issuetype"] == {"name": "Bug"}
    assert fields["summary"].startswith("[HIGH] Update curl") and fields["description"]["type"] == "doc"
    assert "codeBlock" in [b["type"] for b in fields["description"]["content"]]

    fake_http(monkeypatch, 400, b'{"errors": {"issuetype": "specify a valid issue type"}}')
    bad = await call(client, admin, "POST", f"/actions/{a['key']}/ticket", 200, json={"destination_id": dest["id"]})
    assert bad["ok"] is False and "issuetype" in bad["detail"]


async def test_viewers_cannot_create_tickets_and_other_organizations_destinations_are_invisible(client, db):
    admin, *_ = await fleet(client, db)
    dest = await call(client, admin, "POST", "/tickets/destinations", 201, json=gh_link())
    a = await first_action(client, admin)
    viewer = await add_member(db, admin.org_id, "viewer")
    await call(client, viewer, "POST", f"/actions/{a['key']}/ticket", 403, json={"destination_id": dest["id"]})
    from tests.helpers import onboard

    other = await onboard(client, "Other")
    await call(client, other, "POST", f"/actions/{a['key']}/ticket", 404, json={"destination_id": dest["id"]})
    await call(client, other, "DELETE", f"/tickets/destinations/{dest['id']}", 404)
    assert (await call(client, other, "GET", "/tickets/destinations", 200))["destinations"] == []


async def test_a_flood_of_tickets_is_stopped(client, db, monkeypatch):
    admin, *_ = await fleet(client, db)
    dest = await call(client, admin, "POST", "/tickets/destinations", 201, json={"name": "Zap", "kind": "webhook", "url": SECRET_URL})
    a = await first_action(client, admin)
    sent = recorder(monkeypatch)
    async with db.begin() as conn:
        await conn.execute(
            text(
                """INSERT INTO audit_log (org_id, action) SELECT CAST(:o AS uuid), 'ticket.create'
                   FROM generate_series(1, :n)"""
            ),
            {"o": admin.org_id, "n": tickets.MAX_PER_HOUR},
        )
    limited = await call(client, admin, "POST", f"/actions/{a['key']}/ticket", 429, json={"destination_id": dest["id"]})
    assert limited["code"] == "TICKET_RATE_LIMIT" and sent == []


def test_api_keys_stay_out_of_the_ticket_routes():
    assert not any("ticket" in route for route in API_KEY_ROUTES)


def test_a_tiny_share_of_the_open_risk_is_not_written_as_zero_percent():
    out = build_actions([row("web-01"), row("web-02")])
    action = {**out["actions"][0], "risk_removed_pct": 0.3}
    assert "under 1% of the open risk" in tickets.build(action, "Acme", None).body
    assert "about 5% of the open risk" in tickets.build({**action, "risk_removed_pct": 4.6}, "Acme", None).body
