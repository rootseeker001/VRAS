"""Insurer evidence pack (9g): plain answers from VRAS data, signed with Ed25519, one-page PDF, public verification."""

import base64
import json
import re

import pytest
from sqlalchemy import text

from app.config import get_settings
from app.deps import API_KEY_ROUTES
from app.services import insurer, signing
from tests.helpers import add_member, onboard, pkg, register_machine, submit
from tests.test_groups import call, fleet, make_group
from tests.test_sla import age


@pytest.fixture
def key(monkeypatch):
    seed, _ = signing.generate()
    monkeypatch.setattr(get_settings(), "evidence_signing_key", seed)
    return seed


def answer(p, qid):
    return next(a for a in p["pack"]["answers"] if a["id"] == qid)


async def view(client, user, query=""):
    return await call(client, user, "GET", f"/insurer-pack{query}", 200)


async def signed_json(client, user, query=""):
    resp = await client.get(f"/api/v1/insurer-pack/json{query}", headers=user.h)
    assert resp.status_code == 200, resp.text
    return resp.json()


async def verify(client, envelope):
    resp = await client.post("/api/v1/evidence/verify", json=envelope)
    assert resp.status_code == 200, resp.text
    return resp.json()


# ------------------------------------------------------------------ the answers


async def test_an_empty_organization_is_not_given_a_clean_bill(client, db):
    admin = await onboard(client)
    p = await view(client, admin)
    assert p["pack"]["type"] == "insurer_evidence" and p["pack"]["organization"] == "Acme Corp"
    assert answer(p, "inventory")["answer"] == "no"
    for qid in ("supported_os", "patching", "exploited", "scanning"):
        assert answer(p, qid)["answer"] == "not_evidenced", qid
    assert all(a["answer"] == "not_evidenced" for a in p["pack"]["not_evidenced"])
    assert {a["id"] for a in p["pack"]["not_evidenced"]} >= {"mfa", "edr", "backups"}


async def test_a_healthy_fleet_answers_yes_and_a_late_finding_answers_no(client, db):
    admin, *_ = await fleet(client, db)
    p = await view(client, admin)
    assert p["pack"]["headline"]["machines"] == 3
    assert answer(p, "inventory")["answer"] == "yes" and answer(p, "patching")["answer"] == "yes"
    await age(db, "CVE-2099-0701", 400)
    late = await view(client, admin)
    a = answer(late, "patching")
    assert a["answer"] == "no" and "past the deadline" in a["detail"]
    assert late["pack"]["headline"]["critical_high_past_deadline"] >= 1


async def test_long_deadlines_are_not_called_thirty_days(client, db):
    admin, *_ = await fleet(client, db)
    await call(client, admin, "PUT", "/sla", 200, json={"critical_days": 14, "high_days": 45, "medium_days": 90, "low_days": 180, "kev_days": 7})
    a = answer(await view(client, admin), "patching")
    assert a["answer"] == "partly" and "45 days" in a["detail"]


async def test_exploited_unsupported_and_silent_machines(client, db):
    admin = await onboard(client)
    old = await register_machine(client, admin, "old-box", os_version="CentOS Linux 7")
    await submit(client, old, [pkg("curl", "7.29.0", "rpm")])
    async with db.begin() as conn:
        await conn.execute(text("UPDATE agents SET last_seen_at = now() - interval '5 days'"))
    p = await view(client, admin)
    assert answer(p, "supported_os")["answer"] == "no" and "old-box" in answer(p, "supported_os")["detail"]
    assert answer(p, "inventory")["answer"] == "partly" and answer(p, "scanning")["answer"] == "partly"


async def test_second_admin_changes_the_change_control_answer(client, db):
    admin, *_ = await fleet(client, db)
    assert answer(await view(client, admin), "changes")["answer"] == "partly"
    await add_member(db, admin.org_id, "admin", "second@example.com")
    assert answer(await view(client, admin), "changes")["answer"] == "yes"


async def test_group_scope(client, db):
    admin, web1, web2, win = await fleet(client, db)
    g = await make_group(client, admin, "Prod", [web1, win])
    p = await view(client, admin, f"?group_id={g['id']}")
    assert p["pack"]["scope"] == {"group": "Prod", "label": "group Prod"} and p["pack"]["headline"]["machines"] == 2
    await call(client, admin, "GET", "/insurer-pack?group_id=00000000-0000-0000-0000-000000000000", 404)


async def test_period_and_validity(client, db):
    admin, *_ = await fleet(client, db)
    p = (await view(client, admin, "?days=30"))["pack"]
    assert p["period_days"] == 30 and p["valid_until"] > p["generated_at"][:10]
    for bad in ("days=7", "days=999"):
        await call(client, admin, "GET", f"/insurer-pack?{bad}", 422)


# ------------------------------------------------------------------ access


async def test_admins_only_and_never_api_keys(client, db, key):
    admin = await onboard(client)
    analyst = await add_member(db, admin.org_id, "analyst", "a@example.com")
    viewer = await add_member(db, admin.org_id, "viewer", "v@example.com")
    for path in ("/insurer-pack", "/insurer-pack/pdf", "/insurer-pack/json"):
        assert (await client.get(f"/api/v1{path}", headers=admin.h)).status_code == 200, path
        for user in (analyst, viewer):
            assert (await client.get(f"/api/v1{path}", headers=user.h)).status_code == 403, path
        assert (await client.get(f"/api/v1{path}")).status_code == 401, path
    assert not any(r.startswith(("/insurer", "/evidence")) for r in API_KEY_ROUTES)


async def test_without_a_key_it_can_be_viewed_but_not_downloaded(client, db, monkeypatch):
    monkeypatch.setattr(get_settings(), "evidence_signing_key", "")
    admin = await onboard(client)
    p = await view(client, admin)
    assert p["signing_configured"] is False and p["key_id"] is None
    for kind in ("pdf", "json"):
        r = await client.get(f"/api/v1/insurer-pack/{kind}", headers=admin.h)
        assert r.status_code == 503 and r.json()["code"] == "EVIDENCE_SIGNING_NOT_CONFIGURED"
    assert (await client.get("/api/v1/evidence/key")).status_code == 503


async def test_a_bad_key_is_reported_not_crashed(client, db, monkeypatch):
    monkeypatch.setattr(get_settings(), "evidence_signing_key", "not-base64!!")
    admin = await onboard(client)
    assert (await client.get("/api/v1/insurer-pack/json", headers=admin.h)).status_code == 503


# ------------------------------------------------------------------ signing and verification


async def test_a_signed_pack_verifies_for_anyone(client, db, key):
    admin, *_ = await fleet(client, db)
    env = await signed_json(client, admin)
    assert set(env) == {"pack", "signature"} and env["signature"]["algorithm"] == "Ed25519"
    pub = (await client.get("/api/v1/evidence/key")).json()  # no sign-in
    assert pub["public_key"] == env["signature"]["public_key"] and pub["key_id"] == env["signature"]["key_id"]
    ok = await verify(client, env)  # no sign-in
    assert ok["valid"] is True and ok["organization"] == "Acme Corp" and ok["expired"] is False


async def test_offline_check_with_the_public_key_works(client, db, key):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    admin, *_ = await fleet(client, db)
    env = await signed_json(client, admin)
    Ed25519PublicKey.from_public_bytes(base64.b64decode(env["signature"]["public_key"])).verify(
        base64.b64decode(env["signature"]["value"]), ("VRAS-EVIDENCE-1:" + env["pack"]["fingerprint"]).encode()
    )
    raw = json.dumps({k: v for k, v in env["pack"].items() if k != "fingerprint"}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    import hashlib

    assert hashlib.sha256(raw.encode()).hexdigest() == env["pack"]["fingerprint"]


async def test_edited_or_foreign_packs_are_refused(client, db, key):
    admin, *_ = await fleet(client, db)
    env = await signed_json(client, admin)
    edited = json.loads(json.dumps(env))
    edited["pack"]["answers"][0]["answer"] = "yes"
    edited["pack"]["headline"]["unsupported_systems"] = 0
    edited["pack"]["headline"]["machines"] += 1
    r = await verify(client, edited)
    assert r["valid"] is False and "changed" in r["reason"] and r["organization"] is None
    # an edited pack with a recomputed fingerprint still fails: the signature was made over the old one
    edited["pack"]["fingerprint"] = insurer.fingerprint(edited["pack"])
    r = await verify(client, edited)
    assert r["valid"] is False and "does not belong" in r["reason"]
    # signed by someone else's key: genuine signature, wrong signer
    other, _ = signing.generate()
    get_settings().evidence_signing_key = other
    foreign = {"pack": env["pack"], "signature": insurer.sign(env["pack"])}
    get_settings().evidence_signing_key = key
    r = await verify(client, foreign)
    assert r["valid"] is False and "not this VRAS server's current signing key" in r["reason"]
    # garbled signature
    broken = json.loads(json.dumps(env))
    broken["signature"]["value"] = base64.b64encode(b"x" * 64).decode()
    assert (await verify(client, broken))["valid"] is False
    broken["signature"]["value"] = "***"
    assert (await verify(client, broken))["valid"] is False


async def test_other_json_is_refused_politely(client, db, key):
    assert (await verify(client, {"pack": {}, "signature": {}}))["valid"] is False
    assert (await verify(client, {"pack": {"type": "insurer_evidence"}, "signature": {}}))["valid"] is False
    assert (await client.post("/api/v1/evidence/verify", json={"pack": "x"})).status_code == 422


async def test_an_old_pack_is_valid_but_marked_expired(client, db, key):
    admin, *_ = await fleet(client, db)
    env = await signed_json(client, admin)
    env["pack"]["valid_until"] = "2020-01-01"
    env["pack"]["fingerprint"] = insurer.fingerprint(env["pack"])
    env["signature"] = insurer.sign(env["pack"])
    r = await verify(client, env)
    assert r["valid"] is True and r["expired"] is True and "past its 30 days" in r["reason"]


def test_the_key_generator_makes_a_working_pair(capsys):
    from app import cli

    assert cli.main(["gen-evidence-key"]) == 0
    out = capsys.readouterr().out
    seed = next(line.split("=", 1)[1] for line in out.splitlines() if "EVIDENCE_SIGNING_KEY=" in line)
    assert len(base64.b64decode(seed)) == 32


# ------------------------------------------------------------------ files


async def test_the_pdf_is_one_page_and_the_audit_log_remembers(client, db, key):
    admin, *_ = await fleet(client, db)
    resp = await client.get("/api/v1/insurer-pack/pdf?days=180", headers=admin.h)
    assert resp.status_code == 200 and resp.headers["content-type"] == "application/pdf" and resp.headers["cache-control"] == "no-store"
    assert resp.headers["content-disposition"].startswith('attachment; filename="vras-insurer-evidence-')
    assert resp.content.startswith(b"%PDF") and resp.content.rstrip().endswith(b"%%EOF")
    assert len(re.findall(rb"/Type\s*/Page\b", resp.content)) == 1
    await client.get("/api/v1/insurer-pack/json", headers=admin.h)
    await client.get("/api/v1/insurer-pack", headers=admin.h)  # viewing is not logged
    log = await call(client, admin, "GET", "/org/audit", 200)
    lines = [e for e in log["items"] if e["action"] == "insurer_pack.export"]
    assert sorted(e["detail"]["format"] for e in lines) == ["json", "pdf"]
    assert all(len(e["detail"]["fingerprint"]) == 16 and len(e["detail"]["key_id"]) == 16 for e in lines)


async def test_the_pdf_stays_one_page_with_many_problems_and_odd_names(client, db, key):
    admin = await onboard(client)
    for i in range(5):
        m = await register_machine(client, admin, f"сервер-<b>&{i}", os_version="CentOS Linux 7")
        await submit(client, m, [pkg("curl", "7.29.0", "rpm")])
    async with db.begin() as conn:
        await conn.execute(text("UPDATE agents SET last_seen_at = now() - interval '5 days'"))
    resp = await client.get("/api/v1/insurer-pack/pdf", headers=admin.h)
    assert resp.status_code == 200
    assert len(re.findall(rb"/Type\s*/Page\b", resp.content)) == 1
    env = await signed_json(client, admin)
    assert (await verify(client, env))["valid"] is True  # non-ASCII names survive the round trip through JSON


# ------------------------------------------------------------------ the file checked as written


def test_a_pack_with_whole_number_floats_verifies_from_the_file_text(key):
    """A browser turns 4.0 into 4 when it reads the file, which changes the fingerprint. The page sends the text instead."""
    pack = {"type": "insurer_evidence", "organization": "Acme", "valid_until": "2099-01-01", "headline": {"median_days_to_fix": 4.0}}
    pack["fingerprint"] = insurer.fingerprint(pack)
    text_file = json.dumps({"pack": pack, "signature": insurer.sign(pack)}, indent=2)
    assert '"median_days_to_fix": 4.0' in text_file
    assert insurer.verify_text(text_file)["valid"] is True
    # what reading the file in a browser and sending it back does: 4.0 becomes 4
    assert "changed" in insurer.verify_text(text_file.replace("4.0", "4"))["reason"]
    assert insurer.verify(json.loads(text_file.replace("4.0", "4"))["pack"], json.loads(text_file)["signature"])["valid"] is False


def test_verify_text_refuses_what_is_not_a_signed_pack(key):
    for junk in ("not json", "[]", "7", '{"pack": {}, "signature": {}}', '{"hello": 1}', ""):
        r = insurer.verify_text(junk)
        assert r["valid"] is False and r["organization"] is None, junk


async def test_the_verify_route_takes_the_file_text(client, db, key):
    pack = {"type": "insurer_evidence", "organization": "Acme", "valid_until": "2099-01-01", "headline": {"median_days_to_fix": 4.0}}
    pack["fingerprint"] = insurer.fingerprint(pack)
    text_file = json.dumps({"pack": pack, "signature": insurer.sign(pack)}, indent=2)
    resp = await client.post("/api/v1/evidence/verify", json={"raw": text_file})
    assert resp.status_code == 200 and resp.json()["valid"] is True and resp.json()["organization"] == "Acme"
    bad = await client.post("/api/v1/evidence/verify", json={"raw": "{"})
    assert bad.status_code == 200 and bad.json()["valid"] is False
    assert (await client.post("/api/v1/evidence/verify", json={})).json()["valid"] is False
