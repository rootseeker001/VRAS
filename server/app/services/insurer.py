"""Insurer evidence pack: one dated page of plain answers to what cyber-insurance questionnaires usually ask, signed by VRAS.

It reuses the facts behind the compliance packs (`compliance.gather`), so the two never disagree. Every answer is one of
  yes            VRAS's data supports it
  partly         part of it, or true for some machines
  no             VRAS's data shows it is not the case
  not_evidenced  VRAS cannot see this (or has no data yet): the organization must answer it from other sources
Nothing here is a statement of VRAS about the organization's security overall: it reports what VRAS sees, on the date shown.

Signing: Ed25519 over `VRAS-EVIDENCE-1:<fingerprint>`, where the fingerprint is the SHA-256 of the pack as canonical JSON
(sorted keys, no spaces, UTF-8, without the `fingerprint` field). The private key (EVIDENCE_SIGNING_KEY) lives only in the
server's environment. The signature proves the pack came from this VRAS server and was not edited afterwards; it does not
prove the machines are all enrolled or that the answers are complete (that is the organization's responsibility).
"""

import base64
import hashlib
import json
from datetime import UTC, datetime, timedelta
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.config import get_settings
from app.errors import ApiError
from app.services import compliance
from app.services.compliance import fingerprint
from app.services.groups import require_group

VALID_DAYS = 30
PREFIX = "VRAS-EVIDENCE-1:"
ALGORITHM = "Ed25519"
MAX_NAMES = 3

STATEMENT = (
    "These answers come from VRAS, which the organization uses to inventory its computers and software and to track "
    "vulnerabilities. They are correct on the date shown and become out of date as machines change. Questions marked "
    "'Not evidenced by VRAS' are outside what VRAS can see and must be answered from other sources. This page is not an "
    "audit, a certification or a guarantee of security."
)

# What insurers often ask that VRAS cannot see. Listed so a broker does not mistake silence for "yes".
NOT_EVIDENCED = [
    ("mfa", "Is multi-factor authentication required for e-mail, remote access and administrator accounts?", "your identity provider or e-mail service"),
    ("edr", "Is anti-malware or endpoint detection and response running on every device?", "your endpoint security product"),
    ("backups", "Are backups kept offline or unchangeable, and is restoring from them tested?", "your backup system and test records"),
    ("firewall", "Are network firewalls and segmentation in place?", "your network and firewall configuration"),
    ("email", "Is e-mail filtered for phishing and malicious attachments?", "your e-mail security settings"),
    ("encryption_data", "Is sensitive data encrypted in databases, backups, cloud storage and in transit?", "your cloud, database and backup settings"),
    ("training", "Do staff receive security awareness training?", "your training records"),
    ("incident", "Is there a written incident response plan that has been tested?", "your incident response plan"),
]


def _plural(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


def _names(items: list[str]) -> str:
    shown = ", ".join(items[:MAX_NAMES])
    return shown + (f" and {len(items) - MAX_NAMES} more" if len(items) > MAX_NAMES else "")


def _q(qid: str, topic: str, question: str, answer: str, detail: str) -> dict:
    return {"id": qid, "topic": topic, "question": question, "answer": answer, "detail": detail}


def answers(f: dict) -> list[dict]:
    """The questions VRAS can speak to, answered from the facts."""
    m, fi, s, p, a, c = f["machines"], f["findings"], f["software"], f["people"], f["audit"], f["change"]
    out = []
    empty = m["total"] == 0
    none = "No machines are enrolled in VRAS yet."

    # 1. inventory
    if empty:
        out.append(_q("inventory", "Assets", "Do you keep a current inventory of the computers and software you use?", "no", none))
    elif m["silent"] == 0:
        out.append(_q("inventory", "Assets", "Do you keep a current inventory of the computers and software you use?", "yes",
                      f"{_plural(m['total'], 'machine')} enrolled and all reported in the last 48 hours; {s['packages']:,} installed packages are listed."))
    else:
        out.append(_q("inventory", "Assets", "Do you keep a current inventory of the computers and software you use?", "partly",
                      f"{m['reporting']} of {m['total']} enrolled machines reported in the last 48 hours. Silent: {_names(m['silent_names'])}."))

    # 2. supported systems
    if empty:
        out.append(_q("supported_os", "Assets", "Does every system run a version its vendor still supports with security updates?", "not_evidenced", none))
    elif m["os_support_ended"]:
        who = _names([f"{x['machine']} ({x['os']})" for x in m["os_support_ended_list"]])
        out.append(_q("supported_os", "Assets", "Does every system run a version its vendor still supports with security updates?", "no",
                      f"{_plural(m['os_support_ended'], 'machine')} run an operating system past end of support: {who}."))
    else:
        soon = f" {_plural(m['os_support_ending_soon'], 'machine')} reach end of support within 180 days." if m["os_support_ending_soon"] else ""
        out.append(_q("supported_os", "Assets", "Does every system run a version its vendor still supports with security updates?", "yes",
                      "No enrolled machine runs an operating system past its vendor's end of support." + soon))

    # 3. patching deadline
    pol = fi["policy"]
    sev = fi["past_deadline_by_severity"]
    overdue = sev.get("CRITICAL", 0) + sev.get("HIGH", 0)
    q3 = "Are critical and high-severity patches installed within 30 days?"
    if empty:
        out.append(_q("patching", "Patching", q3, "not_evidenced", none))
    elif overdue:
        out.append(_q("patching", "Patching", q3, "no",
                      f"{_plural(overdue, 'critical or high finding')} {'is' if overdue == 1 else 'are'} past the deadline set in VRAS "
                      f"({pol['critical_days']} days critical, {pol['high_days']} days high)."))
    elif max(pol["critical_days"], pol["high_days"]) > 30:
        out.append(_q("patching", "Patching", q3, "partly",
                      f"None is overdue, but the deadlines set in VRAS are {pol['critical_days']} days (critical) and {pol['high_days']} days (high), longer than 30."))
    else:
        out.append(_q("patching", "Patching", q3, "yes",
                      f"No critical or high finding is past its deadline ({pol['critical_days']} days critical, {pol['high_days']} days high)."))

    # 4. exploited
    q4 = "Are vulnerabilities that attackers are known to exploit (CISA's list) fixed?"
    if empty:
        out.append(_q("exploited", "Patching", q4, "not_evidenced", none))
    elif fi["open_known_exploited"]:
        n = fi["open_known_exploited"]
        out.append(_q("exploited", "Patching", q4, "no", f"{_plural(n, 'open finding')} {'is' if n == 1 else 'are'} on CISA's Known Exploited Vulnerabilities list."))
    else:
        out.append(_q("exploited", "Patching", q4, "yes", "No open finding is on CISA's Known Exploited Vulnerabilities list."))

    # 5. speed
    q5 = "How quickly are vulnerabilities fixed once found?"
    if not fi["measured_fixes"]:
        out.append(_q("speed", "Patching", q5, "not_evidenced", "No fixes with a measured start time in this period yet, so speed cannot be shown."))
    else:
        pct = fi["fixed_within_deadline_pct"]
        ans = "yes" if pct >= 90 else "partly" if pct >= 70 else "no"
        out.append(_q("speed", "Patching", q5, ans,
                      f"{fi['fixed_within_deadline']} of {fi['measured_fixes']} fixes ({pct}%) were within their deadline; median {fi['median_days_to_fix']} days, "
                      f"9 in 10 within {fi['p90_days_to_fix']} days (last {f['_days']} days)."))

    # 6. scanning
    q6 = "Are your systems checked for known vulnerabilities regularly?"
    if empty:
        out.append(_q("scanning", "Monitoring", q6, "not_evidenced", none))
    elif m["silent"] == 0:
        out.append(_q("scanning", "Monitoring", q6, "yes",
                      f"All {m['total']} machines report their software to VRAS about hourly and are matched against public vulnerability data (refreshed daily)."))
    else:
        out.append(_q("scanning", "Monitoring", q6, "partly", f"{m['silent']} of {m['total']} machines have not reported in 48 hours, so they are not being checked."))

    # 7. libraries
    q7 = "Are the open-source libraries you use checked for known vulnerabilities?"
    if not s["library_versions"]:
        out.append(_q("libraries", "Software supply chain", q7, "not_evidenced", "No language packages (Python, npm and others) have been reported to VRAS yet."))
    elif s["library_versions_not_checked"]:
        out.append(_q("libraries", "Software supply chain", q7, "partly",
                      f"{s['library_versions']} library versions listed; {s['library_versions_not_checked']} not checked yet; {s['library_versions_with_advisories']} have published advisories."))
    else:
        out.append(_q("libraries", "Software supply chain", q7, "yes",
                      f"{s['library_versions']} library versions checked against the OSV.dev database; {s['library_versions_with_advisories']} have published advisories. A software bill of materials is available."))

    # 8. administrator access
    q8 = "Is administrator access limited to the people who need it?"
    if not p["members"]:
        out.append(_q("admins", "Access", q8, "not_evidenced", "No members."))
    else:
        few = p["admins"] >= 1 and (p["members"] < 4 or p["admins"] * 2 <= p["members"])
        out.append(_q("admins", "Access", q8, "yes" if few else "partly",
                      f"{p['admins']} of {p['members']} VRAS users are administrators; API keys: {p['api_keys_active']} active, {p['api_keys_without_expiry']} without an expiry date. (This covers VRAS access only.)"))

    # 9. change control and logging
    q9 = "Are changes to systems approved and logged?"
    if not a["entries_in_period"] and not c["requested"]:
        out.append(_q("changes", "Change control", q9, "not_evidenced", "VRAS recorded no actions in this period."))
    elif c["executed_without_approval"]:
        out.append(_q("changes", "Change control", q9, "no", f"{_plural(c['executed_without_approval'], 'request')} ran without approval in this period."))
    else:
        second = "A second administrator must approve each request." if c["second_admin_required"] else "Only one administrator exists, so requests are approved by the person who made them."
        out.append(_q("changes", "Change control", q9, "yes" if c["second_admin_required"] else "partly",
                      f"{a['entries_in_period']} actions by {_plural(a['people_in_period'], 'person', 'people')} are logged; {c['requested']} update or install requests, none run without approval. {second}"))

    # 10. host firewall and disk encryption, read by agent 0.14.0 or newer (configuration checks)
    for qid, topic, question, what, bad in (
        ("host_firewall", "firewall", "Is a firewall switched on on every computer?", "the host firewall", "have no active host firewall"),
        ("disk_encryption", "encryption", "Is disk encryption switched on for every computer?", "disk encryption", "have no disk encryption"),
    ):
        out.append(_config_answer(f, qid, topic, question, what, bad))
    return out


def _config_answer(f: dict, qid: str, topic: str, question: str, what: str, bad: str) -> dict:
    m, cf = f["machines"], f["configuration"]
    t = cf["by_topic"][topic]
    group = "Settings"
    if m["total"] == 0:
        return _q(qid, group, question, "not_evidenced", "No machines are enrolled in VRAS yet.")
    if t["checked"] == 0:
        return _q(qid, group, question, "not_evidenced",
                  f"No machine has reported {what} to VRAS (it needs agent 0.14.0 or newer, and Linux disk encryption is only seen when the system disk is readable). Answer from another source.")
    unseen = m["total"] - t["checked"]
    tail = f" {_plural(unseen, 'machine')} did not report this check, so {'it is' if unseen == 1 else 'they are'} not counted." if unseen else ""
    if t["failing"]:
        ans = "no" if t["failing"] == t["checked"] else "partly"
        return _q(qid, group, question, ans, f"{t['failing']} of {t['checked']} machines checked {bad}. Failed checks: {'; '.join(t['failed_titles'])}.{tail}")
    return _q(qid, group, question, "yes" if not unseen else "partly", f"{t['checked']} of {t['checked']} machines checked passed.{tail}")


def not_evidenced() -> list[dict]:
    return [_q(k, "Not visible to VRAS", q, "not_evidenced", f"VRAS does not see this. Answer from {src}.") for k, q, src in NOT_EVIDENCED]


def headline(f: dict) -> dict:
    m, fi = f["machines"], f["findings"]
    sev = fi["past_deadline_by_severity"]
    return {
        "machines": m["total"],
        "reporting": m["reporting"],
        "unsupported_systems": m["os_support_ended"],
        "open_findings": fi["open"],
        "critical_high_past_deadline": sev.get("CRITICAL", 0) + sev.get("HIGH", 0),
        "open_known_exploited": fi["open_known_exploited"],
        "median_days_to_fix": fi["median_days_to_fix"],
    }


async def build_pack(
    conn: AsyncConnection, org_id: UUID, org_name: str, *, days: int = 90, group_id: UUID | None = None, now: datetime | None = None
) -> dict:
    group_name = None
    if group_id is not None:
        await require_group(conn, org_id, group_id)
        group_name = (await conn.execute(text("SELECT name FROM machine_groups WHERE id = :g"), {"g": group_id})).scalar_one()
    facts = await compliance.gather(conn, org_id, days, group_id)
    facts["_days"] = days
    stamp = (now or datetime.now(UTC)).replace(microsecond=0)
    body = {
        "type": "insurer_evidence",
        "version": 1,
        "organization": org_name,
        "scope": {"group": group_name, "label": f"group {group_name}" if group_name else "all machines"},
        "period_days": days,
        "generated_at": stamp.isoformat().replace("+00:00", "Z"),
        "valid_until": (stamp + timedelta(days=VALID_DAYS)).date().isoformat(),
        "headline": headline(facts),
        "answers": answers(facts),
        "not_evidenced": not_evidenced(),
        "statement": STATEMENT,
    }
    body = compliance._clean(body)
    body["fingerprint"] = fingerprint(body)
    return body


# ------------------------------------------------------------------ signing


def configured() -> bool:
    return bool(get_settings().evidence_signing_key)


def _private() -> Ed25519PrivateKey:
    seed = get_settings().evidence_signing_key
    if not seed:
        raise ApiError(503, "EVIDENCE_SIGNING_NOT_CONFIGURED", "Signed evidence packs are not switched on for this VRAS server")
    try:
        raw = base64.b64decode(seed, validate=True)
        if len(raw) != 32:
            raise ValueError("wrong length")
        return Ed25519PrivateKey.from_private_bytes(raw)
    except ValueError as exc:
        raise ApiError(503, "EVIDENCE_SIGNING_NOT_CONFIGURED", "EVIDENCE_SIGNING_KEY is not a valid base64 32-byte key") from exc


def _raw_public(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def key_id(public_raw: bytes) -> str:
    return hashlib.sha256(public_raw).hexdigest()[:16]


def public_info() -> dict:
    raw = _raw_public(_private().public_key())
    return {"algorithm": ALGORITHM, "key_id": key_id(raw), "public_key": base64.b64encode(raw).decode()}


def sign(pack: dict) -> dict:
    """The signature object that travels with a pack (the pack itself is never changed)."""
    key = _private()
    raw = _raw_public(key.public_key())
    message = PREFIX + pack["fingerprint"]
    return {
        "algorithm": ALGORITHM,
        "key_id": key_id(raw),
        "public_key": base64.b64encode(raw).decode(),
        "message": message,
        "value": base64.b64encode(key.sign(message.encode())).decode(),
    }


def _fail(reason: str) -> dict:
    return {"valid": False, "reason": reason, "organization": None, "generated_at": None, "valid_until": None, "expired": None, "key_id": None}


def verify_text(raw: str) -> dict:
    """Check the downloaded .json exactly as it was saved.

    The fingerprint depends on how numbers are written (4.0 is not 4). A browser turns 4.0 into 4 when it reads a file and
    sends it back, so the page sends the file's own text and this parses it here, where 4.0 stays 4.0.
    """
    try:
        envelope = json.loads(raw)
    except (ValueError, RecursionError):
        return _fail("The file is not readable JSON.")
    if not isinstance(envelope, dict):
        return _fail("The file is not a VRAS evidence pack.")
    return verify(envelope.get("pack"), envelope.get("signature"))


def verify(pack: dict, signature: dict) -> dict:
    """Check a pack and its signature. Never raises on bad input: the answer says why it failed."""
    fail = _fail

    if not isinstance(pack, dict) or not isinstance(signature, dict):
        return fail("The file is not a VRAS evidence pack.")
    if pack.get("type") != "insurer_evidence" or not isinstance(pack.get("fingerprint"), str):
        return fail("The file is not a VRAS insurer evidence pack.")
    if fingerprint(pack) != pack["fingerprint"]:
        return fail("The content has been changed: it no longer matches its fingerprint.")
    if signature.get("algorithm") != ALGORITHM or signature.get("message") != PREFIX + pack["fingerprint"]:
        return fail("The signature does not belong to this pack.")
    try:
        public_raw = base64.b64decode(str(signature.get("public_key", "")), validate=True)
        value = base64.b64decode(str(signature.get("value", "")), validate=True)
        Ed25519PublicKey.from_public_bytes(public_raw).verify(value, signature["message"].encode())
    except (ValueError, InvalidSignature, TypeError):
        return fail("The signature is not valid.")
    if not configured():
        return fail("This VRAS server has no signing key, so it cannot confirm the pack came from VRAS.")
    if _raw_public(_private().public_key()) != public_raw:
        return fail("The signature is genuine for the key shown, but that is not this VRAS server's current signing key.")
    valid_until = pack.get("valid_until")
    expired = bool(isinstance(valid_until, str) and valid_until < datetime.now(UTC).date().isoformat())
    return {
        "valid": True,
        "reason": "The signature is valid and the content is unchanged." + (" The pack is past its 30 days of validity." if expired else ""),
        "organization": pack.get("organization"),
        "generated_at": pack.get("generated_at"),
        "valid_until": valid_until,
        "expired": expired,
        "key_id": signature.get("key_id"),
    }
