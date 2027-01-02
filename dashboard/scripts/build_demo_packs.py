"""Builds the sample compliance and insurer packs shown in /demo, using the real server code.

Run from the repo root after `npm` has dumped the sample counts (see docs/RUNBOOK.md, "Demo data"):
    python dashboard/scripts/build_demo_packs.py /tmp/demo-snap.json dashboard/src/lib/demo/packs.json
The server's own wording and control lists are used, so the demo reads exactly like the product. Only the numbers are sample data.
"""

import json
import sys
from datetime import UTC, datetime

sys.path.insert(0, "server")
from app.services import compliance, insurer  # noqa: E402

snap = json.load(open(sys.argv[1]))
out_path = sys.argv[2]

TOPICS = ["remote_access", "firewall", "encryption", "updates", "malware", "accounts", "hardening", "services", "time"]
LINUX = {"remote_access", "firewall", "encryption", "updates", "hardening", "services", "accounts", "time"}
WINDOWS = {"firewall", "malware", "encryption", "services", "hardening", "remote_access", "accounts", "updates"}
OS = {"nw-dc01": WINDOWS, "nw-file01": WINDOWS, "nw-db01": LINUX, "nw-app01": LINUX, "nw-web01": LINUX, "nw-web02": LINUX, "nw-fin-07": WINDOWS}
# What fails on which machine (a story: an old file server, a database disk that is not encrypted, an unpatched web box).
FAILS = {
    "nw-dc01": {"encryption": "BitLocker protects the system drive"},
    "nw-file01": {"encryption": "BitLocker protects the system drive", "services": "SMBv1 is disabled"},
    "nw-db01": {"encryption": "The system disk is encrypted", "hardening": "SELinux or AppArmor is active"},
    "nw-app01": {"remote_access": "SSH logins use keys, not passwords"},
    "nw-web02": {"updates": "Security updates install automatically", "firewall": "A host firewall is active"},
}
HOSTS_IN = {
    "org": ["nw-dc01", "nw-file01", "nw-db01", "nw-app01", "nw-web01", "nw-web02", "nw-fin-07", "nw-design-03"],
    "demo-group-servers": ["nw-dc01", "nw-file01", "nw-db01", "nw-app01"],
    "demo-group-web": ["nw-web01", "nw-web02"],
    "demo-group-workstations": ["nw-fin-07", "nw-design-03"],
}


def config(hosts):
    reporting = [h for h in hosts if h in OS]
    by = {}
    for t in TOPICS:
        checked = [h for h in reporting if t in OS[h]]
        failing = [h for h in checked if t in FAILS.get(h, {})]
        titles = []
        for h in failing:
            titles.append(FAILS[h][t])
        by[t] = {"checked": len(checked), "failing": len(failing), "failed_titles": sorted(set(titles))[:3]}
    return {"machines": len(hosts), "reporting": len(reporting), "by_topic": by}


def facts(key, s):
    hosts = HOSTS_IN[key]
    n = s["machines"]
    scale = n / 8
    closed = max(1, round(19 * scale))
    measured = max(1, round(15 * scale))
    within = round(measured * 0.8)
    return {
        "machines": {
            "total": n,
            "reporting": n - s["silent"],
            "silent": s["silent"],
            "silent_names": s["silentNames"],
            "with_hardware": n,
            "os_support_ended": len(s["endedList"]),
            "os_support_ended_list": s["endedList"],
            "os_support_ending_soon": s["endingSoon"],
            "updates_reported": s["updatesReported"],
            "updates_waiting": s["updatesWaiting"],
            "security_updates_waiting": s["securityWaiting"],
            "restart_pending": s["restartPending"],
            "remote_update_enabled": n,
        },
        "software": {
            "packages": s["packages"],
            "programs": s["programs"],
            "library_versions": round(318 * scale),
            "library_versions_with_advisories": round(9 * scale),
            "library_advisories": round(14 * scale),
            "library_versions_not_checked": 0,
            "project_folder_machines": 0,
        },
        "configuration": config(hosts),
        "findings": {
            "policy": {"critical_days": 7, "high_days": 30, "medium_days": 90, "low_days": 180, "kev_days": 14, "is_default": True},
            "open": s["open"],
            "open_by_severity": {k.upper(): v for k, v in s["openBySeverity"].items()},
            "past_deadline": s["past"],
            "past_deadline_by_severity": s["pastBySeverity"],
            "past_deadline_worst": [],
            "already_open_at_tracking_start": round(4 * scale),
            "tracking_since": datetime(2026, 8, 3, tzinfo=UTC),
            "closed_in_period": closed,
            "fixed_in_period": closed - 2,
            "measured_fixes": measured,
            "fixed_within_deadline": within,
            "fixed_within_deadline_pct": round(100 * within / measured, 1),
            "median_days_to_fix": 9,
            "p90_days_to_fix": 24,
            "open_known_exploited": s["knownExploited"],
        },
        "people": {"members": 5, "admins": 2, "analysts": 2, "viewers": 1, "api_keys_active": 2, "api_keys_without_expiry": 0},
        "audit": {
            "entries_in_period": round(143 * scale),
            "people_in_period": 4,
            "first_entry": datetime(2026, 8, 3, tzinfo=UTC),
            "by_kind": {"job": 28, "risk": 22, "compliance": 9},
        },
        "change": {
            "requested": round(14 * scale),
            "executed": round(11 * scale),
            "succeeded": round(10 * scale),
            "failed": 1,
            "executed_without_approval": 0,
            "approved_by_requester": 0,
            "approved_by_policy": round(3 * scale),
            "second_admin_required": True,
            "maintenance_windows": 2,
            "update_policies": 1,
            "software_catalog_items": 4,
            "alert_webhooks": 1,
        },
    }


ORG = "Northwind Logistics (sample)"
STAMP = "2000-01-01T00:00:00Z"  # replaced with the real time when the demo serves a pack
result = {}
for key, s in snap.items():
    f = facts(key, s)
    f["_days"] = 90
    scope = {"group": s["scope"], "label": f"group {s['scope']}" if s["scope"] else "all machines"}
    packs = {}
    for fw_key, fw in compliance.FRAMEWORKS.items():
        controls = compliance.evaluate(fw_key, f)
        body = {
            "framework": {"key": fw_key, "name": fw["name"], "version": fw["version"]},
            "organization": ORG,
            "scope": scope,
            "period_days": 90,
            "generated_at": STAMP,
            "summary": {
                "controls": len(controls),
                "evidenced": sum(c["coverage"] == "evidenced" for c in controls),
                "partly": sum(c["coverage"] == "partly" for c in controls),
                "not_covered": sum(c["coverage"] == "not_covered" for c in controls),
                "attention": sum(c["result"] == "attention" for c in controls),
                "ok": sum(c["result"] == "ok" for c in controls),
            },
            "controls": controls,
            "disclaimer": compliance.DISCLAIMER,
        }
        body = compliance._clean(body)
        body["fingerprint"] = compliance.fingerprint(body)
        packs[fw_key] = body
    ins = {
        "type": "insurer_evidence",
        "version": 1,
        "organization": ORG,
        "scope": scope,
        "period_days": 90,
        "generated_at": STAMP,
        "valid_until": "2000-01-31",
        "headline": insurer.headline(f),
        "answers": insurer.answers(f),
        "not_evidenced": insurer.not_evidenced(),
        "statement": insurer.STATEMENT,
    }
    ins = compliance._clean(ins)
    ins["fingerprint"] = compliance.fingerprint(ins)
    packs["insurer"] = ins
    result[key] = packs

json.dump(result, open(out_path, "w"), indent=1)
print("wrote", out_path, {k: len(json.dumps(v)) for k, v in result.items()})
