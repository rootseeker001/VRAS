"""Compliance audit packs: what VRAS can show an auditor, mapped to the named controls of a framework.

A pack is computed on request from data VRAS already keeps (nothing new is stored). It is honest in two ways:

  coverage  how much of a control VRAS can speak to at all, fixed per control:
              evidenced    VRAS holds direct evidence for what the control asks
              partly       VRAS evidences one part (say which, and what is missing)
              not_covered  VRAS has nothing to show (monitoring, training ...): listed, never hidden
  result    what the current data says for the parts VRAS can see:
              ok / attention (a specific check failed) / no_data (nothing to judge yet) / not_assessed

A pack is NOT a certification, an audit or legal advice. The control numbers follow ISO/IEC 27001:2022 Annex A,
PCI DSS v4.0.x, HIPAA 45 CFR 164 Subpart C and the five technical controls of Cyber Essentials; the wording of each
control is VRAS's own short summary, and the numbering was written from general knowledge, not checked against the
standards' own texts (some are paywalled): the assessor decides what counts.

Each pack carries a SHA-256 fingerprint of its content so a copy can be checked against what VRAS produced. It is not
a digital signature: anybody with access to the data could produce the same pack.
"""

import hashlib
import json
from collections import Counter
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.errors import ApiError
from app.services import config_checks, lifecycle, packages, sla
from app.services.groups import add_group_filter, require_group

PERIODS = (30, 90, 180, 365)
SILENT_HOURS = 48
LIST_LIMIT = 25

DISCLAIMER = (
    "This pack is produced by VRAS from the data VRAS holds. It is evidence to support an assessment, not a certification, "
    "an audit result or legal advice. Control wording is VRAS's own short summary; confirm the exact requirements and what "
    "your assessor accepts as evidence before relying on it. Controls VRAS cannot evidence are listed as such."
)


# ------------------------------------------------------------------ the facts


async def gather(conn: AsyncConnection, org_id: UUID, days: int, group_id: UUID | None) -> dict:
    """Every number a pack may use, for one organization (machines optionally limited to one group)."""
    where = ["a.org_id = :o", "a.is_active"]
    params: dict = {"o": org_id}
    add_group_filter(where, params, "a.id", group_id)
    w = " AND ".join(where)

    machines = (
        await conn.execute(
            text(
                f"""SELECT a.id, COALESCE(a.display_name, a.hostname) AS name, a.os_type, a.os_version, a.jobs_enabled,
                           (a.last_seen_at IS NULL OR a.last_seen_at < now() - make_interval(hours => {SILENT_HOURS})) AS silent,
                           h.agent_id IS NOT NULL AS has_hw, h.os_name, h.os_build, h.os_edition, h.reboot_required,
                           uc.agent_id IS NOT NULL AS has_updates, COALESCE(uc.total, 0) AS upd_total,
                           COALESCE(uc.security_total, 0) AS upd_security
                    FROM agents a LEFT JOIN machine_hardware h ON h.agent_id = a.id
                         LEFT JOIN machine_update_checks uc ON uc.agent_id = a.id
                    WHERE {w} ORDER BY lower(COALESCE(a.display_name, a.hostname)), a.id"""
            ),
            params,
        )
    ).all()
    ended, soon = [], []
    for m in machines:
        info = lifecycle.check(m.os_type, m.os_version, os_name=m.os_name, os_build=m.os_build, os_edition=m.os_edition)
        if info and info["status"] == "ended":
            ended.append({"machine": m.name, "os": info["name"], "ended_on": info["ends_on"]})
        elif info and info["status"] == "ending_soon":
            soon.append({"machine": m.name, "os": info["name"], "ends_on": info["ends_on"]})
    silent = [m.name for m in machines if m.silent]
    machine_facts = {
        "total": len(machines),
        "reporting": sum(1 for m in machines if not m.silent),
        "silent": len(silent),
        "silent_names": silent[:LIST_LIMIT],
        "with_hardware": sum(1 for m in machines if m.has_hw),
        "os_support_ended": len(ended),
        "os_support_ended_list": ended[:LIST_LIMIT],
        "os_support_ending_soon": len(soon),
        "os_support_ending_soon_list": soon[:LIST_LIMIT],
        "restart_pending": sum(1 for m in machines if m.reboot_required),
        "updates_reported": sum(1 for m in machines if m.has_updates),
        "updates_waiting": sum(m.upd_total for m in machines),
        "security_updates_waiting": sum(m.upd_security for m in machines),
        "remote_update_enabled": sum(1 for m in machines if m.jobs_enabled),
    }

    software = (
        await conn.execute(
            text(
                f"""SELECT count(*) AS packages, count(DISTINCT lower(p.name)) AS programs
                    FROM installed_packages p JOIN agents a ON a.id = p.agent_id WHERE {w}"""
            ),
            params,
        )
    ).one()
    libs = (await packages.list_packages(conn, org_id, group_id=group_id, status="all", limit=1))["summary"]

    report = await sla.remediation_report(conn, org_id, days, group_id)
    closed = report["closed"]
    measured = closed["measured"]
    findings = {
        "policy": report["policy"],
        "open": report["open"]["total"],
        "open_by_severity": {r["severity"]: r["open"] for r in report["open"]["by_severity"]},
        "past_deadline": report["open"]["breached"],
        "past_deadline_by_severity": {r["severity"]: r["breached"] for r in report["open"]["by_severity"]},
        "past_deadline_worst": [
            {k: w_[k] for k in ("cve_id", "hostname", "package", "severity", "days_overdue")} for w_ in report["open"]["worst"][:LIST_LIMIT]
        ],
        "already_open_at_tracking_start": report["open"]["already_open_at_start"],
        "tracking_since": report["tracking_since"],
        "closed_in_period": closed["total"],
        "fixed_in_period": closed["fixed"] + closed["resolved"],
        "measured_fixes": measured,
        "fixed_within_deadline": closed["within_deadline"],
        "fixed_within_deadline_pct": round(100 * closed["within_deadline"] / measured, 1) if measured else None,
        "median_days_to_fix": closed["median_days"],
        "p90_days_to_fix": closed["p90_days"],
    }
    kev = (
        await conn.execute(
            text(
                f"""SELECT count(*) AS n FROM risk_scores r JOIN agents a ON a.id = r.agent_id
                    WHERE r.status = 'open' AND {w}
                      AND EXISTS (SELECT 1 FROM exploit_references x WHERE x.cve_id = r.cve_id AND x.source = 'cisa_kev')"""
            ),
            params,
        )
    ).scalar_one()
    findings["open_known_exploited"] = kev

    roles = {
        r.role: r.n
        for r in await conn.execute(text("SELECT role, count(*) AS n FROM org_members WHERE org_id = :o GROUP BY role"), {"o": org_id})
    }
    keys = (
        await conn.execute(
            text(
                """SELECT count(*) FILTER (WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())) AS active,
                          count(*) FILTER (WHERE revoked_at IS NULL AND expires_at IS NULL) AS never_expire
                   FROM api_keys WHERE org_id = :o"""
            ),
            {"o": org_id},
        )
    ).one()
    people = {
        "members": sum(roles.values()),
        "admins": roles.get("admin", 0),
        "analysts": roles.get("analyst", 0),
        "viewers": roles.get("viewer", 0),
        "api_keys_active": keys.active,
        "api_keys_without_expiry": keys.never_expire,
    }

    audit = (
        await conn.execute(
            text(
                """SELECT count(*) FILTER (WHERE created_at >= now() - make_interval(days => :d)) AS in_period,
                          count(DISTINCT actor_email) FILTER (WHERE created_at >= now() - make_interval(days => :d)) AS actors,
                          min(created_at) AS first_entry
                   FROM audit_log WHERE org_id = :o"""
            ),
            {"o": org_id, "d": days},
        )
    ).one()
    kinds = Counter()
    for r in await conn.execute(
        text(
            """SELECT split_part(action, '.', 1) AS kind, count(*) AS n FROM audit_log
               WHERE org_id = :o AND created_at >= now() - make_interval(days => :d) GROUP BY 1"""
        ),
        {"o": org_id, "d": days},
    ):
        kinds[r.kind] = r.n
    audit_facts = {
        "entries_in_period": audit.in_period,
        "people_in_period": audit.actors,
        "first_entry": audit.first_entry,
        "by_kind": dict(kinds.most_common(10)),
    }

    jwhere, jparams = ["j.org_id = :o", "j.created_at >= now() - make_interval(days => :d)"], {"o": org_id, "d": days}
    add_group_filter(jwhere, jparams, "j.agent_id", group_id)
    jobs = (
        await conn.execute(
            text(
                f"""SELECT count(*) AS requested,
                           count(*) FILTER (WHERE j.status IN ('running', 'succeeded', 'failed')) AS executed,
                           count(*) FILTER (WHERE j.status = 'succeeded') AS succeeded,
                           count(*) FILTER (WHERE j.status = 'failed') AS failed,
                           count(*) FILTER (WHERE j.status IN ('running', 'succeeded', 'failed') AND j.approved_at IS NULL) AS executed_unapproved,
                           count(*) FILTER (WHERE j.approved_by IS NOT NULL AND j.approved_by = j.requested_by) AS self_approved,
                           count(*) FILTER (WHERE j.approved_by_email LIKE 'policy:%') AS policy_approved
                    FROM jobs j WHERE {" AND ".join(jwhere)}"""
            ),
            jparams,
        )
    ).one()
    controls = (
        await conn.execute(
            text(
                """SELECT (SELECT count(*) FROM maintenance_windows WHERE org_id = :o AND is_active) AS windows,
                          (SELECT count(*) FROM update_policies WHERE org_id = :o AND is_active) AS policies,
                          (SELECT count(*) FROM software_catalog WHERE org_id = :o) AS catalog,
                          (SELECT count(*) FROM webhook_endpoints WHERE org_id = :o AND is_active) AS webhooks"""
            ),
            {"o": org_id},
        )
    ).one()
    change = {
        "requested": jobs.requested,
        "executed": jobs.executed,
        "succeeded": jobs.succeeded,
        "failed": jobs.failed,
        "executed_without_approval": jobs.executed_unapproved,
        "approved_by_requester": jobs.self_approved,
        "approved_by_policy": jobs.policy_approved,
        "second_admin_required": people["admins"] >= 2,
        "maintenance_windows": controls.windows,
        "update_policies": controls.policies,
        "software_catalog_items": controls.catalog,
        "alert_webhooks": controls.webhooks,
    }

    return {
        "machines": machine_facts,
        "software": {
            "packages": software.packages,
            "programs": software.programs,
            "library_versions": libs["packages"],
            "library_versions_with_advisories": libs["vulnerable"],
            "library_advisories": libs["advisories"],
            "library_versions_not_checked": libs["unchecked"],
            "project_folder_machines": libs["project_machines"],
        },
        "configuration": await config_checks.facts(conn, org_id, group_id),
        "findings": findings,
        "people": people,
        "audit": audit_facts,
        "change": change,
    }


# ------------------------------------------------------------------ checks: (status, sentence)

OK, ATTENTION, INFO = "ok", "attention", "info"


def _plural(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


def c_reporting(f):
    m = f["machines"]
    if m["total"] == 0:
        return ATTENTION, "No machines are enrolled, so there is no inventory to show."
    s = f"{m['reporting']} of {_plural(m['total'], 'machine')} reported in the last {SILENT_HOURS} hours."
    return (OK if m["silent"] == 0 else ATTENTION), s + (f" Silent: {', '.join(m['silent_names'][:5])}." if m["silent"] else "")


def c_hardware(f):
    m = f["machines"]
    if m["total"] == 0:
        return INFO, "No machines."
    return (OK if m["with_hardware"] == m["total"] else ATTENTION), f"Hardware and operating-system details are held for {m['with_hardware']} of {m['total']} machines."


def c_software_inventory(f):
    s = f["software"]
    return INFO, f"{s['packages']:,} installed packages ({s['programs']:,} distinct programs) are listed across the machines."


def c_deadline_policy(max_days: int):
    def check(f):
        p = f["findings"]["policy"]
        bad = p["critical_days"] > max_days or p["high_days"] > max_days
        return (
            ATTENTION if bad else OK,
            f"Remediation deadlines are {p['critical_days']} days (critical) and {p['high_days']} days (high)"
            + (f"; this framework expects no more than {max_days} days." if bad else f", within the {max_days} days this framework expects."),
        )

    return check


def _estimated_ages_note(f) -> str:
    """Findings that were already open when history began only have a lower bound for their age."""
    n = f["findings"]["already_open_at_tracking_start"]
    if not n:
        return ""
    return f" {_plural(n, 'finding')} had to be given an estimated start date, so this may understate until the history covers a full deadline period."


def c_no_overdue_high(f):
    fi = f["findings"]["past_deadline_by_severity"]
    n = fi.get("CRITICAL", 0) + fi.get("HIGH", 0)
    return (OK if n == 0 else ATTENTION), (
        "No critical or high finding is past its deadline." + _estimated_ages_note(f)
        if n == 0
        else f"{_plural(n, 'critical or high finding')} {'is' if n == 1 else 'are'} past the deadline."
    )


def c_no_overdue(f):
    n = f["findings"]["past_deadline"]
    return (OK if n == 0 else ATTENTION), (
        "No open finding is past its deadline." + _estimated_ages_note(f)
        if n == 0
        else f"{_plural(n, 'open finding')} {'is' if n == 1 else 'are'} past the deadline."
    )


def c_exploited(f):
    n = f["findings"]["open_known_exploited"]
    return (OK if n == 0 else ATTENTION), (
        "No open finding is on CISA's list of vulnerabilities being exploited." if n == 0 else f"{_plural(n, 'open finding')} {'is' if n == 1 else 'are'} on CISA's list of vulnerabilities being exploited."
    )


def c_fix_speed(f):
    fi = f["findings"]
    if not fi["measured_fixes"]:
        return INFO, "No fixes with a measured start time in this period yet, so time to fix cannot be shown."
    pct = fi["fixed_within_deadline_pct"]
    return (OK if pct >= 90 else ATTENTION), (
        f"{fi['fixed_within_deadline']} of {fi['measured_fixes']} fixes ({pct}%) were within their deadline; "
        f"median {fi['median_days_to_fix']} days, 9 in 10 within {fi['p90_days_to_fix']} days."
    )


def c_tracking(f):
    fi = f["findings"]
    since = fi["tracking_since"].date().isoformat() if fi["tracking_since"] else "not yet"
    return INFO, f"Finding history is kept from {since}; {fi['already_open_at_tracking_start']} findings were already open when it began and have estimated ages."


def c_supported_os(f):
    m = f["machines"]
    if m["total"] == 0:
        return INFO, "No machines."
    if m["os_support_ended"]:
        names = ", ".join(f"{x['machine']} ({x['os']})" for x in m["os_support_ended_list"][:5])
        return ATTENTION, f"{_plural(m['os_support_ended'], 'machine')} {'runs' if m['os_support_ended'] == 1 else 'run'} an operating system that no longer gets security updates: {names}."
    extra = f" {_plural(m['os_support_ending_soon'], 'machine')} {'reaches' if m['os_support_ending_soon'] == 1 else 'reach'} end of support within 180 days." if m["os_support_ending_soon"] else ""
    return OK, "No machine runs an operating system past its vendor's end of support." + extra


def c_updates_waiting(f):
    m = f["machines"]
    if not m["updates_reported"]:
        return INFO, "No machine reports waiting updates yet (needs a recent agent)."
    # Waiting updates that are not security fixes are worth knowing about but are not a pass: a note, not an OK.
    status = ATTENTION if m["security_updates_waiting"] else (INFO if m["updates_waiting"] else OK)
    return status, (
        f"{m['updates_waiting']} updates are waiting on {_plural(m['updates_reported'], 'machine')}, {m['security_updates_waiting']} marked as security fixes."
    )


def c_restart(f):
    n = f["machines"]["restart_pending"]
    return (OK if n == 0 else ATTENTION), ("No machine is waiting for a restart." if n == 0 else f"{_plural(n, 'machine')} need a restart to finish installed updates.")


def c_libraries(f):
    s = f["software"]
    if not s["library_versions"]:
        return INFO, "No language packages reported yet."
    return (OK if s["library_versions_with_advisories"] == 0 else ATTENTION), (
        f"{s['library_versions']} library versions checked or listed; {s['library_versions_with_advisories']} have published advisories"
        + (f" and {s['library_versions_not_checked']} are not checked yet." if s["library_versions_not_checked"] else ".")
    )


def c_sbom(f):
    return INFO, "A CycloneDX software bill of materials can be downloaded from the Packages page for one machine, group or the organization."


def c_roles(f):
    p = f["people"]
    if not p["members"]:
        return ATTENTION, "No members."
    return INFO, f"{p['members']} people: {p['admins']} admin, {p['analysts']} analyst, {p['viewers']} read-only. Roles limit who can change machines, deploy or approve."


def c_least_admin(f):
    p = f["people"]
    return (OK if p["admins"] >= 1 and (p["members"] < 4 or p["admins"] * 2 <= p["members"]) else ATTENTION), (
        f"{p['admins']} of {p['members']} members have admin rights."
    )


def c_api_keys(f):
    p = f["people"]
    if not p["api_keys_active"]:
        return INFO, "No API keys are active."
    return (OK if p["api_keys_without_expiry"] == 0 else ATTENTION), (
        f"{_plural(p['api_keys_active'], 'API key')} active (read-only), {p['api_keys_without_expiry']} without an expiry date."
    )


def c_two_factor(f):
    return INFO, "Two-factor sign-in is available to every user, but VRAS does not report who has turned it on: evidence that must come from your identity provider."


def c_audit_log(f):
    a = f["audit"]
    since = a["first_entry"].date().isoformat() if a["first_entry"] else "no entries"
    return (OK if a["entries_in_period"] > 0 else ATTENTION), (
        f"{a['entries_in_period']} actions by {_plural(a['people_in_period'], 'person', 'people')} were logged in this period (log kept since {since})."
    )


def c_audit_scope(f):
    return INFO, "The audit log records actions taken inside VRAS (who changed what and when). It is not a log of the machines themselves."


def c_change_approval(f):
    c = f["change"]
    if not c["requested"]:
        return INFO, "No update, install or script requests in this period."
    bad = c["executed_without_approval"]
    return (OK if bad == 0 else ATTENTION), (
        f"{c['requested']} requests, {c['executed']} run ({c['succeeded']} succeeded, {c['failed']} failed); {bad} ran without approval."
    )


def c_second_admin(f):
    c = f["change"]
    if c["second_admin_required"]:
        return OK, f"A second admin must approve each request ({c['approved_by_requester']} approved by their own requester in this period)."
    return INFO, "Only one admin exists, so requests are approved by the person who made them. Add a second admin to require a second pair of eyes."


def c_windows(f):
    c = f["change"]
    return (OK if c["maintenance_windows"] else INFO), (
        f"{_plural(c['maintenance_windows'], 'maintenance window')} and {_plural(c['update_policies'], 'update policy', 'update policies')} defined."
    )


def c_catalog(f):
    c = f["change"]
    return INFO, f"Software can only be deployed from an approved catalog ({_plural(c['software_catalog_items'], 'item')} listed); nothing is typed on the spot."


def c_alerts(f):
    n = f["change"]["alert_webhooks"]
    return (OK if n else INFO), (f"{_plural(n, 'alert webhook')} active." if n else "No alert webhooks are set up; people learn of new findings by e-mail or by opening the dashboard.")


def c_remote_update(f):
    m = f["machines"]
    return INFO, f"{m['remote_update_enabled']} of {m['total']} machines allow VRAS to install approved updates; the rest are patched by other means."


def _cfg(f, topic):
    return f["configuration"]["by_topic"][topic]


def _cfg_check(topic: str, what: str, bad: str, platforms: str = ""):
    """A configuration check for one topic. `what` finishes 'checked for ...'; `bad` finishes 'N machines ...'."""

    def check(f):
        cf, t = f["configuration"], _cfg(f, topic)
        if cf["machines"] == 0:
            return INFO, "No machines."
        if t["checked"] == 0:
            return INFO, (
                f"No machine has reported {what} yet. VRAS reads these settings with agent 0.14.0 or newer{platforms}; "
                "a missing result is not a pass."
            )
        scope = f"{t['checked']} of {_plural(cf['machines'], 'machine')} checked"
        if t["failing"]:
            # The titles say what should be true ("A host firewall is active"), so label them as the checks that failed.
            return ATTENTION, f"{scope}: {t['failing']} {bad} (failed: {'; '.join(t['failed_titles'])})."
        return OK, f"{scope} for {what}: all passed. Machines that do not report these checks are not covered."

    return check


c_cfg_firewall = _cfg_check("firewall", "the host firewall setting", "without an active host firewall", " (Linux, Windows and macOS)")
c_cfg_malware = _cfg_check("malware", "malware protection settings", "with a protection setting off", " on Windows (Defender) and macOS (Gatekeeper)")
c_cfg_hardening = _cfg_check("hardening", "system hardening settings", "with a hardening setting off")
c_cfg_services = _cfg_check("services", "network service settings", "with an insecure network service on")
c_cfg_accounts = _cfg_check("accounts", "account settings", "with an account setting that needs attention")
c_cfg_remote = _cfg_check("remote_access", "remote access settings", "with a remote access setting that needs attention")
c_cfg_encryption = _cfg_check("encryption", "disk encryption status", "without disk encryption")
c_cfg_updates = _cfg_check("updates", "the automatic update setting", "without automatic security updates")
c_cfg_time = _cfg_check("time", "the clock setting", "with a clock that is not synchronised")


def c_period_review(f):
    fi = f["findings"]
    return INFO, f"A dated remediation report for this period is part of this pack ({fi['closed_in_period']} findings closed, {fi['open']} open)."


# ------------------------------------------------------------------ frameworks
# Control: (id, title, asks, coverage, vras note, [checks])

CE_DAYS = 14  # Cyber Essentials: critical and high-risk updates within 14 days
PCI_DAYS = 30  # PCI DSS 6.3.3: critical or high-security patches within one month of release


def C(cid, title, asks, coverage, note, checks=()):
    return {"id": cid, "title": title, "asks": asks, "coverage": coverage, "note": note, "checks": list(checks)}


FRAMEWORKS = {
    "cyber_essentials": {
        "name": "Cyber Essentials",
        "version": "the five technical controls",
        "controls": [
            C("CE-FW", "Firewalls", "Boundary firewalls or equivalent protect devices from the internet.", "partly",
              "VRAS reads whether the firewall built into each machine is switched on (agent 0.14.0 or newer). It does not see your router or network firewall, or any rules.",
              [c_cfg_firewall]),
            C("CE-SC", "Secure configuration", "Devices and software are set up securely, with unused software removed and supported systems.", "partly",
              "VRAS lists all installed software, flags operating systems the vendor no longer supports and reads a short list of hardening settings on machines running agent 0.14.0 or newer (VRAS's own plain-language checks, not a full benchmark). It does not check passwords or most settings.",
              [c_reporting, c_software_inventory, c_supported_os, c_cfg_hardening, c_cfg_services]),
            C("CE-SUM", "Security update management", "Supported software only, with critical and high-risk updates installed within 14 days.", "evidenced",
              "VRAS finds known vulnerabilities per machine, sets a deadline for each, and records when each was fixed. Time is counted from when VRAS first saw the finding, which can be later than the vendor's release.",
              [c_deadline_policy(CE_DAYS), c_no_overdue_high, c_exploited, c_fix_speed, c_supported_os, c_updates_waiting, c_cfg_updates, c_restart, c_tracking]),
            C("CE-UAC", "User access control", "Accounts are limited to those needed, with admin rights restricted and strong sign-in.", "partly",
              "VRAS shows who has access to VRAS itself and at what role, and reads a few account settings on machines running agent 0.14.0 or newer (guest and empty-password accounts, root login over SSH). It does not list your users.",
              [c_roles, c_least_admin, c_api_keys, c_two_factor, c_cfg_accounts, c_cfg_remote]),
            C("CE-MP", "Malware protection", "Anti-malware or an application allow-list is in place.", "partly",
              "On Windows VRAS reads whether Microsoft Defender protection is on and its definitions are recent; on macOS whether Gatekeeper is on. It does not see other anti-malware products, and has no check on Linux.",
              [c_cfg_malware]),
        ],
    },
    "iso27001": {
        "name": "ISO/IEC 27001:2022 (Annex A)",
        "version": "2022 numbering",
        "controls": [
            C("A.5.9", "Inventory of information and other associated assets", "Assets are identified and an inventory is kept.", "partly",
              "VRAS keeps an inventory of machines, hardware and installed software. It does not hold information assets, owners or classification.",
              [c_reporting, c_hardware, c_software_inventory]),
            C("A.8.8", "Management of technical vulnerabilities", "Vulnerabilities are identified, risk-assessed and acted on in time.", "evidenced",
              "Known vulnerabilities are matched to every machine's software, ranked by severity, likelihood of exploitation and CISA's exploited list, with deadlines and a record of time to fix.",
              [c_no_overdue, c_exploited, c_fix_speed, c_libraries, c_cfg_updates, c_period_review, c_tracking]),
            C("A.8.9", "Configuration management", "Configurations are defined, documented and monitored.", "partly",
              "VRAS records operating system versions, flags unsupported ones and reads a short list of settings (VRAS's own checks, not a baseline you define). It does not compare against your own written baseline.",
              [c_hardware, c_supported_os, c_cfg_hardening]),
            C("A.8.15", "Logging", "Logs of activities are produced, stored and protected.", "partly",
              "VRAS keeps an audit log of what people do inside VRAS. It does not collect logs from your machines or applications.",
              [c_audit_log, c_audit_scope]),
            C("A.8.16", "Monitoring activities", "Networks, systems and applications are monitored for unusual behaviour.", "not_covered",
              "VRAS reports vulnerabilities and silent machines, not behaviour. Use a monitoring or SIEM tool for this control."),
            C("A.8.17", "Clock synchronisation", "Clocks of systems are synchronised to approved time sources.", "partly",
              "VRAS reads whether each machine's clock is kept in step with a time server (agent 0.14.0 or newer). It does not see which time source is used or network devices.",
              [c_cfg_time]),
            C("A.8.19", "Installation of software on operational systems", "Software installation is controlled.", "partly",
              "VRAS can deploy only items from an approved catalog, with approval, and lists everything installed. It does not stop installs done by others.",
              [c_catalog, c_change_approval, c_software_inventory]),
            C("A.8.32", "Change management", "Changes to systems follow a controlled process.", "partly",
              "Updates, installs and scripts run through VRAS need approval (a second admin when there are two), follow maintenance windows and are logged. Changes made outside VRAS are not seen.",
              [c_change_approval, c_second_admin, c_windows, c_remote_update]),
            C("A.5.15", "Access control", "Access to information and assets follows business and security requirements.", "partly",
              "VRAS shows roles inside VRAS. It does not see access to your systems.",
              [c_roles, c_api_keys, c_two_factor]),
            C("A.8.2", "Privileged access rights", "Privileged access is restricted and managed.", "partly",
              "Admin rights inside VRAS are limited by role, and changes need a second admin when there are two.",
              [c_least_admin, c_second_admin]),
            C("A.8.7", "Protection against malware", "Protection against malware is implemented.", "partly",
              "Windows Defender and macOS Gatekeeper settings are read on machines running agent 0.14.0 or newer. Other products, and Linux, are not seen.",
              [c_cfg_malware]),
            C("A.8.20", "Networks security", "Networks and devices are secured and managed.", "partly",
              "VRAS reads the host firewall and a few network-service settings on each machine. It does not look at network devices.",
              [c_cfg_firewall, c_cfg_services]),
        ],
    },
    "pci_dss": {
        "name": "PCI DSS",
        "version": "v4.0.x numbering",
        "controls": [
            C("1.2", "Network security controls", "Network security controls are configured and maintained.", "partly",
              "VRAS reads whether the host firewall is on for each machine. It does not see network firewalls, rules or segmentation.",
              [c_cfg_firewall]),
            C("2.2", "System components configured securely", "Secure configuration standards are applied and managed.", "partly",
              "VRAS flags operating systems past end of support, keeps a software inventory and reads a short list of hardening settings (its own checks, not your configuration standard or the CIS Benchmarks).",
              [c_supported_os, c_software_inventory, c_cfg_hardening, c_cfg_services]),
            C("5.2", "Malicious software prevented or detected", "Anti-malware is deployed and kept current.", "partly",
              "On Windows VRAS reads Defender protection and definition age; on macOS Gatekeeper. Other products, and Linux, are not seen.",
              [c_cfg_malware]),
            C("6.3.1", "Security vulnerabilities identified and managed", "Vulnerabilities are identified, ranked by risk and managed.", "evidenced",
              "Every finding is ranked by severity (CVSS), likelihood of exploitation (EPSS), public exploits and CISA's exploited list.",
              [c_exploited, c_libraries, c_tracking]),
            C("6.3.2", "Inventory of bespoke and custom software and third-party components", "A list of custom software and third-party components is kept.", "partly",
              "VRAS lists installed software and the libraries in project folders you choose, and exports a CycloneDX SBOM. It does not know which software is in scope for your card-data environment.",
              [c_sbom, c_libraries]),
            C("6.3.3", "Known vulnerabilities fixed by patching", "Critical or high security patches are installed within one month of release.", "partly",
              "VRAS tracks open critical and high findings and their deadlines. Time is counted from when VRAS first saw a finding, not from the vendor's release date, so a patch released earlier may be older than VRAS shows.",
              [c_deadline_policy(PCI_DAYS), c_no_overdue_high, c_fix_speed, c_updates_waiting, c_cfg_updates, c_restart]),
            C("8.4.2", "Multi-factor authentication into the card-data environment", "MFA is required for all access into the cardholder data environment.", "not_covered",
              "VRAS does not see how people sign in to your systems. Answer from your identity provider."),
            C("10.2", "Audit logs capture events", "Audit logs record access and activity for system components.", "partly",
              "VRAS keeps an audit log of actions inside VRAS only.",
              [c_audit_log, c_audit_scope]),
            C("11.3.1", "Internal vulnerability scans", "Internal vulnerability scans run at least every three months and findings are fixed.", "partly",
              "VRAS matches each machine's installed software to known vulnerabilities daily. It does not scan the network or probe services, so ask your assessor whether this satisfies the requirement.",
              [c_reporting, c_no_overdue, c_fix_speed]),
            C("12.5.1", "Inventory of system components in scope", "An inventory of in-scope system components is maintained.", "partly",
              "VRAS keeps a live inventory of enrolled machines. Groups can mark which machines are in scope; VRAS does not decide scope.",
              [c_reporting, c_hardware]),
        ],
    },
    "hipaa": {
        "name": "HIPAA Security Rule",
        "version": "45 CFR 164 Subpart C",
        "controls": [
            C("164.308(a)(1)(ii)(A)", "Risk analysis", "Assess risks to the confidentiality, integrity and availability of electronic health information.", "partly",
              "VRAS covers one input: known technical vulnerabilities on enrolled machines, with severity and exploit likelihood. A risk analysis also needs assets, threats and people.",
              [c_reporting, c_exploited, c_period_review]),
            C("164.308(a)(1)(ii)(B)", "Risk management", "Reduce risks to a reasonable and appropriate level.", "partly",
              "Findings get deadlines, an order to fix them in and a record of time to fix. Decisions on other risks are not recorded.",
              [c_no_overdue, c_fix_speed, c_supported_os, c_tracking]),
            C("164.308(a)(1)(ii)(D)", "Information system activity review", "Regularly review records of activity such as audit logs.", "partly",
              "The audit log of actions in VRAS can be reviewed and exported. Machine and application logs are not collected.",
              [c_audit_log, c_audit_scope]),
            C("164.308(a)(5)(ii)(B)", "Protection from malicious software", "Guard against and detect malicious software.", "partly",
              "On Windows VRAS reads Defender protection and definition age; on macOS Gatekeeper. Other products, and Linux, are not seen.",
              [c_cfg_malware]),
            C("164.308(a)(7)(i)", "Contingency plan", "Plans for backups, disaster recovery and emergency operation of systems holding health information.", "not_covered",
              "VRAS does not see backups or recovery plans. Answer from your backup system and test records."),
            C("164.308(a)(8)", "Evaluation", "Periodically evaluate technical safeguards.", "partly",
              "This pack and the dated remediation report can be produced for any period and saved as evidence of a review.",
              [c_period_review, c_fix_speed]),
            C("164.310(d)(1)", "Device and media controls", "Track hardware and electronic media that hold health information.", "partly",
              "VRAS lists enrolled computers with make, model and serial number. It does not track removable media or disposal.",
              [c_reporting, c_hardware]),
            C("164.312(a)(1)", "Access control", "Limit access to systems holding health information to authorised people.", "partly",
              "VRAS shows roles inside VRAS, and reads whether disk encryption is on for each machine (agent 0.14.0 or newer).",
              [c_roles, c_least_admin, c_two_factor, c_cfg_encryption]),
            C("164.312(b)", "Audit controls", "Record and examine activity in systems that hold health information.", "partly",
              "VRAS logs actions inside VRAS only.",
              [c_audit_log, c_audit_scope]),
        ],
    },
}


def framework_list() -> list[dict]:
    return [{"key": k, "name": v["name"], "version": v["version"], "controls": len(v["controls"])} for k, v in FRAMEWORKS.items()]


# ------------------------------------------------------------------ building a pack


def evaluate(framework: str, facts: dict) -> list[dict]:
    out = []
    for c in FRAMEWORKS[framework]["controls"]:
        checks = []
        for fn in c["checks"]:
            status, sentence = fn(facts)
            checks.append({"status": status, "text": sentence})
        if c["coverage"] == "not_covered":
            result = "not_assessed"
        elif any(x["status"] == ATTENTION for x in checks):
            result = "attention"
        elif facts["machines"]["total"] == 0:
            result = "no_data"
        else:
            result = "ok"
        out.append(
            {"id": c["id"], "title": c["title"], "asks": c["asks"], "coverage": c["coverage"], "note": c["note"], "result": result, "checks": checks}
        )
    return out


def _clean(value):
    """The same data with dates as ISO text, so the fingerprint can be recomputed from the JSON a person downloads."""
    return json.loads(json.dumps(value, default=lambda v: v.isoformat() if hasattr(v, "isoformat") else str(v)))


def fingerprint(body: dict) -> str:
    """SHA-256 of the pack without its own `fingerprint` field: keys sorted, no spaces, UTF-8."""
    raw = json.dumps({k: v for k, v in body.items() if k != "fingerprint"}, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return hashlib.sha256(raw).hexdigest()


async def build_pack(
    conn: AsyncConnection,
    org_id: UUID,
    org_name: str,
    framework: str,
    *,
    days: int = 90,
    group_id: UUID | None = None,
    now: datetime | None = None,
) -> dict:
    if framework not in FRAMEWORKS:
        raise ApiError(404, "FRAMEWORK_NOT_FOUND", "Unknown framework")
    group_name = None
    if group_id is not None:
        await require_group(conn, org_id, group_id)
        group_name = (await conn.execute(text("SELECT name FROM machine_groups WHERE id = :g"), {"g": group_id})).scalar_one()
    facts = await gather(conn, org_id, days, group_id)
    controls = evaluate(framework, facts)
    fw = FRAMEWORKS[framework]
    summary = {
        "controls": len(controls),
        "evidenced": sum(1 for c in controls if c["coverage"] == "evidenced"),
        "partly": sum(1 for c in controls if c["coverage"] == "partly"),
        "not_covered": sum(1 for c in controls if c["coverage"] == "not_covered"),
        "attention": sum(1 for c in controls if c["result"] == "attention"),
        "ok": sum(1 for c in controls if c["result"] == "ok"),
    }
    stamp = (now or datetime.now(UTC)).replace(microsecond=0)
    body = {
        "framework": {"key": framework, "name": fw["name"], "version": fw["version"]},
        "organization": org_name,
        "scope": {"group": group_name, "label": f"group {group_name}" if group_name else "all machines"},
        "period_days": days,
        "generated_at": stamp.isoformat().replace("+00:00", "Z"),
        "summary": summary,
        "controls": controls,
        "facts": facts,
        "disclaimer": DISCLAIMER,
    }
    body = _clean(body)
    body["fingerprint"] = fingerprint(body)
    return body
