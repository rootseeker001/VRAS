"""Configuration checks (Phase 2 item 7): what the agent reports about how each machine is set up, and what to do about it.

The agent (0.14.0 and newer) sends only a check id, a verdict (pass, fail, unknown, na) and one short line of evidence. The
wording lives here so it can be improved without a new agent. Results are kept apart from findings: a setting is not a CVE, so
they never reach Risks, Overview, alerts or Actions. The latest verdict per machine and check is stored (`config_results`),
plus when a check flipped between pass and fail (`config_changes`).

The checks are VRAS's own plain-language checks written from general hardening practice. They are not the CIS Benchmarks and
a clean page is not CIS compliance. Each carries the nearest CIS Controls v8 safeguard as a pointer; those numbers were
written from general knowledge and not checked against the paid or licensed texts, so confirm them before quoting them.
"""

import csv
import io
from collections import Counter, defaultdict
from datetime import datetime
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.errors import ApiError
from app.services.groups import add_group_filter, require_group

STATUSES = ("pass", "fail", "unknown", "na")
SEVERITIES = {"high": 3, "medium": 2, "low": 1}
FLIP_MIN_GAP = "1 hour"  # a check that flaps is recorded at most once an hour
MAX_DETAIL = 200

TOPICS = {
    "remote_access": "Remote access",
    "firewall": "Firewall",
    "encryption": "Disk encryption",
    "updates": "Automatic updates",
    "malware": "Malware protection",
    "accounts": "Accounts",
    "hardening": "System hardening",
    "services": "Network services",
    "time": "Time",
}


def K(cid, os_, topic, severity, title, why, fix, cis=None):
    return {"id": cid, "os": os_, "topic": topic, "severity": severity, "title": title, "why": why, "fix": fix, "cis": cis}


CATALOG: list[dict] = [
    # ---------------------------------------------------------------- Linux
    K("lin.ssh_root_login", "linux", "remote_access", "high", "SSH does not allow direct root login",
      "Attackers guess the root password first. Logging in as a named user and then using sudo leaves a record of who did what.",
      "Set 'PermitRootLogin no' (or prohibit-password) in /etc/ssh/sshd_config or a file in /etc/ssh/sshd_config.d/, then run 'sudo systemctl reload ssh' (or sshd).",
      "CIS Controls v8, safeguard 4.6"),
    K("lin.ssh_password_auth", "linux", "remote_access", "medium", "SSH logins use keys, not passwords",
      "Passwords can be guessed or leaked; a key cannot be guessed over the network. Internet-facing SSH is attacked all day.",
      "Make sure your users have working keys, then set 'PasswordAuthentication no' in sshd_config and reload SSH. Keep a second session open while you test.",
      "CIS Controls v8, safeguard 4.6"),
    K("lin.ssh_empty_passwords", "linux", "remote_access", "high", "SSH refuses accounts with empty passwords",
      "An account with no password would let anyone in.",
      "Set 'PermitEmptyPasswords no' in sshd_config and reload SSH.", "CIS Controls v8, safeguard 5.2"),
    K("lin.firewall", "linux", "firewall", "medium", "A host firewall is active",
      "A firewall on the machine limits what the network can reach even if a service is started by mistake.",
      "Debian/Ubuntu: 'sudo ufw allow OpenSSH && sudo ufw enable'. Red Hat family: 'sudo systemctl enable --now firewalld'. If a cloud firewall protects this machine and you accept that, note it for your auditor.",
      "CIS Controls v8, safeguard 4.4"),
    K("lin.disk_encryption", "linux", "encryption", "medium", "The system disk is encrypted",
      "If the machine or its disk is lost or stolen, encryption keeps the data unreadable.",
      "Encryption (LUKS) is chosen when the system is installed; an existing disk is normally encrypted by reinstalling or migrating. For servers in a data centre or cloud, provider-level disk encryption may be your answer: record it.",
      "CIS Controls v8, safeguard 3.6"),
    K("lin.auto_updates", "linux", "updates", "medium", "Security updates install automatically",
      "Most breaches use flaws that already have a fix. Automatic updates close the gap between release and install.",
      "Debian/Ubuntu: 'sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades'. Red Hat family: 'sudo dnf install dnf-automatic' and enable 'dnf-automatic-install.timer'. Or let VRAS update policies do it and note that for your auditor.",
      "CIS Controls v8, safeguard 7.3"),
    K("lin.mandatory_access", "linux", "hardening", "low", "SELinux or AppArmor is active",
      "These limit what a compromised program can do to the rest of the system.",
      "Red Hat family: 'sudo setenforce 1' and set SELINUX=enforcing in /etc/selinux/config. Ubuntu/Debian: 'sudo apt install apparmor apparmor-utils' and make sure it is enabled at boot.",
      "CIS Controls v8, safeguard 4.1"),
    K("lin.insecure_services", "linux", "services", "high", "No telnet, rsh, rlogin, rexec or tftp service is running",
      "These send passwords and data unprotected over the network and have been replaced by SSH.",
      "Stop and disable them: 'sudo systemctl disable --now <unit>' and remove the package ('sudo apt remove telnetd' or 'sudo dnf remove telnet-server').",
      "CIS Controls v8, safeguard 4.8"),
    K("lin.uid0", "linux", "accounts", "high", "Only root has user id 0",
      "Any other account with id 0 is a hidden second administrator.",
      "Find them with 'awk -F: '$3==0' /etc/passwd'. Remove or renumber any account you do not recognise, and investigate how it got there.",
      "CIS Controls v8, safeguard 5.4"),
    K("lin.empty_passwords", "linux", "accounts", "high", "No account has an empty password",
      "An account without a password can be logged into by anyone who reaches a login prompt.",
      "Lock or set a password: 'sudo passwd -l <user>' or 'sudo passwd <user>'.", "CIS Controls v8, safeguard 5.2"),
    K("lin.time_sync", "linux", "time", "low", "The clock is synchronised with a time server",
      "Correct time makes logs trustworthy and stops certificate and login errors.",
      "'sudo timedatectl set-ntp true', or install chrony ('sudo apt install chrony').", "CIS Controls v8, safeguard 8.4"),
    K("lin.aslr", "linux", "hardening", "low", "Address space randomisation is fully on",
      "ASLR makes memory-corruption attacks harder to aim.",
      "'sudo sysctl -w kernel.randomize_va_space=2' and put 'kernel.randomize_va_space = 2' in /etc/sysctl.d/99-vras.conf.",
      "CIS Controls v8, safeguard 10.5"),
    # ---------------------------------------------------------------- Windows
    K("win.firewall", "windows", "firewall", "high", "Windows Firewall is on for every profile",
      "The firewall blocks unsolicited connections, including those used by worms.",
      "Settings, Windows Security, Firewall & network protection: switch on the Domain, Private and Public profiles. Or in an elevated PowerShell: 'Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True'. A policy from your management tool may need changing instead.",
      "CIS Controls v8, safeguard 4.5"),
    K("win.defender_realtime", "windows", "malware", "high", "Microsoft Defender real-time protection is on",
      "Real-time protection stops known malware as it runs. It reports 'not available' when another antivirus is in charge: then check that product.",
      "Settings, Windows Security, Virus & threat protection, Manage settings: switch on Real-time protection. If it keeps switching off, another product or a policy is controlling it.",
      "CIS Controls v8, safeguard 10.1"),
    K("win.defender_signatures", "windows", "malware", "medium", "Antivirus definitions are less than a week old",
      "Old definitions miss recent malware.",
      "Run Windows Update, or in PowerShell 'Update-MpSignature'. Check the machine can reach Microsoft's update servers.",
      "CIS Controls v8, safeguard 10.2"),
    K("win.bitlocker", "windows", "encryption", "high", "BitLocker protects the system drive",
      "A lost or stolen laptop is otherwise readable by anyone with a boot USB stick.",
      "Settings, Privacy & security, Device encryption (or Control Panel, BitLocker Drive Encryption). Save the recovery key somewhere safe first. Home editions may offer 'device encryption' instead.",
      "CIS Controls v8, safeguard 3.6"),
    K("win.smb1", "windows", "services", "high", "SMBv1 is disabled",
      "SMBv1 is the old file-sharing protocol that WannaCry and NotPetya spread through.",
      "In an elevated PowerShell: 'Set-SmbServerConfiguration -EnableSMB1Protocol $false'. Check that no old device needs it first.",
      "CIS Controls v8, safeguard 4.8"),
    K("win.uac", "windows", "hardening", "medium", "User Account Control is on",
      "UAC makes programs ask before they get administrator rights.",
      "Settings, search 'User Account Control', and move the slider off 'Never notify'. A policy (EnableLUA) may be switching it off.",
      "CIS Controls v8, safeguard 4.1"),
    K("win.rdp_nla", "windows", "remote_access", "high", "Remote Desktop, if on, requires network-level authentication",
      "Without it, an attacker reaches the Windows login screen before proving who they are, which exposes the machine to password guessing and some flaws.",
      "System Properties, Remote: tick 'Allow connections only from computers running Remote Desktop with Network Level Authentication'. Better: keep Remote Desktop off and reach it through a VPN.",
      "CIS Controls v8, safeguard 4.6"),
    K("win.autologon", "windows", "accounts", "medium", "Windows does not sign in automatically at start-up",
      "Automatic sign-in stores a password on the machine and lets anyone who powers it on in.",
      "Run 'netplwiz' and tick 'Users must enter a user name and password', or remove the AutoAdminLogon value under HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon.",
      "CIS Controls v8, safeguard 5.2"),
    K("win.secure_boot", "windows", "hardening", "low", "Secure Boot is on",
      "Secure Boot stops tampered boot software from starting.",
      "Switch it on in the machine's firmware (UEFI) settings. Machines in legacy BIOS mode first need to be converted to UEFI.",
      "CIS Controls v8, safeguard 4.1"),
    K("win.guest_account", "windows", "accounts", "medium", "The built-in Guest account is disabled",
      "A Guest account is an anonymous way in.",
      "In an elevated PowerShell: 'Disable-LocalUser -Name Guest' (the name may differ in other languages).",
      "CIS Controls v8, safeguard 4.7"),
    K("win.auto_update_policy", "windows", "updates", "medium", "No policy switches automatic Windows updates off",
      "Updates that never install leave known flaws open.",
      "Remove the 'Configure Automatic Updates: Disabled' policy (or the NoAutoUpdate value under HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU), or manage updates another way and tell your auditor.",
      "CIS Controls v8, safeguard 7.3"),
    # ---------------------------------------------------------------- macOS
    K("mac.filevault", "macos", "encryption", "high", "FileVault disk encryption is on",
      "A lost or stolen Mac is otherwise readable once the disk is removed or the machine is put in recovery mode.",
      "System Settings, Privacy & Security, FileVault: Turn On. Keep the recovery key safe, or escrow it with your management tool.",
      "CIS Controls v8, safeguard 3.6"),
    K("mac.firewall", "macos", "firewall", "medium", "The macOS firewall is on",
      "The firewall blocks unsolicited incoming connections.",
      "System Settings, Network, Firewall: turn it on.", "CIS Controls v8, safeguard 4.5"),
    K("mac.gatekeeper", "macos", "malware", "high", "Gatekeeper is on",
      "Gatekeeper stops unsigned or unnotarised software from being opened by accident.",
      "'sudo spctl --master-enable', or System Settings, Privacy & Security, Allow applications from: App Store and identified developers.",
      "CIS Controls v8, safeguard 10.1"),
    K("mac.sip", "macos", "hardening", "high", "System Integrity Protection is on",
      "SIP protects core system files even from administrators and malware that gained root.",
      "Restart into Recovery (hold the power button on Apple silicon, Command-R on Intel), open Terminal and run 'csrutil enable', then restart.",
      "CIS Controls v8, safeguard 4.1"),
    K("mac.remote_login", "macos", "remote_access", "low", "Remote Login (SSH) is off unless needed",
      "A needless SSH server is a needless target.",
      "System Settings, General, Sharing: switch Remote Login off, or limit it to the users who need it and use keys.",
      "CIS Controls v8, safeguard 4.8"),
    K("mac.auto_updates", "macos", "updates", "medium", "Automatic update checks and downloads are on",
      "Updates that are never downloaded are never installed.",
      "System Settings, General, Software Update, Automatic updates (the info button): switch on checking and downloading, and install security responses.",
      "CIS Controls v8, safeguard 7.3"),
    K("mac.guest_account", "macos", "accounts", "medium", "The Guest account is off",
      "A Guest login is an anonymous way in.",
      "System Settings, Users & Groups, Guest User: switch off 'Allow guests to log in to this computer'.",
      "CIS Controls v8, safeguard 4.7"),
]

BY_ID = {c["id"]: c for c in CATALOG}
OS_PREFIX = {"linux": "lin.", "windows": "win.", "macos": "mac."}
CIS_NOTE = (
    "These are VRAS's own plain-language checks, not the CIS Benchmarks: a clean page is not CIS compliance. The CIS Controls "
    "reference is the nearest safeguard, written from general knowledge and not checked against the published text."
)


def public(c: dict) -> dict:
    return {**c, "topic_label": TOPICS[c["topic"]]}


# ------------------------------------------------------------------ storing what an agent reported


def _tidy(detail: object) -> str:
    return "".join(ch for ch in str(detail or "") if ch.isprintable()).strip()[:MAX_DETAIL]


async def save(conn: AsyncConnection, agent_id: UUID, os_type: str, checks) -> int:
    """Replace this machine's results with what it just reported. Unknown ids (a newer agent) and ids for another OS are ignored.

    Returns how many results were stored. A flip between pass and fail is recorded in config_changes (at most once an hour
    for the same check on the same machine, so a check that flaps cannot fill the database)."""
    prefix = OS_PREFIX.get(os_type, "")
    fresh: dict[str, tuple[str, str]] = {}
    for c in checks:
        if c.id in BY_ID and prefix and c.id.startswith(prefix) and c.status in STATUSES:
            fresh[c.id] = (c.status, _tidy(c.detail))
    old = {r.check_id: r.status for r in await conn.execute(text("SELECT check_id, status FROM config_results WHERE agent_id = :a"), {"a": agent_id})}
    flips = [
        {"c": cid, "f": old[cid], "t": status}
        for cid, (status, _) in fresh.items()
        if cid in old and old[cid] in ("pass", "fail") and status in ("pass", "fail") and old[cid] != status
    ]
    for flip in flips:
        await conn.execute(
            text(
                f"""INSERT INTO config_changes (agent_id, check_id, from_status, to_status)
                    SELECT :a, :c, :f, :t WHERE NOT EXISTS (
                      SELECT 1 FROM config_changes WHERE agent_id = :a AND check_id = :c
                        AND changed_at > now() - interval '{FLIP_MIN_GAP}')"""
            ),
            {"a": agent_id, **flip},
        )
    await conn.execute(text("DELETE FROM config_results WHERE agent_id = :a"), {"a": agent_id})
    for cid, (status, detail) in fresh.items():
        await conn.execute(
            text("INSERT INTO config_results (agent_id, check_id, status, detail) VALUES (:a, :c, :s, :d)"),
            {"a": agent_id, "c": cid, "s": status, "d": detail},
        )
    return len(fresh)


async def prune(conn: AsyncConnection, keep_days: int) -> int:
    if keep_days <= 0:
        return 0
    res = await conn.execute(text("DELETE FROM config_changes WHERE changed_at < now() - make_interval(days => :d)"), {"d": keep_days})
    return res.rowcount or 0


# ------------------------------------------------------------------ reading


def _machine_filter(org_id: UUID, group_id: UUID | None, os_type: str | None = None, agent_id: UUID | None = None) -> tuple[str, dict]:
    where, params = ["a.org_id = :o", "a.is_active"], {"o": org_id}
    add_group_filter(where, params, "a.id", group_id)
    if os_type:
        where.append("a.os_type = :os")
        params["os"] = os_type
    if agent_id:
        where.append("a.id = :ag")
        params["ag"] = agent_id
    return " AND ".join(where), params


async def overview(conn: AsyncConnection, org_id: UUID, group_id: UUID | None = None, os_type: str | None = None) -> dict:
    if group_id is not None:
        await require_group(conn, org_id, group_id)
    w, params = _machine_filter(org_id, group_id, os_type)
    machines = (
        await conn.execute(text(f"SELECT a.id, COALESCE(a.display_name, a.hostname) AS name, a.os_type FROM agents a WHERE {w} ORDER BY lower(COALESCE(a.display_name, a.hostname)), a.id"), params)
    ).all()
    rows = (
        await conn.execute(
            text(f"SELECT r.agent_id, r.check_id, r.status, r.checked_at FROM config_results r JOIN agents a ON a.id = r.agent_id WHERE {w}"),
            params,
        )
    ).all()
    per_check: dict[str, Counter] = defaultdict(Counter)
    per_machine: dict = defaultdict(Counter)
    worst: dict = {}
    checked: dict = {}
    for r in rows:
        per_check[r.check_id][r.status] += 1
        per_machine[r.agent_id][r.status] += 1
        checked[r.agent_id] = max(checked.get(r.agent_id, r.checked_at), r.checked_at)
        if r.status == "fail":
            worst[r.agent_id] = max(worst.get(r.agent_id, 0), SEVERITIES[BY_ID[r.check_id]["severity"]])
    checks = []
    for c in CATALOG:
        n = per_check.get(c["id"])
        if not n:
            continue
        checks.append(
            {"id": c["id"], "os": c["os"], "topic": c["topic"], "topic_label": TOPICS[c["topic"]], "severity": c["severity"], "title": c["title"],
             "passed": n["pass"], "failed": n["fail"], "unknown": n["unknown"], "na": n["na"]}
        )
    checks.sort(key=lambda c: (-c["failed"] * SEVERITIES[c["severity"]], -SEVERITIES[c["severity"]], c["id"]))
    names = {v: k for k, v in SEVERITIES.items()}
    machine_rows = [
        {
            "agent_id": m.id, "hostname": m.name, "os_type": m.os_type,
            "reporting": m.id in per_machine, "passed": per_machine[m.id]["pass"], "failed": per_machine[m.id]["fail"],
            "unknown": per_machine[m.id]["unknown"], "worst_severity": names.get(worst.get(m.id, 0)), "checked_at": checked.get(m.id),
        }
        for m in machines
    ]
    machine_rows.sort(key=lambda m: (not m["reporting"], -SEVERITIES.get(m["worst_severity"] or "", 0), -m["failed"], m["hostname"].lower()))
    return {
        "summary": {
            "machines": len(machines),
            "reporting": sum(1 for m in machine_rows if m["reporting"]),
            "failed_checks": sum(m["failed"] for m in machine_rows),
            "machines_with_failures": sum(1 for m in machine_rows if m["failed"]),
            "high_failures": sum(c["failed"] for c in checks if c["severity"] == "high"),
            "last_checked_at": max(checked.values()) if checked else None,
        },
        "checks": checks,
        "machines": machine_rows,
        "note": CIS_NOTE,
    }


async def check_detail(conn: AsyncConnection, org_id: UUID, check_id: str, group_id: UUID | None = None) -> dict:
    c = BY_ID.get(check_id)
    if c is None:
        raise ApiError(404, "CHECK_NOT_FOUND", "Unknown configuration check")
    if group_id is not None:
        await require_group(conn, org_id, group_id)
    w, params = _machine_filter(org_id, group_id)
    params["c"] = check_id
    rows = (
        await conn.execute(
            text(
                f"""SELECT a.id AS agent_id, COALESCE(a.display_name, a.hostname) AS hostname, a.os_type, r.status, r.detail, r.checked_at
                    FROM config_results r JOIN agents a ON a.id = r.agent_id WHERE {w} AND r.check_id = :c
                    ORDER BY CASE r.status WHEN 'fail' THEN 0 WHEN 'unknown' THEN 1 WHEN 'pass' THEN 2 ELSE 3 END, lower(COALESCE(a.display_name, a.hostname))"""
            ),
            params,
        )
    ).all()
    return {"check": public(c), "machines": [dict(r._mapping) for r in rows], "note": CIS_NOTE}


async def machine_detail(conn: AsyncConnection, org_id: UUID, agent_id: UUID) -> dict:
    w, params = _machine_filter(org_id, None, None, agent_id)
    m = (await conn.execute(text(f"SELECT a.id, COALESCE(a.display_name, a.hostname) AS hostname, a.os_type FROM agents a WHERE {w}"), params)).first()
    if m is None:
        raise ApiError(404, "AGENT_NOT_FOUND", "Machine not found")
    rows = (await conn.execute(text("SELECT check_id, status, detail, checked_at FROM config_results WHERE agent_id = :a"), {"a": agent_id})).all()
    results = []
    for r in rows:
        c = BY_ID.get(r.check_id)
        if c:
            results.append({**public(c), "status": r.status, "detail": r.detail, "checked_at": r.checked_at})
    order = {"fail": 0, "unknown": 1, "pass": 2, "na": 3}
    results.sort(key=lambda x: (order[x["status"]], -SEVERITIES[x["severity"]], x["id"]))
    changes = (
        await conn.execute(
            text("SELECT check_id, from_status, to_status, changed_at FROM config_changes WHERE agent_id = :a AND changed_at > now() - interval '90 days' ORDER BY changed_at DESC LIMIT 50"),
            {"a": agent_id},
        )
    ).all()
    return {
        "agent_id": m.id, "hostname": m.hostname, "os_type": m.os_type, "results": results,
        "changes": [{"check_id": c.check_id, "title": BY_ID[c.check_id]["title"], "from_status": c.from_status, "to_status": c.to_status, "changed_at": c.changed_at} for c in changes if c.check_id in BY_ID],
        "note": CIS_NOTE,
    }


async def facts(conn: AsyncConnection, org_id: UUID, group_id: UUID | None = None) -> dict:
    """What the compliance and insurer packs need: per topic, how many machines were checked and how many fail.

    A machine counts as checked for a topic when at least one of its checks in that topic gave pass or fail (unknown and
    n/a say nothing). Machines that have not reported configuration checks (agents before 0.14.0) are counted in `machines`
    only, so a pack can say 'no data' instead of 'passed'."""
    w, params = _machine_filter(org_id, group_id)
    total = (await conn.execute(text(f"SELECT count(*) FROM agents a WHERE {w}"), params)).scalar_one()
    rows = (
        await conn.execute(
            text(f"SELECT r.agent_id, r.check_id, r.status FROM config_results r JOIN agents a ON a.id = r.agent_id WHERE {w}"), params
        )
    ).all()
    checked: dict[str, set] = defaultdict(set)
    failing: dict[str, set] = defaultdict(set)
    titles: dict[str, Counter] = defaultdict(Counter)
    reporting = set()
    for r in rows:
        c = BY_ID.get(r.check_id)
        if c is None:
            continue
        reporting.add(r.agent_id)
        if r.status in ("pass", "fail"):
            checked[c["topic"]].add(r.agent_id)
        if r.status == "fail":
            failing[c["topic"]].add(r.agent_id)
            titles[c["topic"]][c["title"]] += 1
    by_topic = {
        t: {"checked": len(checked[t]), "failing": len(failing[t]), "failed_titles": [x for x, _ in titles[t].most_common(3)]}
        for t in TOPICS
    }
    return {"machines": total, "reporting": len(reporting), "by_topic": by_topic}


def _cell(v: object) -> str:
    s = str(v if v is not None else "")
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


async def export_csv(conn: AsyncConnection, org_id: UUID, group_id: UUID | None = None, os_type: str | None = None) -> bytes:
    if group_id is not None:
        await require_group(conn, org_id, group_id)
    w, params = _machine_filter(org_id, group_id, os_type)
    rows = (
        await conn.execute(
            text(
                f"""SELECT COALESCE(a.display_name, a.hostname) AS hostname, a.os_type, r.check_id, r.status, r.detail, r.checked_at
                    FROM config_results r JOIN agents a ON a.id = r.agent_id WHERE {w}
                    ORDER BY lower(COALESCE(a.display_name, a.hostname)), r.check_id LIMIT 50000"""
            ),
            params,
        )
    ).all()
    out = io.StringIO(newline="")
    wr = csv.writer(out)
    wr.writerow(["machine", "os", "check", "title", "topic", "severity", "result", "evidence", "checked_at", "how_to_fix"])
    for r in rows:
        c = BY_ID.get(r.check_id)
        if not c:
            continue
        checked = r.checked_at.isoformat() if isinstance(r.checked_at, datetime) else r.checked_at
        wr.writerow([_cell(v) for v in (r.hostname, r.os_type, r.check_id, c["title"], TOPICS[c["topic"]], c["severity"], r.status, r.detail, checked, c["fix"] if r.status == "fail" else "")])
    return ("﻿" + out.getvalue()).encode("utf-8")
