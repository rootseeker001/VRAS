"""Mac configuration checks (read-only): FileVault, firewall, Gatekeeper, System Integrity Protection, Remote Login, updates.

Runs as root from the LaunchDaemon. Written from Apple's documented tools and tested with captured sample output;
it needs a real Mac to prove end to end.
"""
from __future__ import annotations

from agent.shared.hardening import Check, Env, Result, bad, ok, run_checks, unknown

FIREWALL = "/usr/libexec/ApplicationFirewall/socketfilterfw"


def filevault(env: Env) -> Result:
    out = env.cmd("/usr/bin/fdesetup", "status")
    if out is None:
        return unknown("FileVault status could not be read.")
    low = out.lower()
    if "filevault is on" in low:
        return ok("FileVault is on")
    if "filevault is off" in low:
        return bad("FileVault is off")
    return unknown("FileVault status was not understood.")


def firewall(env: Env) -> Result:
    out = env.cmd(FIREWALL, "--getglobalstate")
    if out is None:
        return unknown("The firewall state could not be read.")
    low = out.lower()
    if "state = 0" in low or "disabled" in low:
        return bad("The macOS firewall is off")
    if "state = 1" in low or "state = 2" in low or "enabled" in low:
        return ok("The macOS firewall is on")
    return unknown("The firewall state was not understood.")


def gatekeeper(env: Env) -> Result:
    out = env.cmd("/usr/sbin/spctl", "--status", ok_codes=(0, 1))
    if out is None:
        return unknown("Gatekeeper status could not be read.")
    low = out.lower()
    if "assessments enabled" in low:
        return ok("Gatekeeper is on")
    if "assessments disabled" in low:
        return bad("Gatekeeper is off")
    return unknown("Gatekeeper status was not understood.")


def sip(env: Env) -> Result:
    out = env.cmd("/usr/bin/csrutil", "status")
    if out is None:
        return unknown("System Integrity Protection status could not be read.")
    low = out.lower()
    if "enabled" in low and "disabled" not in low:
        return ok("System Integrity Protection is on")
    if "disabled" in low:
        return bad("System Integrity Protection is off")
    return unknown("System Integrity Protection status was not understood.")


def remote_login(env: Env) -> Result:
    out = env.cmd("/usr/sbin/systemsetup", "-getremotelogin")
    if out is None:
        return unknown("The Remote Login setting could not be read.")
    low = out.lower()
    if "remote login: off" in low:
        return ok("Remote Login (SSH) is off")
    if "remote login: on" in low:
        return bad("Remote Login (SSH) is on")
    return unknown("The Remote Login setting could not be read (it may need Full Disk Access).")


def _default(env: Env, domain: str, key: str) -> str | None:
    out = env.cmd("/usr/bin/defaults", "read", domain, key)
    return out.strip() if out is not None else None


def auto_updates(env: Env) -> Result:
    domain = "/Library/Preferences/com.apple.SoftwareUpdate"
    check, download = _default(env, domain, "AutomaticCheckEnabled"), _default(env, domain, "AutomaticDownload")
    if "0" in (check, download):
        return bad("Automatic update checking or downloading is switched off")
    if check == "1" and download == "1":
        return ok("Automatic update checks and downloads are on")
    return unknown("The automatic update settings are not set explicitly, so their state could not be read.")


def guest_account(env: Env) -> Result:
    v = _default(env, "/Library/Preferences/com.apple.loginwindow", "GuestEnabled")
    if v == "0":
        return ok("The Guest account is off")
    if v == "1":
        return bad("The Guest account is on")
    return unknown("The Guest account setting is not set explicitly, so its state could not be read.")


CHECKS: list[Check] = [
    ("mac.filevault", filevault),
    ("mac.firewall", firewall),
    ("mac.gatekeeper", gatekeeper),
    ("mac.sip", sip),
    ("mac.remote_login", remote_login),
    ("mac.auto_updates", auto_updates),
    ("mac.guest_account", guest_account),
]


def collect(env: Env | None = None) -> list[dict]:
    return run_checks(CHECKS, env or Env())
