"""Windows configuration checks (read-only): firewall, Defender, BitLocker, SMBv1, UAC, Remote Desktop and a few more.

One PowerShell call reads every value (built-in cmdlets and the registry); the verdicts are worked out here in Python so
they can be tested with captured output. Written from Microsoft's documented interfaces: it needs a real PC to prove end to end.
"""
from __future__ import annotations

import json
import logging

from agent.shared.hardening import Check, Env, Result, bad, ok, run_checks, unknown

log = logging.getLogger(__name__)

SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
function Reg($path, $name) { try { (Get-ItemProperty -Path $path -Name $name -ErrorAction Stop).$name } catch { $null } }
$fw  = @(Get-NetFirewallProfile | ForEach-Object { [pscustomobject]@{ name = [string]$_.Name; enabled = [string]$_.Enabled } })
$mp  = Get-MpComputerStatus
$bl  = Get-BitLockerVolume -MountPoint $env:SystemDrive
$smb = Get-SmbServerConfiguration
$sb  = $null; try { $sb = Confirm-SecureBootUEFI } catch { $sb = $null }
$guest = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Select-Object -First 1
[pscustomobject]@{
  firewall    = $fw
  defender    = if ($mp) { [pscustomobject]@{ service = [bool]$mp.AMServiceEnabled; realtime = [bool]$mp.RealTimeProtectionEnabled; sig_age = $mp.AntivirusSignatureAge } } else { $null }
  bitlocker   = if ($bl) { [string]$bl.ProtectionStatus } else { $null }
  smb1        = if ($smb) { [bool]$smb.EnableSMB1Protocol } else { $null }
  secure_boot = $sb
  guest       = if ($guest) { [bool]$guest.Enabled } else { $null }
  uac         = Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
  rdp_deny    = Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
  rdp_nla     = Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
  autologon   = Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AutoAdminLogon'
  no_auto_upd = Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate'
} | ConvertTo-Json -Compress -Depth 4
"""


def read_facts(env: Env) -> dict | None:
    out = env.cmd("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", SCRIPT, timeout=90)
    try:
        data = json.loads(out or "")
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _truthy(v) -> bool | None:
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return bool(v)
    if isinstance(v, str):
        s = v.strip().lower()
        if s in ("true", "1", "on", "yes"):
            return True
        if s in ("false", "0", "off", "no"):
            return False
    return None


def _int(v) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def firewall(f: dict) -> Result:
    profiles = f.get("firewall")
    if isinstance(profiles, dict):
        profiles = [profiles]
    if not isinstance(profiles, list) or not profiles:
        return unknown("The firewall profiles could not be read.")
    off = [str(p.get("name")) for p in profiles if isinstance(p, dict) and _truthy(p.get("enabled")) is False]
    unread = [p for p in profiles if not isinstance(p, dict) or _truthy(p.get("enabled")) is None]
    if off:
        return bad("Windows Firewall is off for: " + ", ".join(off))
    if unread:
        return unknown("Some firewall profiles could not be read.")
    return ok("Windows Firewall is on for every profile")


def defender_realtime(f: dict) -> Result:
    d = f.get("defender")
    if not isinstance(d, dict):
        return unknown("Microsoft Defender status is not available (another antivirus may be in charge).")
    if _truthy(d.get("service")) and _truthy(d.get("realtime")):
        return ok("Microsoft Defender real-time protection is on")
    return bad("Microsoft Defender real-time protection is off")


def defender_signatures(f: dict) -> Result:
    d = f.get("defender")
    age = _int(d.get("sig_age")) if isinstance(d, dict) else None
    if age is None:
        return unknown("The age of the antivirus definitions is not available.")
    return ok(f"Definitions are {age} days old") if age <= 7 else bad(f"Definitions are {age} days old")


def bitlocker(f: dict) -> Result:
    v = f.get("bitlocker")
    if v is None:
        return unknown("BitLocker status could not be read (not available on this edition, or not run as administrator).")
    state = str(v).strip().lower()
    return ok("BitLocker protects the system drive") if state in ("on", "1") else bad("BitLocker is not protecting the system drive")


def smb1(f: dict) -> Result:
    v = _truthy(f.get("smb1"))
    if v is None:
        return unknown("The SMBv1 setting could not be read.")
    return bad("SMBv1 is enabled") if v else ok("SMBv1 is disabled")


def uac(f: dict) -> Result:
    v = _int(f.get("uac"))
    if v is None:
        return unknown("The User Account Control setting could not be read.")
    return ok("User Account Control is on") if v == 1 else bad("User Account Control is off")


def rdp_nla(f: dict) -> Result:
    deny = _int(f.get("rdp_deny"))
    if deny is None:
        return unknown("The Remote Desktop setting could not be read.")
    if deny == 1:
        return ok("Remote Desktop is off")
    nla = _int(f.get("rdp_nla"))
    if nla is None:
        return unknown("Remote Desktop is on but the network-level authentication setting could not be read.")
    return ok("Remote Desktop requires network-level authentication") if nla == 1 else bad("Remote Desktop is on without network-level authentication")


def autologon(f: dict) -> Result:
    v = f.get("autologon")
    if v is None:
        return ok("Automatic sign-in is not set")
    return bad("Windows signs in automatically at start-up") if str(v).strip() == "1" else ok("Automatic sign-in is off")


def secure_boot(f: dict) -> Result:
    v = _truthy(f.get("secure_boot"))
    if v is None:
        return unknown("Secure Boot status is not available (legacy BIOS, or not run as administrator).")
    return ok("Secure Boot is on") if v else bad("Secure Boot is off")


def guest_account(f: dict) -> Result:
    v = _truthy(f.get("guest"))
    if v is None:
        return unknown("The Guest account could not be read.")
    return bad("The Guest account is enabled") if v else ok("The Guest account is disabled")


def auto_update_policy(f: dict) -> Result:
    v = _int(f.get("no_auto_upd"))
    return bad("A policy switches automatic updates off") if v == 1 else ok("No policy switches automatic updates off")


FACT_CHECKS = [
    ("win.firewall", firewall),
    ("win.defender_realtime", defender_realtime),
    ("win.defender_signatures", defender_signatures),
    ("win.bitlocker", bitlocker),
    ("win.smb1", smb1),
    ("win.uac", uac),
    ("win.rdp_nla", rdp_nla),
    ("win.autologon", autologon),
    ("win.secure_boot", secure_boot),
    ("win.guest_account", guest_account),
    ("win.auto_update_policy", auto_update_policy),
]


def collect(env: Env | None = None) -> list[dict]:
    env = env or Env()
    facts = read_facts(env)
    if facts is None:
        log.warning("The Windows configuration query returned nothing usable; reporting every check as unknown")
        facts = {}
    checks: list[Check] = [(cid, (lambda _e, fn=fn: fn(facts))) for cid, fn in FACT_CHECKS]
    return run_checks(checks, env)
