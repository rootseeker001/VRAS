"""Linux configuration checks (read-only): SSH, firewall, disk encryption, automatic updates and a few basics.

Runs as root when the agent runs from its timer, which lets it read /etc/shadow and ask sshd for its effective settings; as an ordinary
user the checks that need root report 'unknown' rather than guessing.
"""
from __future__ import annotations

import json
import re

from agent.shared.hardening import Check, Env, Result, bad, na, ok, run_checks, unknown

SSHD_CONFIG = "/etc/ssh/sshd_config"
SAFE_ROOT_LOGIN = {"no", "prohibit-password", "without-password", "forced-commands-only"}


# ------------------------------------------------------------------ SSH


def parse_sshd_t(output: str | None) -> dict[str, str]:
    """`sshd -T` prints one lower-case 'keyword value' per line; this is the effective configuration."""
    out: dict[str, str] = {}
    for line in (output or "").splitlines():
        key, _, value = line.strip().partition(" ")
        if key and key.lower() not in out:
            out[key.lower()] = value.strip().lower()
    return out


def parse_sshd_files(env: Env, path: str = SSHD_CONFIG, depth: int = 0) -> dict[str, str] | None:
    """The first value of each keyword wins (that is how sshd reads its files). Stops at the first Match block. None = no file."""
    text = env.read(path)
    if text is None:
        return None
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        key, _, value = re.sub(r"^(\S+?)\s*=\s*", r"\1 ", line).partition(" ")
        key, value = key.lower(), value.strip()
        if key == "match":
            break
        if key == "include" and depth < 3:
            for pattern in value.split():
                directory, _, name = pattern.rpartition("/")
                for inc in env.glob(directory or "/etc/ssh", name):
                    for k, v in (parse_sshd_files(env, "/" + inc, depth + 1) or {}).items():
                        out.setdefault(k, v)
            continue
        out.setdefault(key, value.strip().lower())
    return out


def sshd_settings(env: Env) -> dict[str, str] | None:
    """Effective SSH server settings, or None when there is no SSH server on this machine. Cached per run."""
    cached = getattr(env, "_sshd", False)
    if cached is not False:
        return cached
    live = parse_sshd_t(env.cmd("sshd", "-T"))
    result: dict[str, str] | None
    if live:
        result = live
    else:
        files = parse_sshd_files(env)
        result = files if files is not None else None
    env._sshd = result  # type: ignore[attr-defined]
    return result


def ssh_root_login(env: Env) -> Result:
    s = sshd_settings(env)
    if s is None:
        return na("No SSH server is installed.")
    value = s.get("permitrootlogin", "prohibit-password")  # the default of current OpenSSH
    return ok(f"PermitRootLogin {value}") if value in SAFE_ROOT_LOGIN else bad(f"PermitRootLogin {value}")


def ssh_password_auth(env: Env) -> Result:
    s = sshd_settings(env)
    if s is None:
        return na("No SSH server is installed.")
    value = s.get("passwordauthentication", "yes")
    return ok("PasswordAuthentication no") if value == "no" else bad(f"PasswordAuthentication {value}")


def ssh_empty_passwords(env: Env) -> Result:
    s = sshd_settings(env)
    if s is None:
        return na("No SSH server is installed.")
    value = s.get("permitemptypasswords", "no")
    return ok("PermitEmptyPasswords no") if value == "no" else bad(f"PermitEmptyPasswords {value}")


# ------------------------------------------------------------------ firewall


def firewall(env: Env) -> Result:
    probes = 0
    ufw = env.read("/etc/ufw/ufw.conf")
    if ufw is not None:
        probes += 1
        if any(line.strip().lower() == "enabled=yes" for line in ufw.splitlines()):
            return ok("ufw is enabled")
    out = env.cmd("systemctl", "is-active", "firewalld", ok_codes=(0, 3, 4))  # 4: no such unit
    if out is not None:
        probes += 1
        if out.strip() == "active":
            return ok("firewalld is running")
    nft = env.cmd("nft", "list", "ruleset")
    if nft is not None:
        probes += 1
        if "hook input" in nft and ("policy drop" in nft or "drop" in nft or "reject" in nft):
            return ok("nftables has input rules")
    ipt = env.cmd("iptables", "-S")
    if ipt is not None:
        probes += 1
        lines = ipt.splitlines()
        if any(line.startswith("-P INPUT") and ("DROP" in line or "REJECT" in line) for line in lines) or any(
            line.startswith("-A INPUT") and ("-j DROP" in line or "-j REJECT" in line) for line in lines
        ):
            return ok("iptables restricts incoming traffic")
    if not probes:
        return unknown("No firewall tool could be read.")
    return bad("No active host firewall found (ufw, firewalld, nftables or iptables).")


# ------------------------------------------------------------------ disk encryption


def _walk(nodes: list, under_crypt: bool = False) -> bool | None:
    for node in nodes:
        if not isinstance(node, dict):
            continue
        crypt = under_crypt or node.get("type") == "crypt"
        mounts = node.get("mountpoints") or [node.get("mountpoint")]
        if "/" in [m for m in mounts if m]:
            return crypt
        found = _walk(node.get("children") or [], crypt)
        if found is not None:
            return found
    return None


def disk_encryption(env: Env) -> Result:
    out = env.cmd("lsblk", "-J", "-o", "NAME,TYPE,MOUNTPOINT,MOUNTPOINTS")
    if out is None:
        out = env.cmd("lsblk", "-J", "-o", "NAME,TYPE,MOUNTPOINT")
    if out is None:
        return unknown("lsblk is not available.")
    try:
        found = _walk(json.loads(out).get("blockdevices") or [])
    except (ValueError, AttributeError):
        return unknown("The disk layout could not be read.")
    if found is None:
        return unknown("The disk holding the system could not be identified (a container or unusual layout).")
    return ok("The system disk sits on an encrypted (LUKS) volume.") if found else bad("The system disk is not encrypted.")


# ------------------------------------------------------------------ updates


def auto_updates(env: Env) -> Result:
    if env.exists("/usr/bin/apt-get"):
        conf = "".join(env.read(p) or "" for p in ["/etc/apt/apt.conf.d/20auto-upgrades", *env.glob("/etc/apt/apt.conf.d", "52*unattended*")])
        on = re.search(r'Unattended-Upgrade\s+"1"', conf) is not None
        if on and env.exists("/usr/bin/unattended-upgrade"):
            return ok("unattended-upgrades is installed and switched on")
        return bad("unattended-upgrades is not switched on")
    if env.exists("/usr/bin/dnf") or env.exists("/usr/bin/yum"):
        for unit in ("dnf-automatic-install.timer", "dnf5-automatic.timer", "dnf-automatic.timer"):
            state = env.cmd("systemctl", "is-enabled", unit, ok_codes=(0, 1, 4))
            if state and state.strip() == "enabled":
                conf = env.read("/etc/dnf/automatic.conf") or ""
                applies = unit.endswith("install.timer") or any(
                    line.replace(" ", "").lower() == "apply_updates=yes" for line in conf.splitlines()
                )
                return ok(f"{unit} is enabled") if applies else bad(f"{unit} is enabled but only downloads updates")
        return bad("No automatic update timer (dnf-automatic) is enabled")
    return unknown("The package manager is not one VRAS checks.")


# ------------------------------------------------------------------ system


def mandatory_access(env: Env) -> Result:
    se = env.read("/sys/fs/selinux/enforce")
    if se is not None and se.strip() == "1":
        return ok("SELinux is enforcing")
    aa = env.read("/sys/module/apparmor/parameters/enabled")
    if aa is not None and aa.strip().upper().startswith("Y"):
        return ok("AppArmor is enabled")
    if se is None and aa is None:
        return unknown("Neither SELinux nor AppArmor could be read.")
    return bad("SELinux is not enforcing and AppArmor is not enabled")


RISKY = ("telnet", "rsh", "rlogin", "rexec", "tftp", "talk")


def insecure_services(env: Env) -> Result:
    out = env.cmd("systemctl", "list-units", "--type=socket,service", "--state=active", "--no-legend", "--plain", "--no-pager")
    if out is None:
        return unknown("systemctl is not available.")
    found = sorted(
        {
            unit
            for line in out.splitlines()
            if line.split()
            for unit in [line.split()[0]]
            if any(unit.lower().startswith(name) for name in RISKY)
        }
    )
    return bad("Running: " + ", ".join(found[:5])) if found else ok("No telnet, rsh, rlogin, rexec or tftp service is running")


def uid0(env: Env) -> Result:
    passwd = env.read("/etc/passwd")
    if passwd is None:
        return unknown("/etc/passwd could not be read.")
    extra = [f[0] for f in (line.split(":") for line in passwd.splitlines()) if len(f) > 3 and f[2] == "0" and f[0] != "root"]
    return bad("Other accounts with root rights: " + ", ".join(extra[:5])) if extra else ok("Only root has user id 0")


def empty_passwords(env: Env) -> Result:
    shadow = env.read("/etc/shadow")
    if shadow is None:
        return unknown("/etc/shadow could not be read (needs root).")
    names = [f[0] for f in (line.split(":") for line in shadow.splitlines()) if len(f) > 1 and f[1] == ""]
    return bad("Accounts with an empty password: " + ", ".join(names[:5])) if names else ok("No account has an empty password")


def time_sync(env: Env) -> Result:
    out = env.cmd("timedatectl", "show", "-p", "NTPSynchronized", "--value")
    if out is None:
        return unknown("timedatectl is not available.")
    return ok("The clock is synchronised") if out.strip() == "yes" else bad("The clock is not synchronised with a time server")


def aslr(env: Env) -> Result:
    v = env.read("/proc/sys/kernel/randomize_va_space")
    if v is None:
        return unknown("The setting could not be read.")
    return ok("Address space randomisation is fully on") if v.strip() == "2" else bad(f"randomize_va_space is {v.strip()}")


CHECKS: list[Check] = [
    ("lin.ssh_root_login", ssh_root_login),
    ("lin.ssh_password_auth", ssh_password_auth),
    ("lin.ssh_empty_passwords", ssh_empty_passwords),
    ("lin.firewall", firewall),
    ("lin.disk_encryption", disk_encryption),
    ("lin.auto_updates", auto_updates),
    ("lin.mandatory_access", mandatory_access),
    ("lin.insecure_services", insecure_services),
    ("lin.uid0", uid0),
    ("lin.empty_passwords", empty_passwords),
    ("lin.time_sync", time_sync),
    ("lin.aslr", aslr),
]


def collect(env: Env | None = None) -> list[dict]:
    return run_checks(CHECKS, env or Env())
