"""Guided remediation: plain-language "what to do, what could break, how to check it worked" for one Actions card.

Built only from our own rules (no AI service, nothing sent anywhere, nothing stored). Three things decide the text:
  * how the package is installed (apt, dnf, pip, npm, Homebrew, Windows program): that fixes the way to check and roll back;
  * the family the package belongs to (kernel, C library, OpenSSL, SSH, web server, database, browser ...): that fixes what
    can break and what must be restarted. A package that is in no family gets a careful generic answer, never a guess;
  * the facts of the action itself (CISA deadline, how many machines, whether a fix exists).
Every command shown is built only from names and versions that pass the same strict patterns as remediation.fix_command, so
nothing from an untrusted package name is ever pasted into a shell line.
"""

import re
from dataclasses import dataclass, field

from app.services.remediation import _SAFE_BREW, _SAFE_NAME, _SAFE_NPM, _SAFE_WIN_NAME, DRIVER_PATTERN

_DEB_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+.:_~-]{0,79}$")  # epochs (1:2.3) and tildes are legal in dpkg versions

RESTART_LABELS = {
    "none": "No restart expected.",
    "app": "Close and reopen the program afterwards.",
    "service": "Restart the services that use it (or the whole machine).",
    "reboot": "Restart the machine afterwards.",
}


@dataclass(frozen=True)
class Family:
    key: str
    title: str
    pattern: re.Pattern
    risk: str  # low | medium | high
    restart: str  # none | app | service | reboot
    could_break: tuple[str, ...]
    before: tuple[str, ...] = ()
    after: tuple[str, ...] = ()


def _f(key, title, pattern, risk, restart, could_break, before=(), after=()):
    return Family(key, title, re.compile(pattern, re.I), risk, restart, tuple(could_break), tuple(before), tuple(after))


FAMILIES: tuple[Family, ...] = (
    _f("bootloader", "Boot loader", r"^(grub.*|shim.*|systemd-boot|syslinux.*|efibootmgr)$", "high", "reboot",
       ["A faulty boot loader update can leave the machine unable to start."],
       ["Make sure you have console or recovery access (not only SSH), and a recent backup or snapshot."],
       ["Restart in a quiet period and watch the first boot on the console."]),
    _f("kernel", "Operating system kernel", r"^(linux|linux-(image|signed|hwe|generic|aws|azure|gcp|oem|lts).*|kernel(-core|-default)?|kernel-.*)$", "medium", "reboot",
       ["The fix only takes effect after a restart; until then the machine still runs the old kernel.",
        "Rarely, a new kernel breaks a driver (graphics, network card, storage, VPN modules). Your old kernel stays installed as a fallback."],
       ["Pick a quiet period for the restart. Do one machine first.", "Keep console or hypervisor access in case the new kernel does not start."],
       ["After the restart, confirm the new version is running (`uname -r`)."]),
    _f("libc", "C library (every program uses it)", r"^(libc6|libc-bin|libc-dev-bin|glibc.*|libc-.*|musl.*)$", "high", "reboot",
       ["Every running program uses this library, so programs started before the update keep the old copy in memory until restarted.",
        "A restart of the whole machine is the only way to be sure nothing still uses the old copy."],
       ["Do one machine first and keep a second shell open while updating.", "Take a snapshot or backup of important machines."],
       ["Restart the machine (or at least every service) after the update."]),
    _f("systemd", "Core system services", r"^(systemd.*|udev|libudev.*|dbus.*|polkit.*|policykit.*|libpam.*|pam.*|shadow|login|util-linux|cron|openrc)$", "high", "reboot",
       ["These run the machine itself. Programs and logins can fail briefly during the update.",
        "Some changes only apply after a restart."],
       ["Keep a second root shell open until you have confirmed that new logins work."],
       ["Restart in a quiet period; confirm you can still log in on a new connection."]),
    _f("ssh", "SSH remote login", r"^(openssh.*|ssh|ssh-server|sshd|dropbear.*)$", "medium", "service",
       ["If the new SSH service does not start, you are locked out of a machine you only reach over SSH.",
        "Open sessions normally survive the restart of the SSH service, but new connections use the new version."],
       ["Keep your current SSH session open and open a second one to test before you close the first.", "Make sure you have console access to machines in another site."],
       ["Open a new SSH connection to confirm it works before you log out."]),
    _f("crypto", "Encryption library", r"^(openssl.*|libssl.*|gnutls.*|libgnutls.*|nss|libnss.*|libgcrypt.*|gnupg.*|libgpg.*|libcrypto.*|wolfssl.*|mbedtls.*|libressl.*)$", "medium", "service",
       ["Services keep using the old library until they are restarted, so the fix is not active yet when the update finishes.",
        "Programs that bundle their own copy (some Java, Python and Node applications, containers) are not fixed by this update."],
       ["Make a list of services that use TLS (web server, mail, VPN, database) so you can restart them."],
       ["Restart the services that use the library, or the machine. On Debian and Ubuntu `needrestart` lists them."]),
    _f("web", "Web server or proxy", r"^(nginx.*|apache2.*|httpd.*|haproxy.*|caddy.*|lighttpd.*|tomcat.*|traefik.*|squid.*|varnish.*)$", "medium", "service",
       ["The site is briefly unavailable while the service restarts, and a changed default setting or a configuration prompt can stop it from starting.",
        "A configuration file you edited may be replaced or flagged during the update."],
       ["Test your configuration first (`sudo nginx -t`, `sudo apachectl configtest`, `sudo haproxy -c -f /etc/haproxy/haproxy.cfg`).",
        "If there are several servers behind a load balancer, update one at a time."],
       ["Load the site from another computer and check the error log."]),
    _f("database", "Database", r"^(postgresql.*|libpq.*|mysql.*|mariadb.*|percona.*|mongodb.*|mongod.*|redis.*|valkey.*|memcached.*|couchdb.*|cassandra.*|elasticsearch.*|opensearch.*|influxdb.*|clickhouse.*)$", "high", "service",
       ["Restarting the database interrupts every application that uses it, and can take minutes on a large database.",
        "A new major version (for example PostgreSQL 15 to 16) needs a data migration. This update should be a minor one: stop if the target is a new major version."],
       ["Back up first and check the backup restores.", "Check replication and who is connected before restarting.", "Do replicas first, then the primary."],
       ["Check the database log, run a simple query, and confirm replication is healthy."]),
    _f("container", "Container runtime", r"^(docker.*|containerd.*|runc|podman.*|buildah|cri-o.*|kubelet|kubeadm|kubectl|kubernetes.*|crun)$", "high", "service",
       ["Restarting the container service can stop every running container, unless live restore is switched on.",
        "On a Kubernetes node, drain it first or running pods are interrupted."],
       ["Check `docker info` for Live Restore, and move work off the node if you can (on Kubernetes: `kubectl drain`)."],
       ["Confirm all expected containers are running again."]),
    _f("network", "Network and security services", r"^(network-?manager.*|netplan.*|ifupdown.*|dhcp.*|isc-dhcp.*|bind9.*|named|dnsmasq.*|unbound.*|openvpn.*|wireguard.*|strongswan.*|libreswan.*|iptables.*|nftables.*|firewalld.*|ufw|fail2ban.*|chrony.*|ntp.*|openswan.*)$", "medium", "service",
       ["Network settings can drop for a moment, which cuts a remote session that depends on them.",
        "A firewall or VPN service that fails to start can leave the machine either closed to everyone or open."],
       ["Keep console access, not only a remote session.", "For a firewall, save the current rules first."],
       ["Check that the machine is reachable from another computer and the expected ports are open."]),
    _f("mail", "Mail server", r"^(postfix.*|exim.*|dovecot.*|sendmail.*|opendkim.*|spamassassin.*|clamav.*|amavis.*|cyrus.*)$", "medium", "service",
       ["Mail is queued while the service restarts, but a broken configuration stops delivery."],
       ["Check the mail queue is not already stuck."], ["Send a test mail and check the log."]),
    _f("java", "Java runtime", r"^(openjdk.*|jre.*|jdk.*|temurin.*|zulu.*|corretto.*|oracle-java.*|default-j(re|dk).*|java|java-common|java[ -]\d.*|java\(tm\).*|ca-certificates-java)$", "medium", "service",
       ["Programs that run on Java keep the old runtime until they are restarted.",
        "An application that only works on one Java version can fail on a newer one."],
       ["Find which applications use Java (`ps aux | grep java`) and whether any is pinned to a specific version."],
       ["Restart those applications and check their logs."]),
    _f("browser", "Web browser", r"(^|[\s_-])(firefox|chrom(e|ium)|microsoft edge|msedge|brave|opera|vivaldi|thunderbird)([\s_.-]|$)", "low", "app",
       ["The update cannot finish while the browser is open, and open tabs may be lost if it is forced closed.",
        "Browser extensions occasionally stop working after a major update."],
       ["Ask people to save their work and close the browser."], ["Open the browser and check its About page shows the new version."]),
    _f("remote", "Remote access program", r"(teamviewer|anydesk|rustdesk|vnc|xrdp|remote desktop|splashtop|screenconnect|connectwise)", "medium", "app",
       ["Updating the remote-access program can disconnect the session you are using to update it."],
       ["Do not update it over its own connection: use another way in, or be at the machine."], ["Connect again and confirm access works."]),
    _f("runtime", "Programming language or runtime", r"^(python3?(\.\d+)?(-.*)?|nodejs|node|npm|php\d*(\.\d+)?(-.*)?|ruby.*|perl|golang.*|go|rustc|dotnet.*|aspnetcore.*|\.net.*|microsoft \.net.*)$", "medium", "service",
       ["Applications written in this language keep running the old copy until they are restarted.",
        "A newer runtime version can break an application that depends on older behaviour."],
       ["Find the applications that depend on it and check whether any is pinned to a version."],
       ["Restart those applications and run their own tests or a basic check."]),
    _f("driver", "Windows driver or firmware", DRIVER_PATTERN, "medium", "reboot",
       ["A wrong or badly matched driver can break sound, display, network or sleep on that PC; Windows can usually roll a driver back.",
        "Drivers from the chip maker's site are generic: laptop and PC makers customise them, and the generic one can be refused or lose features."],
       ["Make a restore point (search Windows for \"Create a restore point\") before installing a driver."],
       ["Restart if asked, then check the device works (play a sound, connect to the network, wake from sleep)."]),
    _f("sudo", "Privilege tools", r"^(sudo.*|su|doas|polkitd|pkexec)$", "low", "none",
       ["A broken sudo can lock you out of administrator tasks."],
       ["Keep a root shell open (`sudo -i`) until you have confirmed `sudo` still works in a second shell."], ()),
    _f("redistributable", "Windows runtime libraries", r"(visual c\+\+|vc_?redist|vcredist|redistributable)", "low", "none",
       ["Programs that need an older runtime install their own copy side by side, so this is rarely a problem."], (), ()),
)

_GENERIC_LIBRARY = re.compile(r"^(lib[a-z0-9+._-]*|.*-libs?|.*-dev)$", re.I)


def family_for(name: str) -> Family | None:
    """The first family whose pattern fits the package name."""
    lowered = name.strip().lower()
    return next((f for f in FAMILIES if f.pattern.search(lowered)), None)


# ------------------------------------------------------------------ commands (only from names that pass the strict patterns)


def _verify(source: str, name: str, os_type: str | None) -> tuple[str, str | None] | None:
    windows = (os_type or "").lower() == "windows"
    if source == "dpkg" and _SAFE_NAME.fullmatch(name):
        return "Check the installed version", f"dpkg-query -W {name}"
    if source == "rpm" and _SAFE_NAME.fullmatch(name):
        return "Check the installed version", f"rpm -q {name}"
    if source == "pip" and _SAFE_NAME.fullmatch(name):
        py = "py -m pip" if windows else "python3 -m pip"
        return "Check the installed version", f"{py} show {name}"
    if source == "npm" and _SAFE_NPM.fullmatch(name):
        return "Check the installed version", f"npm ls {name}"
    if source == "brew" and _SAFE_BREW.fullmatch(name):
        return "Check the installed version", f"brew list --versions {name}"
    if source in ("registry", "wmi") and _SAFE_WIN_NAME.fullmatch(name):
        return "Check the installed version", f'winget list --name "{name}"'
    return None


def _rollback(source: str, name: str, installed: str, binary: str | None = None) -> list[str]:
    """How to go back. Honest about the catch: an older version means the vulnerability is back."""
    lines: list[str] = []
    binary = binary or name
    if source == "dpkg" and binary != name and _SAFE_NAME.fullmatch(binary):
        # the source package's version is not the version of the installed binary package (for example +b2 rebuilds)
        lines.append(f"List the versions your repositories still offer with `apt list -a {binary}`, then install the old one with `sudo apt-get install {binary}=<version from that list>`.")
    elif source == "dpkg" and _SAFE_NAME.fullmatch(name) and _DEB_VERSION.fullmatch(installed):
        lines.append(f"List the versions your repositories still offer with `apt list -a {name}`, then install the old one with `sudo apt-get install {name}={installed}`.")
    elif source == "rpm" and _SAFE_NAME.fullmatch(name):
        lines.append(f"`sudo dnf downgrade {binary}` goes back one version; `sudo dnf history undo last` reverses the whole last transaction.")
    elif source == "pip" and _SAFE_NAME.fullmatch(name) and _DEB_VERSION.fullmatch(installed):
        lines.append(f'Reinstall the old version with `python3 -m pip install "{name}=={installed}"`.')
    elif source == "npm":
        lines.append("Restore your `package-lock.json` from version control and run `npm ci`.")
    elif source == "brew" and _SAFE_BREW.fullmatch(name):
        lines.append(f"Homebrew does not keep the old version. If you must go back, install a versioned formula when one exists (for example `brew install {name}@<version>`).")
    elif source in ("registry", "wmi", "app"):
        lines.append("Uninstall the new version and run the old installer again; keep the old installer file until you have checked the new version.")
    lines.append("Going back brings the vulnerability back: treat it as a short-term escape while you find out why the update failed.")
    return lines


# ------------------------------------------------------------------ the guide


@dataclass(frozen=True)
class Step:
    text: str
    command: str | None = None


@dataclass(frozen=True)
class Guide:
    headline: str
    risk: str  # low | medium | high
    restart: str  # none | app | service | reboot
    restart_text: str
    family: str | None  # family title, when one fits
    before: list[str] = field(default_factory=list)
    steps: list[Step] = field(default_factory=list)
    could_break: list[str] = field(default_factory=list)
    verify: list[Step] = field(default_factory=list)
    rollback: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


_RISK_RANK = {"low": 1, "medium": 2, "high": 3}
_RESTART_RANK = {"none": 0, "app": 1, "service": 2, "reboot": 3}

_SOURCE_NOTES = {
    "dpkg": ["apt may ask whether to keep or replace a configuration file you changed: keep yours (the default `N`) unless you know you want the new one.",
             "If apt says another process holds the lock, an automatic update is running: wait a few minutes rather than removing the lock."],
    "rpm": ["`dnf` shows what it will change and asks first: read the list before you answer `y`.",
            "A package held back by an exclude rule or a version lock will not move: check `dnf versionlock list`."],
    "pip": ["Update inside the same virtual environment the application runs in; a system-wide upgrade does not touch it.",
            "Change the pinned version in `requirements.txt` (or `pyproject.toml`) too, or the next deployment brings the old one back."],
    "npm": ["Change the version in `package.json` and commit the new `package-lock.json`, or the next install brings the old one back.",
            "Run the project's tests before deploying: `npm` upgrades can move other packages along."],
    "brew": ["`brew upgrade` may also upgrade programs that depend on this one; `brew upgrade --dry-run NAME` shows the plan first."],
    "registry": ["`winget` only knows programs from its catalog. If it says no package matched, or 'No available upgrade found', its catalog has nothing newer: update the program from its own updater or download the new version from the vendor's own site.",
                 "If winget says several installed packages match, it prints a list with an Id column: run `winget upgrade --id <Id> --exact` with the one you mean (`winget upgrade` alone lists everything that has an update)."],
    "wmi": ["`winget` only knows programs from its catalog. If it says no package matched, or 'No available upgrade found', its catalog has nothing newer: update the program from its own updater or download the new version from the vendor's own site.",
            "If winget says several installed packages match, it prints a list with an Id column: run `winget upgrade --id <Id> --exact` with the one you mean (`winget upgrade` alone lists everything that has an update)."],
    "app": ["Quit the application, then update it from its own updater or the vendor's site."],
}


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def build(action: dict) -> Guide:
    """The guidance for one action (an item of build_actions()'s lists)."""
    name = action["package_name"]
    source = action["install_source"]
    installed = action["installed_version"]
    target = action["target_version"]
    count = action["machine_count"]
    os_type = action.get("os_type")
    family = family_for(name)
    if family is None and source in ("dpkg", "rpm") and _GENERIC_LIBRARY.match(name):
        family = _f("library", "Shared library", r".", "low", "service",
                    ["Programs that use this library keep the old copy in memory until they are restarted, so the fix is not active in them yet."],
                    (), ["Restart the services that use it, or the machine. On Debian and Ubuntu `needrestart` lists them."])

    if family and family.key == "driver" and source not in ("registry", "wmi", "app"):
        family = None  # Linux "firmware-*" and similar packages are ordinary packages
    driver = bool(family and family.key == "driver")

    risk = family.risk if family else "low"
    restart = family.restart if family else "none"
    could_break = list(family.could_break) if family else []
    before = list(family.before) if family else []
    after = list(family.after) if family else []
    notes: list[str] = []

    if family is None:
        could_break.append("Nothing about this package is known to be risky, but any update can change behaviour. Read what changed if the program matters to your business.")
    if source in ("pip", "npm"):
        restart = max(restart, "service", key=_RESTART_RANK.get)  # a library is only picked up by a restart of the application
        risk = max(risk, "medium", key=_RISK_RANK.get)
        could_break.append("A new library version can change behaviour your application relies on.")
    if source in ("dpkg", "rpm") and restart == "none":
        notes.append("Most updates need no restart, but a service that was running keeps the old copy until it is restarted. " + (
            "`needrestart` (Debian and Ubuntu) or `sudo dnf needs-restarting -r` (Red Hat family) tells you what is still using old files."))

    # the facts of this action
    if not target:
        return Guide(
            headline="No fix has been released yet, so there is nothing to install.",
            risk="low", restart="none", restart_text=RESTART_LABELS["none"], family=family.title if family else None,
            steps=[Step("Check the vendor's security page or your distribution's tracker again in a few days. VRAS will list the update here as soon as one exists."),
                   Step("Find out whether you use it at all. If nothing needs it, remove it (check what depends on it first)."),
                   Step("If it must stay, reduce exposure: block access to it from the internet or untrusted networks, and turn off the features the vulnerability needs if the advisory names them.")],
            could_break=["Removing a package that something else depends on can stop that program: look at what depends on it first."],
            notes=["Your vendor may take weeks to ship a fix. Setting a reminder to check again is better than forgetting it."],
        )

    urgency = []
    if action["kev_count"]:
        due = f" CISA's date for fixing it is {action['kev_due']}." if action.get("kev_due") else ""
        urgency.append(f"Attackers are already using {'this flaw' if action['kev_count'] == 1 else 'these flaws'}.{due} Do this first.")
    if action["ransomware"]:
        urgency.append("It is known to be used by ransomware groups.")
    if count >= 5:
        notes.append(f"This affects {count} machines: update one or two first and wait a day if you can, then do the rest in groups. A policy with rings on the Policies page can do this for you.")
    elif count > 1:
        notes.append(f"This affects {_plural(count, 'machine')}: do one first and check it before the others.")
    if _DEB_VERSION.fullmatch(installed or "") and _DEB_VERSION.fullmatch(target or ""):  # odd text from an agent is not echoed
        notes.append(f"You have {installed}; the fix is in {target} or newer. Anything newer than that also includes it.")

    steps: list[Step] = []
    steps.append(Step("Pick the time: " + ("tonight or the next quiet period" if restart in ("service", "reboot") else "any time; people using it may notice") + "."))
    if action.get("fix_command"):
        steps.append(Step(f"Update the package on the first machine{' (then repeat on each of the others)' if count > 1 else ''}:", action["fix_command"]))
    elif driver:
        steps.append(Step("winget has no drivers, so there is no command for this one. Open Settings, Windows Update, Advanced options, Optional updates, Driver updates, and install the update listed for this device, if there is one."))
        steps.append(Step("If none is listed, download the driver from your PC or motherboard maker's support page (Dell, HP, Lenovo, ASUS and so on) using the model or serial number from Machines, Details. Use the chip maker's own site (for example Realtek, NVIDIA, Intel, AMD) only for a PC you built yourself."))
    else:
        steps.append(Step("Install the newest version your vendor offers for this program."))
    steps.append(Step(RESTART_LABELS[restart] if restart != "none" else "No restart is expected; check the result below."))
    if source in ("dpkg", "rpm", "registry", "wmi", "brew") and not driver:
        steps.append(Step("Machines that opted in can do this from VRAS: Machines, Details, tick the update and press Update selected now."))
    binary = action.get("binary_name") or name  # the package the command names (the source package may have no package of its own)
    v = _verify(source, binary, os_type)
    verify = []
    if v:
        verify.append(Step(f"{v[0]}: it should show {target} or newer.", v[1]))
    else:
        verify.append(Step(f"Check the installed version is {target} or newer."))
    verify.append(Step("Wait for the machine's next report (up to an hour): the finding should disappear from Risks, or run `vras-agent run` on the machine to report now."))
    for line in after:
        verify.append(Step(line))
    before = before + ["Make sure you can undo it: a recent backup or snapshot for anything important."] if risk != "low" else before

    risk_words = {"low": "Low risk", "medium": "Medium risk", "high": "Higher risk, plan it"}[risk]
    headline = f"{risk_words}. " + {"none": "No restart expected.", "app": "Needs the program to be closed.", "service": "Plan a service restart.", "reboot": "Plan a machine restart."}[restart]
    if urgency:
        headline = " ".join(urgency) + " " + headline
    return Guide(
        headline=headline.strip(), risk=risk, restart=restart, restart_text=RESTART_LABELS[restart],
        family=family.title if family else None, before=before, steps=steps, could_break=could_break,
        verify=verify, rollback=_rollback(source, name, installed, binary), notes=notes + _SOURCE_NOTES.get(source, []),
    )  # fmt: skip
