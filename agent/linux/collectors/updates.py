"""Updates waiting on a Linux machine, from the package manager's own read-only listing.

  apt        `apt list --upgradable`            (uses the package lists the machine already has; we never run
                                                `apt update`, so the answer is as fresh as the machine's own refresh)
  dnf / yum  `check-update`, then `--security`   (cache only first; if there is no cache, the manager's normal
                                                run, which may refresh its repository metadata like any admin command)

Nothing is installed, downloaded or changed. Returns None when there is no supported package manager or the
command failed, so the server keeps its last answer instead of recording a false "nothing pending".
"""
from __future__ import annotations

import logging
import re
import shutil

from agent.shared.pending import PendingUpdate, UpdatesInfo
from agent.shared.proc import run_command

log = logging.getLogger(__name__)

ENGLISH = {"LC_ALL": "C", "LANG": "C", "LANGUAGE": "C"}

# openssl/jammy-updates,jammy-security 3.0.2-0ubuntu1.19 amd64 [upgradable from: 3.0.2-0ubuntu1.12]
_APT = re.compile(
    r"^(?P<name>[^/\s]+)/(?P<suites>\S+)\s+(?P<new>\S+)\s+(?P<arch>\S+)"
    r"(?:\s+\[upgradable from:\s*(?P<old>[^\]\s]+)\s*\])?\s*$"
)
_ARCHES = ("x86_64", "noarch", "i686", "i386", "aarch64", "ppc64le", "s390x", "armv7hl", "armhfp", "src")
# kernel.x86_64   5.14.0-362.8.1.el9_3   baseos
_RPM = re.compile(rf"^(?P<name>\S+?)\.(?P<arch>{'|'.join(_ARCHES)})\s+(?P<new>\S+)\s+(?P<repo>\S+)\s*$")


def parse_apt(output: str) -> list[PendingUpdate]:
    found: dict[tuple[str, str], PendingUpdate] = {}
    for line in output.splitlines():
        m = _APT.match(line.strip())
        if not m:
            continue  # "Listing...", warnings and blank lines
        suites = m["suites"].split(",")
        update = PendingUpdate(
            name=m["name"],
            available_version=m["new"],
            installed_version=m["old"],
            arch=m["arch"],
            security=any("security" in s.lower() for s in suites),
            repo=suites[0][:120],
        )
        found.setdefault((update.name, update.arch or ""), update)
    return list(found.values())


def parse_rpm(output: str) -> list[PendingUpdate]:
    """dnf and yum print `name.arch version repo`. A long name can wrap onto two lines; the 'Obsoleting
    Packages' section lists replacements, not updates, so reading stops there."""
    found: dict[tuple[str, str], PendingUpdate] = {}
    pending_name: str | None = None
    for raw in output.splitlines():
        line = raw.strip()
        if not line:
            pending_name = None
            continue
        if line.lower().startswith("obsoleting packages"):
            break
        if pending_name is not None:
            line, pending_name = f"{pending_name} {line}", None
        m = _RPM.match(line)
        if m:
            found.setdefault(
                (m["name"], m["arch"]),
                PendingUpdate(name=m["name"], available_version=m["new"], arch=m["arch"], repo=m["repo"][:120]),
            )
        elif len(line.split()) == 1 and line.endswith(_ARCHES):
            pending_name = line  # name.arch alone: the version and repository are on the next line
    return list(found.values())


def apt() -> UpdatesInfo | None:
    out = run_command(["apt", "list", "--upgradable"], timeout=120, env=ENGLISH)
    if out is None:
        return None
    return UpdatesInfo("apt", parse_apt(out))


def _rpm_listing(manager: str, *flags: str) -> str | None:
    """Exit code 100 means 'updates are available'; 0 means none; anything else is a failure."""
    for cache_only in (["--cacheonly"], []):
        out = run_command([manager, "-q", *cache_only, *flags, "check-update"], timeout=180, ok_codes=(0, 100), env=ENGLISH)
        if out is not None:
            return out
    return None


def rpm(manager: str) -> UpdatesInfo | None:
    out = _rpm_listing(manager)
    if out is None:
        return None
    items = parse_rpm(out)
    security_known = True
    if items:
        sec_out = _rpm_listing(manager, "--security")
        if sec_out is None:
            security_known = False  # e.g. no advisory data for this distribution
        else:
            sec = {(u.name, u.arch) for u in parse_rpm(sec_out)}
            for u in items:
                u.security = (u.name, u.arch) in sec
    return UpdatesInfo(manager, items, security_known)


def collect() -> UpdatesInfo | None:
    try:
        if shutil.which("apt") and shutil.which("dpkg"):
            return apt()
        for manager in ("dnf", "yum"):
            if shutil.which(manager):
                return rpm(manager)
    except Exception:  # noqa: BLE001 - the package list is the job, updates are a bonus
        log.exception("could not read waiting updates; continuing without them")
    return None
