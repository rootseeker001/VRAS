"""Linux side of update-now: upgrade named packages with apt or dnf/yum, and nothing else.

What this will and will not do, in the order it does it:
  1. Every named package must be installed. (It cannot install anything new.)
  2. It SIMULATES the upgrade first. If the plan would install any new package (a new kernel is the usual one), remove
     or downgrade anything, or touch more than MAX_UPGRADES packages in total, it stops and changes nothing.
     Dependencies the named packages cannot work without are upgraded with them and are listed in the result.
  3. A preview (dry_run) stops here and reports the plan.
  4. Otherwise it upgrades, never answering a prompt (existing configuration files are kept), never rebooting, and
     gives up after 30 minutes.
  5. It reports the version of each package before and after, the tail of the output, and whether a restart is needed.
"""
from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path

from agent.shared.jobs import JobResult, JobSpec, transient
from agent.shared.proc import run_capture

log = logging.getLogger(__name__)

TIMEOUT_SECONDS = 1800
SIMULATION_TIMEOUT = 600
MAX_UPGRADES = 50
ENGLISH = {"LC_ALL": "C", "LANG": "C", "LANGUAGE": "C"}
APT_ENV = {**ENGLISH, "DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "l", "APT_LISTCHANGES_FRONTEND": "none"}

Runner = Callable[..., tuple[int | None, str]]


class Abort(Exception):
    """Stop before changing anything; the message goes to the administrator."""


def _tail(text: str, n: int = 4000) -> str:
    return text[-n:]


# ---- what is installed ----


def installed_version(manager: str, name: str, run: Runner) -> str | None:
    if manager == "apt":
        code, out = run(["dpkg-query", "-W", "-f=${Version}\t${db:Status-Abbrev}\n", "--", name], timeout=60, env=ENGLISH)
        if code != 0:
            return None
        for line in out.splitlines():
            version, _, status = line.partition("\t")
            if status.strip().startswith("ii"):
                return version.strip()
        return None
    code, out = run(["rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}\n", "--", name], timeout=60, env=ENGLISH)
    if code != 0:
        return None
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    return lines[0] if lines else None


def package_manager(which: Callable[[str], str | None] = shutil.which) -> str | None:
    if which("apt-get") and which("dpkg-query"):
        return "apt"
    for tool in ("dnf", "yum"):
        if which(tool) and which("rpm"):
            return tool
    return None


# ---- reading the plan ----

# Inst openssl [3.0.2-0ubuntu1.12] (3.0.2-0ubuntu1.19 Ubuntu:22.04/jammy-updates [amd64])   <- an upgrade
# Inst linux-image-5.15.0-100 (5.15.0-100.110 Ubuntu:22.04/jammy-updates [amd64])           <- a NEW package
_APT_INST = re.compile(r"^Inst\s+(?P<name>\S+)(?:\s+\[(?P<old>[^\]]+)\])?\s+\((?P<new>\S+)")
_APT_REMOVE = re.compile(r"^(?:Remv|Purg)\s+(?P<name>\S+)")


def read_apt_plan(output: str) -> list[tuple[str, str | None, str]]:
    """The upgrades in an `apt-get -s` plan as (name, old version, new version). Raises Abort for anything else."""
    upgrades: list[tuple[str, str | None, str]] = []
    new_installs: list[str] = []
    removals: list[str] = []
    for line in output.splitlines():
        if m := _APT_REMOVE.match(line):
            removals.append(m["name"])
        elif m := _APT_INST.match(line):
            if m["old"] is None:
                new_installs.append(m["name"])
            else:
                upgrades.append((m["name"], m["old"], m["new"]))
    if removals:
        raise Abort("Refused: the update would remove " + ", ".join(removals[:8]) + ". Nothing was changed.")
    if new_installs:
        raise Abort(
            "Refused: the update would install new packages (" + ", ".join(new_installs[:8])
            + "), for example a new kernel. Use your normal update process for that. Nothing was changed."
        )
    return upgrades


_RPM_COUNT = re.compile(
    r"^\s*(?P<what>Install(?:ing)?|Upgrad(?:e|ing)|Remov(?:e|ing)|Downgrad(?:e|ing)|Reinstall(?:ing)?)\b[:\s]+(?P<n>\d+)\s+Packages?",
    re.IGNORECASE | re.MULTILINE,
)


def read_rpm_plan(output: str) -> int:
    """How many packages a dnf/yum plan would upgrade. Raises Abort if it would do anything but upgrade."""
    counts: dict[str, int] = {}
    for m in _RPM_COUNT.finditer(output):
        kind = m["what"].lower()[:5]  # install, upgra, remov, downg, reins
        counts[kind] = counts.get(kind, 0) + int(m["n"])
    risky = {k: v for k, v in counts.items() if k != "upgra" and v > 0}
    if risky:
        words = {"insta": "install new packages", "remov": "remove packages", "downg": "downgrade packages", "reins": "reinstall packages"}
        what = ", ".join(f"{words.get(k, k)} ({v})" for k, v in risky.items())
        raise Abort(f"Refused: the update would {what}. Nothing was changed.")
    if "upgra" not in counts:
        if re.search(r"nothing to do|no packages marked for update", output, re.IGNORECASE):
            return 0
        raise Abort("Refused: the agent could not read the package manager's plan, so it changed nothing.")
    return counts["upgra"]


# ---- the job ----


def upgrade(
    spec: JobSpec,
    *,
    run: Runner = run_capture,
    which: Callable[[str], str | None] = shutil.which,
    reboot_flag: Path = Path("/var/run/reboot-required"),
) -> JobResult:
    if spec.kind != "upgrade_packages":
        return JobResult("failed", f"Refused: this is a Linux machine and cannot run a {spec.kind!r} job.")
    manager = package_manager(which)
    if manager is None:
        return JobResult("failed", "No supported package manager (apt, dnf or yum) was found on this machine.")
    names = list(spec.packages)
    before: dict[str, str | None] = {n: installed_version(manager, n, run) for n in names}
    missing = [n for n, v in before.items() if v is None]
    if missing:
        return JobResult(
            "failed",
            "Refused: not installed on this machine: " + ", ".join(missing[:10]) + ". This feature only upgrades.",
        )

    # 2. simulate
    out = ""
    try:
        if manager == "apt":
            cmd = ["apt-get", "-s", "install", "--only-upgrade", "--no-remove", "-y", "--", *names]
            code, out = run(cmd, timeout=SIMULATION_TIMEOUT, env=APT_ENV)
            if code != 0:
                raise Abort("The package manager could not plan the update (" + _tail(out, 300).strip().replace("\n", " ") + "). Nothing was changed.")
            planned = read_apt_plan(out)
            count = len(planned)
            plan_text = "; ".join(f"{n} {o} -> {v}" for n, o, v in planned[:15])
        else:
            code, out = run([manager, "upgrade", "--assumeno", *names], timeout=SIMULATION_TIMEOUT, env=ENGLISH)
            if code is None:
                raise Abort("The package manager could not plan the update (" + _tail(out, 300).strip().replace("\n", " ") + "). Nothing was changed.")
            count = read_rpm_plan(out)
            plan_text = f"{count} package(s)"
        if count > MAX_UPGRADES:
            raise Abort(f"Refused: the update would touch {count} packages (the limit is {MAX_UPGRADES}). Nothing was changed.")
    except Abort as exc:
        return JobResult("failed", str(exc), output=_tail(out), retryable=transient(out))
    pkgs = [{"name": n, "before": before[n], "after": None} for n in names]
    if count == 0:
        return JobResult("succeeded", "Nothing to do: none of the named packages has an update available.",
                         [{"name": n, "before": before[n], "after": before[n]} for n in names], out)  # fmt: skip

    # 3. preview stops here
    if spec.dry_run:
        return JobResult("succeeded", f"Preview only, nothing was changed. The update would upgrade {count} package(s): {plan_text}",
                         pkgs, out)  # fmt: skip

    # 4. do it
    if manager == "apt":
        cmd = ["apt-get", "install", "--only-upgrade", "--no-remove", "-y",
               "-o", "Dpkg::Options::=--force-confold", "-o", "Dpkg::Options::=--force-confdef", "--", *names]  # fmt: skip
        code, out = run(cmd, timeout=TIMEOUT_SECONDS, env=APT_ENV)
    else:
        code, out = run([manager, "upgrade", "-y", *names], timeout=TIMEOUT_SECONDS, env=ENGLISH)

    # 5. report
    after = {n: installed_version(manager, n, run) for n in names}
    pkgs = [{"name": n, "before": before[n], "after": after[n]} for n in names]
    changed = [n for n in names if after[n] != before[n]]
    reboot = reboot_flag.exists() if manager == "apt" else None
    if code != 0:
        why = "timed out" if code is None else f"the package manager exited with code {code}"
        return JobResult("failed", f"The update did not finish cleanly: {why}. {len(changed)} of {len(names)} named package(s) changed.",
                         pkgs, out, reboot, retryable=transient(out) and not changed)  # fmt: skip
    return JobResult("succeeded", f"Upgraded {len(changed)} of {len(names)} named package(s)" + (f"; {count - len(changed)} other package(s) came along as dependencies" if count > len(changed) else "") + ".",
                     pkgs, out, reboot)  # fmt: skip


# ---- restarting (only when the owner allowed it with 'allow-jobs --allow-reboot') ----

RESTART_MINUTES = 10


def restart(run: Runner = run_capture) -> tuple[bool, str]:
    """Schedule a restart in ten minutes with a message to everyone logged in. `shutdown -c` cancels it."""
    code, out = run(
        ["shutdown", "-r", f"+{RESTART_MINUTES}", "VRAS: restarting to finish installing updates. Run 'shutdown -c' to cancel."],
        timeout=30,
    )
    return code == 0, _tail(out, 200).strip()


# ---- opting in: the polling timer ----

SERVICE = "vras-agent-jobs.service"
TIMER = "vras-agent-jobs.timer"
UNIT_DIR = Path("/etc/systemd/system")

_SERVICE = """[Unit]
Description=VRAS: check for approved update-now jobs
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/vras-agent jobs
"""
_TIMER = """[Unit]
Description=VRAS: check for approved update-now jobs every 5 minutes

[Timer]
OnBootSec=2min
OnUnitActiveSec=5min
RandomizedDelaySec=60

[Install]
WantedBy=timers.target
"""


def _systemctl(*args: str) -> bool:
    try:
        return subprocess.run(["systemctl", *args], check=False, capture_output=True, timeout=60).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def install_timer(unit_dir: Path = UNIT_DIR, systemctl: Callable[..., bool] = _systemctl) -> bool:
    """Write and start the 5-minute poll. False when systemd is not there (the owner can run `vras-agent jobs` by cron)."""
    if not unit_dir.is_dir():
        return False
    (unit_dir / SERVICE).write_text(_SERVICE, encoding="utf-8")
    (unit_dir / TIMER).write_text(_TIMER, encoding="utf-8")
    systemctl("daemon-reload")
    return systemctl("enable", "--now", TIMER)


def remove_timer(unit_dir: Path = UNIT_DIR, systemctl: Callable[..., bool] = _systemctl) -> None:
    systemctl("disable", "--now", TIMER)
    for name in (TIMER, SERVICE):
        try:
            (unit_dir / name).unlink()
        except OSError:
            pass
    systemctl("daemon-reload")


def is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


__all__ = ["upgrade", "install_timer", "remove_timer", "is_root", "read_apt_plan", "read_rpm_plan", "Abort"]
