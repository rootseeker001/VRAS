"""Linux side of update-now: upgrade named packages with apt or dnf/yum, and nothing else.

What this will and will not do, in the order it does it:
  1. Every named package must be installed. (It cannot install anything new.)
  2. It SIMULATES the upgrade first. If the plan would install a new package that is not a plain library (a new kernel
     is the usual one), install more than MAX_NEW_LIBRARIES new libraries, remove or downgrade anything, or touch more
     than MAX_UPGRADES packages in total, it stops and changes nothing. New libraries (names starting with "lib") are
     allowed because a newer program often needs a newer library of a different name; they are listed in the result.
     Dependencies the named packages cannot work without are upgraded with them and are listed in the result.
  3. A preview (dry_run) stops here and reports the plan.
  4. Otherwise it upgrades, never answering a prompt (existing configuration files are kept), never rebooting, and
     gives up after 30 minutes.
  5. It reports the version of each package before and after, the tail of the output, and whether a restart is needed.

Item 17 adds two more kinds, each following the same simulate-first pattern:
  install_software: installs the named packages (from the catalog the administrators keep). Packages that are already
     installed are left alone, never upgraded. The plan may bring along new dependencies (that is what installing
     means) but it is refused if it would remove or downgrade anything or touch more than MAX_INSTALL_PACKAGES.
  remove_software: removes the named packages and NOTHING else. If the plan would also remove any other package (one
     that depends on them), it stops and changes nothing. No purge of settings, no autoremove of leftovers.
"""
from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path

from agent.shared import config, scriptrun
from agent.shared.jobs import SCRIPT_KIND, JobResult, JobSpec, transient
from agent.shared.proc import run_capture

log = logging.getLogger(__name__)

TIMEOUT_SECONDS = 1800
SIMULATION_TIMEOUT = 600
MAX_UPGRADES = 100
MAX_INSTALL_PACKAGES = 60  # a new program plus the libraries it needs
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


# A library package that an upgrade needs under a new name (soname change). Never a kernel, header, firmware or program.
_NEW_LIBRARY = re.compile(r"^lib[a-z0-9][a-z0-9+.\-]*$")
MAX_NEW_LIBRARIES = 15


def read_apt_plan(output: str, new_libraries: list[str] | None = None) -> list[tuple[str, str | None, str]]:
    """The upgrades in an `apt-get -s` plan as (name, old version, new version). Raises Abort for anything else.

    With `new_libraries` (a list the caller owns), up to MAX_NEW_LIBRARIES brand-new library packages are allowed and
    appended to it; any other new package still stops the plan."""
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
    if new_libraries is not None:
        libs = [n for n in new_installs if _NEW_LIBRARY.match(n)]
        if len(libs) <= MAX_NEW_LIBRARIES:
            new_libraries.extend(libs)
            new_installs = [n for n in new_installs if n not in libs]
    if new_installs:
        raise Abort(
            "Refused: the update would install new packages (" + ", ".join(new_installs[:8])
            + "), for example a new kernel. Use your normal update process for that. Nothing was changed."
        )
    return upgrades


def _apt_block(output: str, header: str) -> list[str]:
    """The package names under an apt heading such as "The following packages will be REMOVED:" (indented lines)."""
    names: list[str] = []
    lines = output.splitlines()
    for i, line in enumerate(lines):
        if line.startswith(header):
            for follow in lines[i + 1 :]:
                if not follow.startswith(" "):
                    break
                names += [n.rstrip("*") for n in follow.split()]
            break
    return names


def explain_apt_failure(output: str, wanted: list[str]) -> str | None:
    """apt (with --no-remove) refuses a plan that needs removals and prints a wall of text. Say it in one sentence."""
    removed = _apt_block(output, "The following packages will be REMOVED:")
    new = _apt_block(output, "The following NEW packages will be installed:")
    if not removed and "remove is disabled" not in output:
        return None
    parts = []
    if removed:
        parts.append(f"remove {len(removed)} package(s) ({', '.join(removed[:6])}{', ...' if len(removed) > 6 else ''})")
    if new:
        parts.append(f"install {len(new)} new one(s) ({', '.join(new[:6])}{', ...' if len(new) > 6 else ''})")
    what = " and ".join(parts) or "remove packages"
    return (
        f"Refused: upgrading {', '.join(wanted[:5])} would also {what}. VRAS only upgrades packages in place, so it "
        "changed nothing. Do this one with your normal update process (for example apt full-upgrade) after reading what it removes."
    )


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


# Packages that every running program uses. After they are upgraded, programs that are already running keep the old
# copy until they restart. Debian and Kali do not create /var/run/reboot-required for these, so the machine says
# "no restart needed"; we add a plain recommendation (we never restart because of it).
_RESTART_WORTHY = re.compile(r"^(libc6|libc-bin|libsystemd0|systemd|systemd-sysv|udev|libudev1|dbus|dbus-bin|dbus-daemon|libdbus-1-3|libssl3(t64)?)$")


def restart_advice(upgraded: list[str]) -> str:
    """One sentence for the summary, or '' when nothing restart-worthy was upgraded."""
    worthy = sorted({n for n in upgraded if _RESTART_WORTHY.match(n)})
    if not worthy:
        return ""
    return (" A restart is still advisable: " + ", ".join(worthy[:5]) + (" were" if len(worthy) > 1 else " was")
            + " upgraded, and programs already running keep the old version until they restart.")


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
    new_libs: list[str] = []
    planned: list[tuple[str, str, str]] = []
    try:
        if manager == "apt":
            cmd = ["apt-get", "-s", "install", "--only-upgrade", "--no-remove", "-y", "--", *names]
            code, out = run(cmd, timeout=SIMULATION_TIMEOUT, env=APT_ENV)
            if code != 0:
                if explained := explain_apt_failure(out, names):
                    raise Abort(explained)
                raise Abort("The package manager could not plan the update (" + _tail(out, 300).strip().replace("\n", " ") + "). Nothing was changed.")
            planned = read_apt_plan(out, new_libs)
            count = len(planned) + len(new_libs)
            plan_text = "; ".join(f"{n} {o} -> {v}" for n, o, v in planned[:15])
            if new_libs:
                plan_text += f"; plus {len(new_libs)} new librar{'y' if len(new_libs) == 1 else 'ies'}: " + ", ".join(new_libs[:8])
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
    advice = restart_advice([n for n, _o, _v in planned]) if manager == "apt" and reboot is not True else ""
    return JobResult("succeeded", f"Upgraded {len(changed)} of {len(names)} named package(s)" + (f"; {count - len(changed)} other package(s) came along as dependencies" if count > len(changed) else "") + (f" ({len(new_libs)} of them new libraries: " + ", ".join(new_libs[:8]) + ")" if new_libs else "") + "." + advice,
                     pkgs, out, reboot)  # fmt: skip


# ---- installing and removing software (item 17) ----

_APT_NOT_FOUND = re.compile(r"unable to locate package (\S+)|(\S+) has no installation candidate|package '?(\S+?)'? has no installation candidate", re.IGNORECASE)
_RPM_NOT_FOUND = re.compile(r"no match for argument:?\s*(\S+)|unable to find a match:?\s*(\S+)?|no package (\S+) available", re.IGNORECASE)


def _not_found(manager: str, out: str) -> str | None:
    m = (_APT_NOT_FOUND if manager == "apt" else _RPM_NOT_FOUND).search(out)
    if not m:
        return None
    return next((g for g in m.groups() if g), "the package")


def read_apt_changes(output: str) -> tuple[list[str], list[str], list[str]]:
    """(newly installed, upgraded, removed) package names in an `apt-get -s` plan; architecture suffixes dropped."""
    new, up, gone = [], [], []
    for line in output.splitlines():
        if m := _APT_REMOVE.match(line):
            gone.append(m["name"].split(":")[0])
        elif m := _APT_INST.match(line):
            (new if m["old"] is None else up).append(m["name"].split(":")[0])
    return new, up, gone


def read_rpm_changes(output: str) -> dict[str, int]:
    """Counts from a dnf/yum summary: keys install, upgra, remov, downg, reins (only those that appear)."""
    counts: dict[str, int] = {}
    for m in _RPM_COUNT.finditer(output):
        key = m["what"].lower()[:5]
        counts[key] = counts.get(key, 0) + int(m["n"])
    return counts


def _plan(manager: str, action: str, names: list[str], run: Runner) -> tuple[str, int]:
    """Simulate. Returns (the output, how many packages the plan would change). Raises Abort to stop with nothing done."""
    if manager == "apt":
        cmd = ["apt-get", "-s", "install", "--no-remove", "--no-upgrade", "-y"] if action == "install" else ["apt-get", "-s", "remove", "-y"]
        code, out = run([*cmd, "--", *names], timeout=SIMULATION_TIMEOUT, env=APT_ENV)
        missing = _not_found(manager, out)
        if code != 0:
            if missing and action == "install":
                raise Abort(f"Refused: {missing} is not available from this machine's package sources. Nothing was changed.")
            raise Abort("The package manager could not plan this (" + _tail(out, 300).strip().replace("\n", " ") + "). Nothing was changed.")
        new, up, gone = read_apt_changes(out)
        if action == "install":
            if gone:
                raise Abort("Refused: installing this would remove " + ", ".join(gone[:8]) + ". Nothing was changed.")
            total = len(new) + len(up)
            if total > MAX_INSTALL_PACKAGES:
                raise Abort(f"Refused: installing this would touch {total} packages (the limit is {MAX_INSTALL_PACKAGES}). Nothing was changed.")
            return out, total
        extra = sorted(set(gone) - set(names))
        if extra:
            raise Abort(
                "Refused: removing this would also remove " + ", ".join(extra[:8])
                + ", which depend on it. Remove those first if that is what you want. Nothing was changed."
            )
        if new or up:
            raise Abort("Refused: the plan for removing this also installs or upgrades packages. Nothing was changed.")
        return out, len(gone)
    # dnf / yum
    args = [manager, "install", "--assumeno", *names] if action == "install" else [manager, "remove", "--assumeno", "--setopt=clean_requirements_on_remove=False", *names]
    code, out = run(args, timeout=SIMULATION_TIMEOUT, env=ENGLISH)
    if code is None:
        raise Abort("The package manager could not plan this (" + _tail(out, 300).strip().replace("\n", " ") + "). Nothing was changed.")
    missing = _not_found(manager, out)
    if missing and action == "install":
        raise Abort(f"Refused: {missing} is not available from this machine's package sources. Nothing was changed.")
    counts = read_rpm_changes(out)
    if re.search(r"nothing to do", out, re.IGNORECASE) and not counts:
        return out, 0
    if not counts:
        raise Abort("Refused: the agent could not read the package manager's plan, so it changed nothing.")
    if action == "install":
        risky = {k: v for k, v in counts.items() if k not in ("insta", "upgra") and v > 0}
        if risky:
            words = {"remov": "remove packages", "downg": "downgrade packages", "reins": "reinstall packages"}
            raise Abort("Refused: installing this would " + ", ".join(f"{words.get(k, k)} ({v})" for k, v in risky.items()) + ". Nothing was changed.")
        total = counts.get("insta", 0) + counts.get("upgra", 0)
        if total > MAX_INSTALL_PACKAGES:
            raise Abort(f"Refused: installing this would touch {total} packages (the limit is {MAX_INSTALL_PACKAGES}). Nothing was changed.")
        return out, total
    if re.search(r"removing dependent packages", out, re.IGNORECASE) or set(counts) - {"remov"} or counts.get("remov", 0) > len(names):
        raise Abort("Refused: removing this would also remove other packages that depend on it. Nothing was changed.")
    return out, counts.get("remov", 0)


def software(
    spec: JobSpec,
    *,
    run: Runner = run_capture,
    which: Callable[[str], str | None] = shutil.which,
    reboot_flag: Path = Path("/var/run/reboot-required"),
) -> JobResult:
    """install_software / remove_software, as described at the top of this file."""
    action = {"install_software": "install", "remove_software": "remove"}.get(spec.kind)
    if action is None:
        return JobResult("failed", f"Refused: this is a Linux machine and cannot run a {spec.kind!r} job.")
    manager = package_manager(which)
    if manager is None:
        return JobResult("failed", "No supported package manager (apt, dnf or yum) was found on this machine.")
    names = list(spec.packages)
    before = {n: installed_version(manager, n, run) for n in names}
    if action == "install":
        todo = [n for n in names if before[n] is None]
        skipped = [n for n in names if before[n] is not None]
        verb, past = "install", "Installed"
    else:
        todo = [n for n in names if before[n] is not None]
        skipped = [n for n in names if before[n] is None]
        verb, past = "remove", "Removed"
    rows = [{"name": n, "before": before[n], "after": before[n]} for n in names]
    if not todo:
        why = "already installed" if action == "install" else "not installed on this machine"
        return JobResult("succeeded", f"Nothing to do: {', '.join(skipped[:10])} {'is' if len(skipped) == 1 else 'are'} {why}.", rows)
    note = f" Left alone ({'already installed' if action == 'install' else 'not installed'}): {', '.join(skipped[:10])}." if skipped else ""
    out = ""
    try:
        out, count = _plan(manager, action, todo, run)
    except Abort as exc:
        return JobResult("failed", str(exc), rows, _tail(out), retryable=transient(out))
    if spec.dry_run:
        return JobResult("succeeded", f"Preview only, nothing was changed. This would {verb} {', '.join(todo[:10])} ({count} package(s) in all).{note}", rows, out)

    if manager == "apt":
        if action == "install":
            cmd = ["apt-get", "install", "--no-remove", "--no-upgrade", "-y",
                   "-o", "Dpkg::Options::=--force-confold", "-o", "Dpkg::Options::=--force-confdef", "--", *todo]  # fmt: skip
        else:
            cmd = ["apt-get", "remove", "-y", "--", *todo]
        code, out = run(cmd, timeout=TIMEOUT_SECONDS, env=APT_ENV)
    elif action == "install":
        code, out = run([manager, "install", "-y", *todo], timeout=TIMEOUT_SECONDS, env=ENGLISH)
    else:
        code, out = run([manager, "remove", "-y", "--setopt=clean_requirements_on_remove=False", *todo], timeout=TIMEOUT_SECONDS, env=ENGLISH)

    after = {n: installed_version(manager, n, run) for n in names}
    rows = [{"name": n, "before": before[n], "after": after[n]} for n in names]
    done = [n for n in todo if (after[n] is not None) == (action == "install")]
    reboot = reboot_flag.exists() if manager == "apt" else None
    if code != 0 or len(done) != len(todo):
        why = "timed out" if code is None else f"the package manager exited with code {code}"
        return JobResult("failed", f"Not finished cleanly: {why}. {past} {len(done)} of {len(todo)} package(s).{note}", rows, out, reboot,
                         retryable=transient(out) and not done)  # fmt: skip
    return JobResult("succeeded", f"{past} {len(done)} of {len(todo)} package(s).{note}", rows, out, reboot)


BASH = "/bin/bash"


def _script_env() -> dict[str, str]:
    """The whole environment a script gets: a safe PATH and English, nothing inherited from the agent."""
    return {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root" if os.geteuid() == 0 else str(Path.home()),
            "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TERM": "dumb"}  # fmt: skip


SCRIPT_PLATFORM = scriptrun.Platform(
    shell="bash",
    suffix=".sh",
    command=lambda path: [BASH, "--noprofile", "--norc", str(path)],
    check=lambda path: [BASH, "--noprofile", "--norc", "-n", str(path)],
    env=_script_env,
)


def run_script(spec: JobSpec, *, workdir: Path | None = None, **kw) -> JobResult:
    """Run (or only syntax-check) a saved bash script: see agent/shared/scriptrun.py for the rules."""
    return scriptrun.run(spec, SCRIPT_PLATFORM, workdir or config.default_path().parent / "scripts", **kw)


def execute(spec: JobSpec, **kw) -> JobResult:
    """What the Linux agent runs for a verified job."""
    if spec.kind == SCRIPT_KIND:
        return run_script(spec, **kw)
    if spec.kind in ("install_software", "remove_software"):
        return software(spec, **kw)
    return upgrade(spec, **kw)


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


__all__ = ["upgrade", "software", "execute", "install_timer", "remove_timer", "is_root", "read_apt_plan", "read_rpm_plan", "Abort"]
