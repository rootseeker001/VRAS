"""Mac side of update-now (agent 0.12.0): upgrade named Homebrew packages, or install named Apple updates.

brew_upgrade (packages are Homebrew formula or cask names the agent itself reported as outdated)
  Runs `brew upgrade` as the account that owns Homebrew (Homebrew refuses root), never a bare `brew upgrade`, never
  `brew install`, `uninstall` or `update`. Every named package must be installed and listed by `brew outdated`. It
  PLANS first (`brew upgrade --dry-run`); a plan that touches more than MAX_UPGRADES packages is refused, a preview
  stops after the plan. Old versions are left in place (no `brew cleanup`). Casks that need an administrator
  password or a running app closed fail with Homebrew's message and the job says so; nothing else is touched.

install_apple_updates (packages are Software Update labels such as "Safari18.2SequoiaAuto-18.2")
  Runs `softwareupdate -i LABEL` for each named label that `softwareupdate -l` still lists. It never uses -R (the
  restart is VRAS's own, only when the owner allowed it, after a 10 minute warning) and never `-a`. Updates that do
  not need a restart (Safari, Command Line Tools) are reliable. macOS system updates are best effort: an Apple
  silicon Mac wants an administrator's password for them, a background program has none, so they often fail; the
  result then says to use System Settings. A preview only checks that the label is still listed.

Both give up after 30 minutes in total. Names come from a signed job and are re-checked by agent/shared/jobs.py.
Needs a real Mac to prove end to end: the logic is unit-tested with captured sample output.
"""
from __future__ import annotations

import json
import logging
import os
import platform
import re
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

from agent.macos import brewctl
from agent.macos.collectors import brew as brew_collector
from agent.macos.collectors import updates as updates_collector
from agent.shared.jobs import MAC_KINDS, JobResult, JobSpec, transient
from agent.shared.proc import run_capture

log = logging.getLogger(__name__)

TIMEOUT_SECONDS = 1800
PLAN_TIMEOUT = 600
MAX_UPGRADES = 50
SOFTWAREUPDATE = "/usr/sbin/softwareupdate"
NO_CLEANUP = {"HOMEBREW_NO_INSTALL_CLEANUP": "1"}  # leave other packages' old versions alone

Runner = Callable[..., tuple[int | None, str]]
BrewRunner = Callable[..., tuple[int | None, str]]


def _tail(text: str, n: int = 4000) -> str:
    return text[-n:]


# ---------------------------------------------------------------- Homebrew

_PLAN_LINE = re.compile(r"^(?P<name>[A-Za-z0-9][^\s=]*)\s+(?P<old>\S.*?)\s+->\s+(?P<new>\S+)\s*$")


def read_brew_plan(output: str) -> list[tuple[str, str, str]]:
    """(name, old, new) for each line of a `brew upgrade --dry-run` plan, e.g. 'wget 1.24.4 -> 1.24.5'."""
    plan = []
    for line in output.splitlines():
        if m := _PLAN_LINE.match(line.strip()):
            plan.append((m["name"], m["old"].split(",", 1)[0].strip(), m["new"].split(",", 1)[0].strip()))
    return plan


def outdated_kinds(output: str) -> dict[str, set[str]]:
    """name -> {"formula", "cask"} from `brew outdated --json=v2`."""
    try:
        data = json.loads(output or "")
    except ValueError:
        return {}
    found: dict[str, set[str]] = {}
    if isinstance(data, dict):
        for key, kind in (("formulae", "formula"), ("casks", "cask")):
            for row in data.get(key) or []:
                if isinstance(row, dict) and row.get("name"):
                    found.setdefault(str(row["name"]), set()).add(kind)
    return found


def installed_versions(brew: BrewRunner) -> dict[str, str] | None:
    code, out = brew(["info", "--json=v2", "--installed"], 300)
    if code != 0:
        return None
    packages, _ = brew_collector.parse(out)
    return {p.name: p.version for p in packages}


def brew_upgrade(spec: JobSpec, *, brew: BrewRunner = brewctl.capture) -> JobResult:
    if spec.kind != "brew_upgrade":
        return JobResult("failed", f"Refused: this agent cannot run a {spec.kind!r} job as a Homebrew job.")
    names = list(spec.packages)
    code, out = brew(["outdated", "--json=v2"], PLAN_TIMEOUT)
    if code != 0:
        return JobResult("failed", "Homebrew could not list what is outdated (" + _tail(out, 200).strip().replace("\n", " ") + "). Nothing was changed.",
                         output=_tail(out), retryable=transient(out))  # fmt: skip
    outdated = outdated_kinds(out)
    before = installed_versions(brew)
    if before is None:
        return JobResult("failed", "Homebrew could not list what is installed. Nothing was changed.")
    missing = [n for n in names if n not in before]
    if missing:
        return JobResult("failed", "Refused: not installed through Homebrew on this Mac: " + ", ".join(missing[:10]) + ". This feature only upgrades.")
    todo = [n for n in names if n in outdated]
    skipped = [n for n in names if n not in outdated]
    if not todo:
        return JobResult("succeeded", "Nothing to do: none of the named packages has an update available.",
                         [{"name": n, "before": before[n], "after": before[n]} for n in names])  # fmt: skip
    groups = {kind: [n for n in todo if kind in outdated[n]] for kind in ("formula", "cask")}

    # plan first
    plan: list[tuple[str, str, str]] = []
    plan_out = ""
    for kind, group in groups.items():
        if not group:
            continue
        code, text = brew(["upgrade", "--dry-run", f"--{kind}", *group], PLAN_TIMEOUT)
        plan_out += text
        if code != 0:
            return JobResult("failed", "Homebrew could not plan the upgrade (" + _tail(text, 300).strip().replace("\n", " ") + "). Nothing was changed.",
                             output=_tail(plan_out), retryable=transient(text))  # fmt: skip
        plan += read_brew_plan(text)
    if not plan:
        return JobResult("failed", "Refused: the agent could not read Homebrew's plan, so it changed nothing.", output=_tail(plan_out))
    if len(plan) > MAX_UPGRADES:
        return JobResult("failed", f"Refused: the upgrade would touch {len(plan)} packages (the limit is {MAX_UPGRADES}). Nothing was changed.", output=_tail(plan_out))
    plan_text = "; ".join(f"{n} {o} -> {v}" for n, o, v in plan[:15])
    note = f" Not outdated, left alone: {', '.join(skipped[:10])}." if skipped else ""
    pkgs = [{"name": n, "before": before[n], "after": None} for n in names]
    if spec.dry_run:
        return JobResult("succeeded", f"Preview only, nothing was changed. Homebrew would upgrade {len(plan)} package(s): {plan_text}.{note}", pkgs, plan_out, False)

    # do it
    out_all, failed_code = "", None
    deadline = time.monotonic() + TIMEOUT_SECONDS
    for kind, group in groups.items():
        if not group:
            continue
        left = max(60, int(deadline - time.monotonic()))
        code, text = brew(["upgrade", f"--{kind}", *group], left, NO_CLEANUP)
        out_all += text
        if code != 0 and failed_code is None:
            failed_code = code
    after = installed_versions(brew) or {}
    pkgs = [{"name": n, "before": before[n], "after": after.get(n)} for n in names]
    changed = [n for n in todo if after.get(n) not in (None, before[n])]
    if failed_code is not None or len(changed) < len(todo):
        why = "timed out" if failed_code is None and len(changed) < len(todo) else f"Homebrew exited with code {failed_code}"
        hint = " A cask that needs an administrator password, or whose app is running, cannot be upgraded by a background job." if re.search(r"password|sudo|is running|in use", out_all, re.IGNORECASE) else ""
        return JobResult("failed", f"The upgrade did not finish cleanly: {why}. {len(changed)} of {len(todo)} package(s) changed.{hint}{note}",
                         pkgs, out_all, False, retryable=transient(out_all) and not changed)  # fmt: skip
    extra = len(plan) - len(changed)
    return JobResult("succeeded", f"Upgraded {len(changed)} of {len(todo)} package(s)" + (f"; {extra} other package(s) came along as dependencies" if extra > 0 else "") + f".{note}",
                     pkgs, out_all, False)  # fmt: skip


# ---------------------------------------------------------------- Apple Software Update

_NEEDS_PASSWORD = re.compile(r"password|authenticat|authoriz|credential|--user|--stdin|secure token", re.IGNORECASE)
_BAD_OPTION = re.compile(r"unknown option|unrecognized option|illegal option|invalid option|^usage:", re.IGNORECASE | re.MULTILINE)


def _listing(run: Runner) -> tuple[dict[str, object] | None, str]:
    code, out = run([SOFTWAREUPDATE, "-l"], timeout=PLAN_TIMEOUT)
    items = updates_collector.parse_softwareupdate(out if code == 0 else None)
    if items is None:
        return None, out
    return {u.name: u for u in items}, out


def install_apple_updates(
    spec: JobSpec, *, run: Runner = run_capture, machine: Callable[[], str] = platform.machine
) -> JobResult:
    if spec.kind != "install_apple_updates":
        return JobResult("failed", f"Refused: this agent cannot run a {spec.kind!r} job as an Apple Software Update job.")
    names = list(spec.packages)
    listed, out = _listing(run)
    if listed is None:
        return JobResult("failed", "Software Update could not list what is waiting (" + _tail(out, 200).strip().replace("\n", " ") + "). Nothing was changed.",
                         output=_tail(out), retryable=transient(out))  # fmt: skip
    todo = [n for n in names if n in listed]
    gone = [n for n in names if n not in listed]
    if not todo:
        return JobResult("succeeded", "Nothing to do: Software Update no longer lists the named update(s) (already installed?).",
                         [{"name": n[:100], "before": None, "after": "not listed"} for n in names], out)  # fmt: skip
    arm = machine() == "arm64"
    system_updates = [n for n in todo if n.lower().startswith("macos")]
    warn = ""
    if system_updates and arm:
        warn = " Apple silicon Macs need an administrator's password to install macOS updates, which a background job does not have, so this will probably fail; install it from System Settings > Software Update."
    note = f" No longer listed, left alone: {', '.join(g[:60] for g in gone[:10])}." if gone else ""
    needs_restart = {n: bool(getattr(listed[n], "reboot", False)) for n in todo}
    if spec.dry_run:
        what = "; ".join(f"{getattr(listed[n], 'title', n)} {getattr(listed[n], 'available_version', '')}".strip() + (" (needs a restart)" if needs_restart[n] else "") for n in todo)
        return JobResult("succeeded", f"Preview only, nothing was changed. Software Update would install: {what}.{warn}{note}",
                         [{"name": n[:100], "before": "waiting", "after": None} for n in names], out, any(needs_restart.values()))  # fmt: skip

    deadline = time.monotonic() + TIMEOUT_SECONDS
    log_all, results = "", {}
    for label in todo:
        left = max(60, int(deadline - time.monotonic()))
        code, text = run([SOFTWAREUPDATE, "-i", label, "--agree-to-license"], timeout=left)
        if code not in (0, None) and _BAD_OPTION.search(text):  # an older macOS does not know --agree-to-license
            code, text = run([SOFTWAREUPDATE, "-i", label], timeout=left)
        log_all += f"$ softwareupdate -i {label}\n{text}\n"
        results[label] = (code, text)
    after, _ = _listing(run)
    after = after or {}
    pkgs, ok, restart_needed = [], [], False
    for label in todo:
        code, text = results[label]
        gone_now = label not in after
        done = code == 0 and (gone_now or needs_restart[label])
        if done and (needs_restart[label] or not gone_now):
            restart_needed = True
        if done:
            ok.append(label)
        state = "installed" if gone_now and code == 0 else "downloaded, restart needed to finish" if done else "not installed"
        pkgs.append({"name": label[:100], "before": "waiting", "after": state})
    if len(ok) < len(todo):
        failed_text = " ".join(results[n][1] for n in todo if n not in ok)
        hint = " This Mac asks for an administrator's password for that update, which a background job cannot give; install it from System Settings > Software Update." if _NEEDS_PASSWORD.search(failed_text) else ""
        return JobResult("failed", f"Installed {len(ok)} of {len(todo)} update(s).{hint}{note}", pkgs, log_all, restart_needed,
                         retryable=transient(failed_text) and not ok)  # fmt: skip
    return JobResult("succeeded", f"Installed {len(ok)} of {len(todo)} update(s)" + ("; a restart is needed to finish" if restart_needed else "") + f".{note}",
                     pkgs, log_all, restart_needed)  # fmt: skip


def execute(spec: JobSpec, **kw) -> JobResult:
    """What the Mac agent runs for a verified job."""
    if spec.kind == "brew_upgrade":
        return brew_upgrade(spec, **kw)
    if spec.kind == "install_apple_updates":
        return install_apple_updates(spec, **kw)
    return JobResult("failed", f"Refused: Mac agents cannot run {spec.kind!r} jobs yet.")


# ---------------------------------------------------------------- restarting (only after 'allow-jobs --allow-reboot')

RESTART_MINUTES = 10


def restart(run: Runner = run_capture) -> tuple[bool, str]:
    """Schedule a restart in ten minutes with a message on screen. `sudo shutdown -c`... macOS has no cancel for
    `shutdown`; `sudo killall shutdown` stops a pending one."""
    code, out = run(
        ["/sbin/shutdown", "-r", f"+{RESTART_MINUTES}", "VRAS: restarting to finish installing updates. Run 'sudo killall shutdown' to cancel."],
        timeout=30,
    )  # fmt: skip
    return code == 0, _tail(out, 200).strip()


# ---------------------------------------------------------------- the 5-minute timer (launchd)

LABEL = "com.vras.agent.jobs"
PLIST_DIR = Path("/Library/LaunchDaemons")
AGENT_PATH = "/usr/local/bin/vras-agent"

_PLIST = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe}</string>
    <string>jobs</string>
  </array>
  <key>StartInterval</key><integer>300</integer>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key><string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
  </dict>
  <key>StandardOutPath</key><string>/var/log/vras-agent.log</string>
  <key>StandardErrorPath</key><string>/var/log/vras-agent.log</string>
  <key>ProcessType</key><string>Background</string>
</dict>
</plist>
"""


def _launchctl(*args: str) -> bool:
    try:
        return subprocess.run(["/bin/launchctl", *args], check=False, capture_output=True, timeout=60).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _exe() -> str:
    return sys.executable if getattr(sys, "frozen", False) else AGENT_PATH


def install_timer(plist_dir: Path = PLIST_DIR, launchctl: Callable[..., bool] = _launchctl, exe: str | None = None) -> bool:
    """Write and start the 5-minute poll. False when launchd is not there (the owner can run `vras-agent jobs` by hand)."""
    if not plist_dir.is_dir():
        return False
    plist = plist_dir / f"{LABEL}.plist"
    plist.write_text(_PLIST.format(label=LABEL, exe=exe or _exe()), encoding="utf-8")
    try:
        os.chmod(plist, 0o644)
    except OSError:
        pass
    launchctl("bootout", f"system/{LABEL}")  # a restart of an already loaded job
    return launchctl("bootstrap", "system", str(plist))


def remove_timer(plist_dir: Path = PLIST_DIR, launchctl: Callable[..., bool] = _launchctl) -> None:
    launchctl("bootout", f"system/{LABEL}")
    try:
        (plist_dir / f"{LABEL}.plist").unlink()
    except OSError:
        pass


def is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


__all__ = ["brew_upgrade", "install_apple_updates", "execute", "restart", "install_timer", "remove_timer", "is_root", "MAC_KINDS"]
