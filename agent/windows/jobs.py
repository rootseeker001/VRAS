"""Windows side of update-now: install the named Windows updates, or upgrade the named apps with winget.

Two kinds of job, each doing one narrow thing:

install_windows_updates (packages are KB numbers such as KB5037771)
  Uses the built-in Windows Update Agent, the same engine as Settings > Windows Update. It searches for updates that
  are waiting, picks exactly the named ones, and REFUSES any update that wants the user to answer a question or
  that has a licence agreement nobody has accepted (we never accept a licence on someone's behalf). A preview only
  reports what would be installed. Otherwise it downloads and installs them and reports each one's result. It never
  restarts the machine; it only says whether a restart is needed.

winget_upgrade (packages are winget package ids such as Mozilla.Firefox)
  Only upgrades apps that are already installed and that winget lists as upgradable from the winget source. Runs
  `winget upgrade --id ID --exact` silently, one app at a time. Never installs a new app, never uninstalls.
  The person who runs 'allow-jobs' agrees to winget's package and source agreements for these upgrades.

install_software / remove_software (item 17; packages are winget package ids from the administrators' catalog)
  Installs with `winget install --id ID --exact --source winget --silent` and removes with
  `winget uninstall --id ID --exact --silent`, one program at a time. An app that is already there is left alone on
  install (never upgraded), and an app that is not there is left alone on removal. A preview reports what would
  happen (`winget show` for an install). winget removes only the program itself, never other apps. The result is
  judged by looking at what is installed afterwards, not only by winget's exit code. Installing means accepting
  the package's agreement on the machine's behalf, exactly as for winget upgrades above: the owner agreed when
  they ran 'allow-jobs'.

All kinds give up after 30 minutes. The names come from a signed job, are checked again here, and are passed to
PowerShell through an environment variable, never pasted into script text.

Needs a real Windows machine to prove end to end: the logic is unit-tested with captured sample output.
"""
from __future__ import annotations

import json
import logging
import os
import sys
from collections.abc import Callable
from pathlib import Path

from agent.shared import config, scriptrun
from agent.shared.jobs import KB_RE, SCRIPT_KIND, JobResult, JobSpec, transient
from agent.shared.proc import run_capture
from agent.windows import winget

log = logging.getLogger(__name__)

TIMEOUT_SECONDS = 1800
WUA_TIMEOUT_SECONDS = 3300  # a big cumulative update downloads and installs slowly; the scheduled task allows one hour in all
MARKER = "VRAS_RESULT:"
TASK_NAME = "VRAS Agent Jobs"
Runner = Callable[..., tuple[int | None, str]]

_WUA_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
try {
  $wanted = @($env:VRAS_KBS -split ',' | Where-Object { $_ })
  $dry = ($env:VRAS_DRYRUN -eq '1')
  $session  = New-Object -ComObject Microsoft.Update.Session
  $searcher = $session.CreateUpdateSearcher()
  $found    = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  $rows   = New-Object System.Collections.ArrayList
  $chosen = New-Object -ComObject Microsoft.Update.UpdateColl
  foreach ($kb in $wanted) {
    $match = $null
    foreach ($u in $found.Updates) {
      if (@($u.KBArticleIDs | ForEach-Object { "KB$_" }) -contains $kb) { $match = $u; break }
    }
    $row = [ordered]@{ kb = $kb; title = ''; state = 'not_found'; code = $null; hresult = $null }
    if ($match) {
      $row.title = [string]$match.Title
      if ($match.InstallationBehavior.CanRequestUserInput) { $row.state = 'needs_input' }
      elseif (-not $match.EulaAccepted) { $row.state = 'eula' }
      else { $row.state = 'planned'; [void]$chosen.Add($match) }
    }
    [void]$rows.Add($row)
  }
  $reboot = $false
  if (-not $dry -and $chosen.Count -gt 0) {
    $downloader = $session.CreateUpdateDownloader()
    $downloader.Updates = $chosen
    [void]$downloader.Download()
    $ready = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $chosen) { if ($u.IsDownloaded) { [void]$ready.Add($u) } else {
      foreach ($r in $rows) { if ($r.title -eq [string]$u.Title -and $r.state -eq 'planned') { $r.state = 'download_failed' } } } }
    if ($ready.Count -gt 0) {
      $installer = $session.CreateUpdateInstaller()
      $installer.Updates = $ready
      $installer.AllowSourcePrompts = $false
      $installer.ForceQuiet = $true
      $res = $installer.Install()
      $reboot = [bool]$res.RebootRequired
      for ($i = 0; $i -lt $ready.Count; $i++) {
        $one = $res.GetUpdateResult($i)
        foreach ($r in $rows) { if ($r.title -eq [string]$ready.Item($i).Title -and $r.state -eq 'planned') {
          $r.state = 'installed'; $r.code = [int]$one.ResultCode; $r.hresult = [int]$one.HResult } }
      }
    }
  }
  $out = [pscustomobject]@{ rows = @($rows); reboot = $reboot; dry = $dry }
  Write-Output ("VRAS_RESULT:" + ($out | ConvertTo-Json -Compress -Depth 4))
} catch {
  [Console]::Error.WriteLine($_.Exception.Message)
  exit 1
}
"""

# WUA ResultCode: 2 = succeeded, 3 = succeeded with errors, 4 = failed, 5 = aborted
_OK_CODES = {2}
_STATE_TEXT = {
    "not_found": "is not waiting on this machine (already installed, hidden or withdrawn)",
    "needs_input": "needs someone to answer a question, so it cannot be installed unattended",
    "eula": "has a licence agreement nobody has accepted; accept it in Windows Update first",
    "download_failed": "could not be downloaded",
}


def parse_wua_result(output: str) -> dict | None:
    """Find the marker line in the script's output and read its JSON. None = the script did not finish."""
    for line in reversed((output or "").splitlines()):
        line = line.strip()
        if line.startswith(MARKER):
            try:
                data = json.loads(line[len(MARKER) :])
            except ValueError:
                return None
            return data if isinstance(data, dict) and isinstance(data.get("rows"), list) else None
    return None


def _as_rows(data: dict) -> list[dict]:
    return [r for r in data["rows"] if isinstance(r, dict)]  # PowerShell turns a one-item list into a plain object


def install_updates(spec: JobSpec, *, run: Runner = run_capture, powershell: str = "powershell.exe") -> JobResult:
    if spec.kind != "install_windows_updates":
        return JobResult("failed", f"Refused: this is not a Windows-update job ({spec.kind!r}).")
    if not all(KB_RE.match(k) for k in spec.packages):  # verify() checked already; this is the last line of defence
        return JobResult("failed", "Refused: a name is not a KB number.")
    env = {"VRAS_KBS": ",".join(spec.packages), "VRAS_DRYRUN": "1" if spec.dry_run else "0"}
    code, out = run(
        [powershell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", _WUA_SCRIPT],
        timeout=WUA_TIMEOUT_SECONDS, env=env,
    )  # fmt: skip
    data = parse_wua_result(out)
    if data is None:
        why = "ran out of time" if code is None else f"exited with code {code}"
        more = " Windows may still be finishing the update in the background: look at Settings > Windows Update > View update history on the machine, and the next report will show whether it is still waiting." if code is None and not spec.dry_run else ""
        return JobResult("failed", f"The Windows Update step {why} and gave no result. Nothing is known to have changed.{more}", output=out)
    rows = _as_rows(data)
    names = list(spec.packages)
    by_kb = {str(r.get("kb")): r for r in rows}
    packages: list[dict] = []
    problems: list[str] = []
    done = 0
    for kb in names:
        r = by_kb.get(kb, {"state": "not_found"})
        state, rc = r.get("state"), r.get("code")
        if state == "installed" and rc in _OK_CODES:
            done += 1
            packages.append({"name": kb, "before": "waiting", "after": "installed"})
        elif state == "installed":
            problems.append(f"{kb} finished with Windows Update result {rc} (code {r.get('hresult')})")
            packages.append({"name": kb, "before": "waiting", "after": "failed"})
        elif state == "planned":  # only seen in a preview
            packages.append({"name": kb, "before": "waiting", "after": None})
        else:
            problems.append(f"{kb} {_STATE_TEXT.get(state, 'was not handled')}")
            packages.append({"name": kb, "before": "waiting" if state != "not_found" else None, "after": None})
    reboot = bool(data.get("reboot")) if not spec.dry_run else None
    if spec.dry_run:
        planned = [kb for kb in names if by_kb.get(kb, {}).get("state") == "planned"]
        text = f"Preview only, nothing was changed. Would install {len(planned)} of {len(names)}: {', '.join(planned) or 'none'}."
        if problems:
            text += " Could not be installed: " + "; ".join(problems)
        return JobResult("succeeded" if planned else "failed", text, packages, out)
    if problems:
        only_downloads = all(by_kb.get(kb, {}).get("state") in ("installed", "download_failed") for kb in names) and any(
            by_kb.get(kb, {}).get("state") == "download_failed" for kb in names
        ) and not any(by_kb.get(kb, {}).get("state") == "installed" and by_kb[kb].get("code") not in _OK_CODES for kb in names)
        return JobResult("failed", f"Installed {done} of {len(names)}. " + "; ".join(problems) + ".", packages, out, reboot,
                         retryable=only_downloads)  # fmt: skip
    return JobResult("succeeded", f"Installed {done} of {len(names)} update(s)." + (" A restart is needed to finish." if reboot else ""), packages, out, reboot)


def winget_upgrade(spec: JobSpec, *, run: Runner = run_capture, find: Callable[[], str | None] = winget.find_winget) -> JobResult:
    if spec.kind != "winget_upgrade":
        return JobResult("failed", f"Refused: this is not a winget job ({spec.kind!r}).")
    if not all(winget.ID_RE.match(p) for p in spec.packages):
        return JobResult("failed", "Refused: a name is not a plain package id.")
    exe = find()
    if not exe:
        return JobResult("failed", "winget was not found on this machine (it comes with the App Installer from Microsoft).")
    why: list[str] = []
    upgradable = winget.list_upgrades(exe, run, diag=why)
    if upgradable is None:
        return JobResult("failed", "Could not read winget's list of upgrades, so nothing was changed." + (f" ({why[0]}; program: {exe})" if why else ""))
    plan = {row.id.lower(): row for row in upgradable}
    names = list(spec.packages)
    missing = [n for n in names if n.lower() not in plan]
    ready = [n for n in names if n.lower() in plan]
    packages = [{"name": n, "before": plan[n.lower()].version if n.lower() in plan else None, "after": None} for n in names]
    if not ready:
        return JobResult("succeeded", "Nothing to do: winget lists no upgrade for " + ", ".join(missing[:10]) + ".", packages)
    if spec.dry_run:
        text = "Preview only, nothing was changed. Would upgrade: " + "; ".join(f"{n} {plan[n.lower()].version} -> {plan[n.lower()].available}" for n in ready)
        if missing:
            text += ". No upgrade listed for: " + ", ".join(missing[:10])
        return JobResult("succeeded", text[:500], packages)
    failed: list[str] = []
    log_out = ""
    for n in ready:
        code, out = run(
            [exe, "upgrade", "--id", n, "--exact", "--source", "winget", "--silent", "--accept-package-agreements", *winget.COMMON_ARGS],
            timeout=TIMEOUT_SECONDS,
        )  # fmt: skip
        log_out += f"\n== {n} ==\n{out[-1500:]}"
        if code != 0:
            failed.append(f"{n} ({'timed out' if code is None else f'exit {code & 0xFFFFFFFF:#x}'})")
    changed = 0
    for i, n in enumerate(names):
        if n in missing:
            continue
        after = winget.installed_version(exe, n, run)
        packages[i]["after"] = after
        if after and after != packages[i]["before"]:
            changed += 1
    note = f" No upgrade listed for: {', '.join(missing[:10])}." if missing else ""
    if failed:
        return JobResult("failed", f"{changed} of {len(ready)} app(s) upgraded. winget failed for: {', '.join(failed)}.{note}", packages, log_out,
                         retryable=transient(log_out) and not changed)  # fmt: skip
    return JobResult("succeeded", f"Upgraded {changed} of {len(ready)} app(s).{note}", packages, log_out)


# winget exit codes that mean "done, but Windows wants a restart to finish"
_REBOOT_CODES = {0x8A150109, 0x8A15010A}


def _exit_text(code: int | None) -> str:
    return "timed out" if code is None else f"exit {code & 0xFFFFFFFF:#x}"


def winget_software(spec: JobSpec, *, run: Runner = run_capture, find: Callable[[], str | None] = winget.find_winget) -> JobResult:
    action = {"install_software": "install", "remove_software": "remove"}.get(spec.kind)
    if action is None:
        return JobResult("failed", f"Refused: this is not a software job ({spec.kind!r}).")
    if not all(winget.ID_RE.match(p) for p in spec.packages):
        return JobResult("failed", "Refused: a name is not a plain package id.")
    exe = find()
    if not exe:
        return JobResult("failed", "winget was not found on this machine (it comes with the App Installer from Microsoft).")
    names = list(spec.packages)
    before = {n: winget.installed_version(exe, n, run) for n in names}
    want_present = action == "install"
    todo = [n for n in names if (before[n] is None) == want_present]
    left = [n for n in names if n not in todo]
    rows = [{"name": n, "before": before[n], "after": before[n]} for n in names]
    if not todo:
        why = "already installed" if want_present else "not installed on this machine"
        return JobResult("succeeded", f"Nothing to do: {', '.join(left[:10])} {'is' if len(left) == 1 else 'are'} {why}.", rows)
    note = f" Left alone ({'already installed' if want_present else 'not installed'}): {', '.join(left[:10])}." if left else ""
    if spec.dry_run:
        if action == "install":
            missing = []
            for n in todo:
                code, _ = run([exe, "show", "--id", n, "--exact", "--source", "winget", *winget.COMMON_ARGS], timeout=120)
                if code != 0:
                    missing.append(n)
            if missing:
                return JobResult("failed", f"Refused: winget does not know {', '.join(missing[:10])}. Nothing was changed.{note}", rows)
        verb = "install" if action == "install" else "remove"
        return JobResult("succeeded", f"Preview only, nothing was changed. This would {verb} {', '.join(todo[:10])}.{note}", rows)
    log_out = ""
    reboot = False
    for n in todo:
        if action == "install":
            cmd = [exe, "install", "--id", n, "--exact", "--source", "winget", "--silent", "--accept-package-agreements", *winget.COMMON_ARGS]
        else:
            cmd = [exe, "uninstall", "--id", n, "--exact", "--silent", *winget.COMMON_ARGS]
        code, out = run(cmd, timeout=TIMEOUT_SECONDS)
        log_out += f"\n== {n} ({_exit_text(code)}) ==\n{out[-1500:]}"
        if code is not None and (code & 0xFFFFFFFF) in _REBOOT_CODES:
            reboot = True
    after = {n: winget.installed_version(exe, n, run) for n in names}
    rows = [{"name": n, "before": before[n], "after": after[n]} for n in names]
    done = [n for n in todo if (after[n] is not None) == want_present]
    failed = [n for n in todo if n not in done]
    past = "Installed" if want_present else "Removed"
    if failed:
        return JobResult("failed", f"{past} {len(done)} of {len(todo)} app(s). It did not work for: {', '.join(failed[:10])}.{note}", rows, log_out,
                         retryable=transient(log_out) and not done)  # fmt: skip
    return JobResult("succeeded", f"{past} {len(done)} of {len(todo)} app(s)." + (" A restart is needed to finish." if reboot else "") + note, rows, log_out,
                     True if reboot else None)  # fmt: skip


def _powershell_exe() -> str:
    root = os.environ.get("SystemRoot", r"C:\Windows")
    return str(Path(root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe")


# The syntax check: the PowerShell parser reads the file and reports its errors; nothing in the file is executed.
# The path is one we made ourselves (a fresh private folder), written as a quoted string with any quote doubled.
def _parse_check(path: Path) -> str:
    quoted = str(path).replace("'", "''")
    return (
        "$e = $null; $t = $null; "
        f"[void][System.Management.Automation.Language.Parser]::ParseFile('{quoted}', [ref]$t, [ref]$e); "
        "if ($e -and $e.Count -gt 0) { $e | ForEach-Object { 'Line ' + $_.Extent.StartLineNumber + ': ' + $_.Message }; exit 1 }; exit 0"
    )


def _script_env() -> dict[str, str]:
    root = os.environ.get("SystemRoot", r"C:\Windows")
    return {"SystemRoot": root, "windir": root, "PATH": rf"{root}\System32;{root};{root}\System32\Wbem;{root}\System32\WindowsPowerShell\v1.0",
            "ProgramData": os.environ.get("ProgramData", r"C:\ProgramData"), "TEMP": os.environ.get("TEMP", rf"{root}\Temp")}  # fmt: skip


def script_platform() -> scriptrun.Platform:
    exe = _powershell_exe()
    return scriptrun.Platform(
        shell="powershell",
        suffix=".ps1",
        command=lambda path: [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(path)],
        check=lambda path: [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", _parse_check(path)],
        env=_script_env,
    )


def run_script(spec: JobSpec, *, workdir: Path | None = None, **kw) -> JobResult:
    """Run (or only syntax-check) a saved PowerShell script: see agent/shared/scriptrun.py for the rules."""
    return scriptrun.run(spec, script_platform(), workdir or config.default_path().parent / "scripts", **kw)


def execute(spec: JobSpec) -> JobResult:
    if spec.kind == SCRIPT_KIND:
        return run_script(spec)
    if spec.kind == "install_windows_updates":
        return install_updates(spec)
    if spec.kind == "winget_upgrade":
        return winget_upgrade(spec)
    if spec.kind in ("install_software", "remove_software"):
        return winget_software(spec)
    return JobResult("failed", f"Refused: this is a Windows machine and cannot run a {spec.kind!r} job.")


# ---- restarting (only when the owner allowed it with 'allow-jobs --allow-reboot') ----

RESTART_SECONDS = 600


def restart(run: Runner = run_capture) -> tuple[bool, str]:
    """Schedule a restart in ten minutes with a message on screen. `shutdown /a` cancels it."""
    code, out = run(
        ["shutdown.exe", "/r", "/t", str(RESTART_SECONDS), "/d", "p:2:17", "/c",
         "VRAS: restarting to finish installing updates. Run 'shutdown /a' to cancel."],
        timeout=30,
    )  # fmt: skip
    return code == 0, (out or "").strip()[-200:]


# ---- the 5-minute timer ----

_TASK_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$a = New-ScheduledTaskAction -Execute $env:VRAS_EXE -Argument $env:VRAS_ARGS
$t = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Days 3650)
$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$s = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 1)
Register-ScheduledTask -TaskName $env:VRAS_TASK -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null
"""
_REMOVE_SCRIPT = r"""
if (Get-ScheduledTask -TaskName $env:VRAS_TASK -ErrorAction SilentlyContinue) {
  Stop-ScheduledTask -TaskName $env:VRAS_TASK -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskName $env:VRAS_TASK -Confirm:$false
}
"""


def _task_command() -> tuple[str, str]:
    if getattr(sys, "frozen", False):
        return sys.executable, "jobs"
    return sys.executable, "-m agent.windows.agent jobs"  # running from source (development)


def _powershell(script: str, env: dict[str, str], run: Runner) -> bool:
    code, _ = run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script], timeout=120, env=env)
    return code == 0


def install_timer(run: Runner = run_capture) -> bool:
    exe, args = _task_command()
    return _powershell(_TASK_SCRIPT, {"VRAS_EXE": exe, "VRAS_ARGS": args, "VRAS_TASK": TASK_NAME}, run)


def remove_timer(run: Runner = run_capture) -> None:
    _powershell(_REMOVE_SCRIPT, {"VRAS_TASK": TASK_NAME}, run)


def is_admin() -> bool:
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        return os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() == 0
