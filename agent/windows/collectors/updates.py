"""Updates Windows says are waiting, from the built-in Windows Update Agent (read-only).

One PowerShell call asks `Microsoft.Update.Session` for software updates that are neither installed nor hidden.
Nothing is downloaded or installed. The search contacts the machine's own update source (Microsoft, or the
company's WSUS server), just like pressing "Check for updates", and can take a minute, so the agent asks at most
every 6 hours and otherwise sends nothing (the server then keeps its last answer). `--dry-run` always looks.

Apps winget says can be upgraded are added to the same list (marked repo "winget"); they are never counted as
security updates because winget does not say.

Definition updates (Defender signatures) and drivers are left out: they change daily or are not security fixes
and would bury the updates that matter. Returns None when the search failed (offline, service stopped), so the
server never records a false "nothing pending".

Needs a real Windows machine to prove end to end: the parsing is unit-tested with captured sample output.
"""
from __future__ import annotations

import json
import logging
import re
import time
from pathlib import Path

from agent.shared import config
from agent.shared.pending import PendingUpdate, UpdatesInfo
from agent.shared.proc import run_command
from agent.windows import winget

log = logging.getLogger(__name__)

CHECK_EVERY_SECONDS = 6 * 3600
SEARCH_TIMEOUT = 600

_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
try {
  $session  = New-Object -ComObject Microsoft.Update.Session
  $searcher = $session.CreateUpdateSearcher()
  $result   = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  if ($result.ResultCode -ne 2 -and $result.ResultCode -ne 3) { throw "search result code $($result.ResultCode)" }
  $items = @()
  foreach ($u in $result.Updates) {
    $items += [pscustomobject]@{
      id         = $u.Identity.UpdateID
      title      = $u.Title
      kb         = @($u.KBArticleIDs | ForEach-Object { "$_" })
      severity   = $u.MsrcSeverity
      cves       = @($u.CveIDs | ForEach-Object { "$_" })
      categories = @($u.Categories | ForEach-Object { $_.Name })
      reboot     = ($u.InstallationBehavior.RebootBehavior -gt 0)
    }
  }
  [pscustomobject]@{ items = $items } | ConvertTo-Json -Compress -Depth 4
} catch {
  [Console]::Error.WriteLine($_.Exception.Message)
  exit 1
}
"""

_KB = re.compile(r"^\d{4,9}$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
_SEVERITIES = {"critical": "Critical", "important": "Important", "moderate": "Moderate", "low": "Low"}
_SKIPPED_CATEGORIES = {"definition updates", "drivers"}


def _as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]  # PowerShell turns one-item lists into plain values


def parse_wua(output: str | None) -> UpdatesInfo | None:
    """Turn the PowerShell JSON into UpdatesInfo (pure function, unit-tested). None = not understood."""
    if not output or not output.strip():
        return None
    try:
        data = json.loads(output)
    except ValueError:
        log.warning("Windows Update query printed something that is not JSON")
        return None
    if not isinstance(data, dict):
        return None
    found: dict[str, PendingUpdate] = {}
    for raw in _as_list(data.get("items")):
        if not isinstance(raw, dict):
            continue
        categories = {str(c).strip().lower() for c in _as_list(raw.get("categories")) if c}
        if categories & _SKIPPED_CATEGORIES:
            continue
        title = " ".join(str(raw.get("title") or "").split())[:300] or None
        kbs = [str(k).strip() for k in _as_list(raw.get("kb")) if k and _KB.match(str(k).strip())]
        kb = f"KB{kbs[0]}" if kbs else None
        name = kb or (title[:200] if title else None)
        if not name:
            continue
        severity = _SEVERITIES.get(str(raw.get("severity") or "").strip().lower())
        cves = sorted({str(c).strip().upper() for c in _as_list(raw.get("cves")) if c and _CVE.match(str(c).strip())})[:50]
        security = "security updates" in categories or severity is not None or bool(cves)
        update = PendingUpdate(
            name=name,
            available_version=kb or "update",
            security=security,
            title=title,
            severity=severity,
            cve_ids=cves,
            reboot=raw["reboot"] if isinstance(raw.get("reboot"), bool) else None,
        )
        found.setdefault(name, update)
    return UpdatesInfo("wua", list(found.values()), security_known=True)


def _state_file() -> Path:
    return config.default_path().with_name("last_update_check")


def _due(now: float) -> bool:
    try:
        last = float(_state_file().read_text().strip())
    except (OSError, ValueError):
        return True
    return not (0 <= now - last < CHECK_EVERY_SECONDS)  # a clock set back also counts as due


def _remember(now: float) -> None:
    try:
        _state_file().write_text(str(int(now)))
    except OSError:
        log.debug("could not record the time of the update check", exc_info=True)


def collect(force: bool = False) -> UpdatesInfo | None:
    now = time.time()
    if not force and not _due(now):
        return None  # asked recently: the server keeps what it has
    try:
        output = run_command(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", _SCRIPT],
            timeout=SEARCH_TIMEOUT,
        )
        info = parse_wua(output)
    except Exception:  # noqa: BLE001 - the package list is the job, updates are a bonus
        log.exception("could not read waiting Windows updates; continuing without them")
        return None
    if info is not None:
        info = _with_winget(info)
        if not force:
            _remember(now)
    return info


def _with_winget(info: UpdatesInfo) -> UpdatesInfo:
    """Add apps winget can upgrade to the same list (repo = 'winget'). Any trouble just leaves them out."""
    try:
        exe = winget.find_winget()
        rows = winget.list_upgrades(exe) if exe else None
    except Exception:  # noqa: BLE001 - winget is a bonus; never lose the Windows Update answer over it
        log.debug("could not read winget upgrades", exc_info=True)
        return info
    if not rows:
        return info
    seen = {item.name for item in info.items}
    extra = [
        PendingUpdate(
            name=row.id, available_version=row.available or "update", installed_version=row.version or None,
            security=False, repo="winget", title=row.name[:300] or None,
        )
        for row in rows[:200]
        if row.id not in seen
    ]  # fmt: skip
    return UpdatesInfo(info.manager, [*info.items, *extra], security_known=info.security_known)
