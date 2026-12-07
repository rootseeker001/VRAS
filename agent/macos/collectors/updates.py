"""Updates a Mac says are waiting (read-only): Apple's Software Update and Homebrew.

`softwareupdate -l` only lists; nothing is downloaded or installed. It contacts Apple's update servers like the
Software Update pane does and can take a while, so the agent asks at most every 6 hours and otherwise sends nothing
(the server then keeps its last answer). `--dry-run` always looks.

Apple does not say which updates are security fixes, so the list is reported with security_known = False.
Homebrew's outdated formulae and casks are added to the same list (repo "brew"); they are only as fresh as the
Homebrew owner's last `brew update`. Returns None when Software Update could not be read, so the server never records
a false "nothing pending".

Needs a real Mac to prove end to end: the parsing is unit-tested with captured sample output.
"""
from __future__ import annotations

import json
import logging
import os
import re
import time
from pathlib import Path

from agent.macos import brewctl
from agent.macos.collectors import system
from agent.shared import config
from agent.shared.pending import PendingUpdate, UpdatesInfo
from agent.shared.proc import run_capture

log = logging.getLogger(__name__)

CHECK_EVERY_SECONDS = 6 * 3600
SEARCH_TIMEOUT = 600
MAX_BREW = 300

_LABEL = re.compile(r"^\*\s+Label:\s*(.+?)\s*$")
_DETAIL = re.compile(r"Title:\s*(?P<title>.*?),\s*Version:\s*(?P<version>[^,]*?),\s*Size:")
_ACTION = re.compile(r"Action:\s*(restart|shut ?down)", re.IGNORECASE)
_NOTHING = re.compile(r"No new software available", re.IGNORECASE)


def parse_softwareupdate(output: str | None, installed_macos: str | None = None) -> list[PendingUpdate] | None:
    """Items from `softwareupdate -l`; [] when it says nothing is waiting; None when the text is not understood."""
    if not output or not output.strip():
        return None
    items: list[PendingUpdate] = []
    lines = output.splitlines()
    for i, line in enumerate(lines):
        m = _LABEL.match(line.strip())
        if not m:
            continue
        label = " ".join(m[1].split())[:200]
        detail = _DETAIL.search(lines[i + 1]) if i + 1 < len(lines) else None
        title = " ".join(detail["title"].split())[:300] if detail else label
        version = (detail["version"].strip() if detail else "") or "update"
        is_os = label.lower().startswith("macos")
        items.append(
            PendingUpdate(
                name=label,
                available_version=version,
                installed_version=installed_macos if is_os else None,
                security=False,
                repo="softwareupdate",
                title=title,
                reboot=bool(_ACTION.search(lines[i + 1])) if i + 1 < len(lines) else None,
            )
        )
    if items:
        return items
    return [] if _NOTHING.search(output) else None


def parse_brew_outdated(output: str | None) -> list[PendingUpdate]:
    """Items from `brew outdated --json=v2`. Pure function, unit-tested; anything odd is just left out."""
    try:
        data = json.loads(output or "")
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    items: list[PendingUpdate] = []
    for kind in ("formulae", "casks"):
        for row in data.get(kind) or []:
            if not isinstance(row, dict) or not row.get("name") or not row.get("current_version"):
                continue
            installed = row.get("installed_versions")
            if isinstance(installed, list):
                installed = installed[-1] if installed else None
            items.append(
                PendingUpdate(
                    name=str(row["name"])[:200],
                    available_version=str(row["current_version"]).split(",", 1)[0][:100],
                    installed_version=str(installed).split(",", 1)[0][:100] if installed else None,
                    security=False,
                    repo="brew",
                )
            )
    return items[:MAX_BREW]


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
    if os.environ.get("VRAS_SKIP_UPDATE_CHECK"):  # for build servers: a CI runner has no Software Update worth asking
        return None
    now = time.time()
    if not force and not _due(now):
        return None  # asked recently: the server keeps what it has
    try:
        code, output = run_capture(["/usr/sbin/softwareupdate", "-l"], timeout=SEARCH_TIMEOUT)
        items = parse_softwareupdate(output if code == 0 else None, system.product_version())
        if items is None:
            log.warning("softwareupdate -l did not give a usable answer (exit %s)", code)
            return None
        extra = parse_brew_outdated(brewctl.run(["outdated", "--json=v2"], timeout=300))
    except Exception:  # noqa: BLE001 - the package list is the job, updates are a bonus
        log.exception("could not read waiting Mac updates; continuing without them")
        return None
    seen = {i.name for i in items}
    items.extend(u for u in extra if u.name not in seen)
    if not force:
        _remember(now)
    return UpdatesInfo("softwareupdate", items, security_known=False)
