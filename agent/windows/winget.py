"""Shared winget helpers for Windows: find the program, run it, and read its text tables.

winget has no machine-readable output for `upgrade` or `list`, so we read the table it prints. The columns are found
from the header line (English output only; we ask for it with the invariant locale where winget allows). A table that
does not look as expected is treated as "could not read", never as "nothing to upgrade".

Limits, stated plainly: the agent runs as SYSTEM, which sees apps installed for the whole machine (the usual case for
Microsoft Store and MSI/EXE installers that ask for administrator rights) but not apps installed per user. Package
names written in wide (East Asian) characters can shift the columns; we skip a row whose Id does not look like an Id.
"""
from __future__ import annotations

import glob
import os
import re
import shutil
from collections.abc import Callable
from dataclasses import dataclass

from agent.shared.proc import run_capture

ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._\-]{0,99}$")
COMMON_ARGS = ["--accept-source-agreements", "--disable-interactivity"]
_SPINNER_ONLY = re.compile(r"^[\s\-\\|/]*$")
_HEADER_NAMES = ("Name", "Id", "Version", "Available", "Source")

Runner = Callable[..., tuple[int | None, str]]


@dataclass(frozen=True)
class Row:
    name: str
    id: str
    version: str
    available: str
    source: str


def find_winget(which: Callable[[str], str | None] = shutil.which, globber: Callable[[str], list[str]] = glob.glob) -> str | None:
    """winget lives in a per-user App Execution Alias that SYSTEM does not have, so fall back to the real file."""
    found = which("winget")
    if found:
        return found
    pattern = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "WindowsApps", "Microsoft.DesktopAppInstaller_*_*__8wekyb3d8bbwe", "winget.exe")
    candidates = sorted(globber(pattern))
    return candidates[-1] if candidates else None  # the newest version sorts last


def parse_table(output: str | None) -> list[Row] | None:
    """Read the table `winget upgrade` / `winget list` prints. None = no table found (an error, or not understood)."""
    if not output:
        return None
    lines = [ln.split("\r")[-1].rstrip() for ln in output.splitlines()]  # progress redraws use carriage returns
    header_at = None
    for i, line in enumerate(lines):
        if line.lstrip().startswith("Name") and " Id" in line and "Version" in line:
            header_at = i
            break
    if header_at is None:
        return None
    header = lines[header_at]
    # column starts: each header word begins a column; "Available" and "Source" are optional (list has no Available)
    starts: list[tuple[str, int]] = []
    for word in _HEADER_NAMES:
        pos = header.find(word) if word == "Name" else header.find(" " + word)
        if pos < 0:
            continue
        starts.append((word, pos if word == "Name" else pos + 1))
    starts.sort(key=lambda t: t[1])
    if not starts or starts[0][0] != "Name" or "Id" not in dict(starts) or "Version" not in dict(starts):
        return None
    rows: list[Row] = []
    body = lines[header_at + 1 :]
    if body and set(body[0].strip()) <= {"-"} and body[0].strip():
        body = body[1:]
    for line in body:
        if not line.strip() or _SPINNER_ONLY.match(line):
            if rows:
                break
            continue
        cells: dict[str, str] = {}
        for idx, (word, start) in enumerate(starts):
            end = starts[idx + 1][1] if idx + 1 < len(starts) else len(line)
            cells[word] = line[start:end].strip()
        if not ID_RE.match(cells.get("Id", "")):
            if rows:
                break  # the footer ("2 upgrades available.") or something else that is not a row
            continue
        rows.append(Row(cells.get("Name", ""), cells["Id"], cells.get("Version", "").lstrip("<> "), cells.get("Available", "").lstrip("<> "), cells.get("Source", "")))
    return rows


def _why(code: int | None, out: str | None) -> str:
    """A short reason for 'could not read': the exit code and the first lines winget printed (for the Jobs page)."""
    lines = [ln.split("\r")[-1].strip() for ln in (out or "").splitlines()]
    first = " / ".join(ln for ln in lines if ln and not _SPINNER_ONLY.match(ln))[:200]
    if code is None:
        return "winget did not finish or could not be started" + (f" ({first})" if first else "")
    return f"winget exit code {code}" + (f", it printed: {first}" if first else ", it printed nothing")


def list_upgrades(exe: str, run: Runner = run_capture, timeout: int = 300, diag: list[str] | None = None) -> list[Row] | None:
    """Apps that winget says have an upgrade, from the winget source only. None = could not tell.

    `diag`, when given, receives one line saying why it could not tell.
    """
    code, out = run([exe, "upgrade", "--source", "winget", *COMMON_ARGS], timeout=timeout)
    if code is None:
        if diag is not None:
            diag.append(_why(code, out))
        return None
    rows = parse_table(out)
    if rows is None:
        # winget prints "No installed package found matching input criteria." when everything is current
        if code == 0 and "no installed package" in out.lower():
            return []
        if diag is not None:
            diag.append(_why(code, out))
        return None
    return rows


def installed_version(exe: str, package_id: str, run: Runner = run_capture) -> str | None:
    code, out = run([exe, "list", "--id", package_id, "--exact", *COMMON_ARGS], timeout=120)
    rows = parse_table(out) if code is not None else None
    for row in rows or []:
        if row.id.lower() == package_id.lower():
            return row.version or None
    return None
