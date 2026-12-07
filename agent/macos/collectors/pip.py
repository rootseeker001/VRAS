"""Python packages on a Mac, from a real Python only.

/usr/bin/python3 on a Mac is a stub that, without Apple's Command Line Tools, pops up an install dialog instead of
running. So that one is used only when `xcode-select -p` says the tools are there; Homebrew's Pythons are always fine.
"""
from __future__ import annotations

import os
import shutil

from agent.linux.collectors import pip as linux_pip
from agent.shared.models import Package
from agent.shared.proc import run_command

CANDIDATES = ("/opt/homebrew/bin/python3", "/usr/local/bin/python3")
APPLE_STUB = "/usr/bin/python3"


def find_python(candidates=CANDIDATES, tools_installed=None) -> str | None:
    for path in candidates:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    if tools_installed is None:
        tools_installed = run_command(["/usr/bin/xcode-select", "-p"], timeout=10) is not None
    if tools_installed and os.path.isfile(APPLE_STUB):
        return APPLE_STUB
    return shutil.which("python3") if tools_installed else None


def collect() -> list[Package]:
    python = find_python()
    if not python:
        return []
    out = run_command([python, "-m", "pip", "list", "--format=json", "--disable-pip-version-check"])
    return linux_pip.parse(out) if out else []
