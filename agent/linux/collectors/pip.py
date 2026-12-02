"""Python packages in the system interpreter's environment.

Gotcha: when the agent is frozen with PyInstaller, sys.executable is the
agent binary itself -- NOT a Python. So we must look up python3 on PATH
instead of using sys.executable.
"""
from __future__ import annotations

import json
import shutil

from agent.shared.models import Package
from agent.shared.proc import run_command


def parse(output: str) -> list[Package]:
    try:
        items = json.loads(output)
    except ValueError:
        return []
    packages = []
    for item in items if isinstance(items, list) else []:
        if isinstance(item, dict) and item.get("name") and item.get("version"):
            packages.append(Package(item["name"], item["version"], "pip"))
    return packages


def collect() -> list[Package]:
    python = shutil.which("python3") or shutil.which("python")
    if not python:
        return []
    out = run_command([python, "-m", "pip", "list", "--format=json",
                       "--disable-pip-version-check"])
    return parse(out) if out else []
