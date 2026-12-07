"""npm packages installed globally (agent 0.13.0): read from the folders npm itself uses, without running npm.

Only `<folder>/<package>/package.json` (and `<folder>/@scope/<package>/package.json`) is opened, for a short list of
well-known global folders, plus each user's nvm and ~/.npm-global folders. Symbolic links (packages linked for
development) and files over 1 MB are skipped. Nothing is executed, so it works the same as the system account.
"""
from __future__ import annotations

import glob
import json
import os
import sys
from pathlib import Path

from agent.shared.models import Package

MAX_PACKAGES = 2000
MAX_JSON_BYTES = 1_000_000


def global_roots(platform: str | None = None) -> list[Path]:
    platform = platform or sys.platform
    patterns: list[str]
    if platform == "win32":
        pf, pf86 = os.environ.get("ProgramFiles", r"C:\Program Files"), os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        drive = os.environ.get("SystemDrive", "C:")
        patterns = [
            pf + r"\nodejs\node_modules", pf86 + r"\nodejs\node_modules",
            drive + r"\Users\*\AppData\Roaming\npm\node_modules",
            drive + r"\Users\*\AppData\Local\nvm\*\node_modules",
        ]
    else:
        patterns = [
            "/usr/lib/node_modules", "/usr/local/lib/node_modules", "/opt/homebrew/lib/node_modules",
            "/opt/local/lib/node_modules",
            "/home/*/.npm-global/lib/node_modules", "/home/*/.nvm/versions/node/*/lib/node_modules",
            "/root/.npm-global/lib/node_modules", "/root/.nvm/versions/node/*/lib/node_modules",
            "/Users/*/.npm-global/lib/node_modules", "/Users/*/.nvm/versions/node/*/lib/node_modules",
        ]
    found: list[Path] = []
    for pattern in patterns:
        for hit in sorted(glob.glob(pattern)):
            p = Path(hit)
            if p.is_dir() and not p.is_symlink():
                found.append(p)
    return found


def _read(package_dir: Path) -> Package | None:
    manifest = package_dir / "package.json"
    try:
        if package_dir.is_symlink() or manifest.is_symlink() or manifest.stat().st_size > MAX_JSON_BYTES:
            return None
        data = json.loads(manifest.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    name, version = data.get("name"), data.get("version")
    if not isinstance(name, str) or not isinstance(version, str) or not name.strip() or not version.strip():
        return None
    return Package(name.strip(), version.strip(), "npm")


def collect(roots: list[Path] | None = None) -> list[Package]:
    packages: list[Package] = []
    for root in roots if roots is not None else global_roots():
        try:
            names = sorted(os.listdir(root))
        except OSError:
            continue
        for entry in names:
            if entry.startswith("."):
                continue
            targets = [root / entry]
            if entry.startswith("@"):
                try:
                    targets = [root / entry / sub for sub in sorted(os.listdir(root / entry))]
                except OSError:
                    continue
            for target in targets:
                pkg = _read(target)
                if pkg:
                    packages.append(pkg)
                if len(packages) >= MAX_PACKAGES:
                    return packages
    return packages
