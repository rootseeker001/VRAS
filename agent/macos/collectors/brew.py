"""Homebrew formulae and casks (read-only), from `brew info --json=v2 --installed`.

Casks are reported with install_source "brew" too: `brew upgrade NAME` is the same command for both. The app bundles
that casks install are remembered in CASK_APPS so the apps collector does not list the same program twice.
Needs a real Mac to prove end to end: parsing is unit-tested with captured sample output.
"""
from __future__ import annotations

import json
import logging
import re

from agent.macos import brewctl
from agent.shared.models import Package

log = logging.getLogger(__name__)

CASK_APPS: set[str] = set()  # lower-case bundle names ("firefox.app"), filled by collect()
_STARTS_LIKE_VERSION = re.compile(r"^v?\d")


def _version(raw) -> str | None:
    """'4.38.1,123456' -> '4.38.1' (casks append a build number after a comma); anything that does not start like a number ('latest', 'HEAD-abc123') means nothing."""
    text = str(raw or "").split(",", 1)[0].strip()
    return text if text and _STARTS_LIKE_VERSION.match(text) else None


def _formula_version(item: dict) -> str | None:
    installed = [i for i in item.get("installed") or [] if isinstance(i, dict) and i.get("version")]
    if not installed:
        return None
    linked = str(item.get("linked_keg") or "")
    for entry in installed:
        if str(entry["version"]) == linked:
            return _version(entry["version"])
    return _version(installed[-1]["version"])


def _cask_apps(item: dict) -> set[str]:
    found: set[str] = set()
    for art in item.get("artifacts") or []:
        if not isinstance(art, dict):
            continue
        for app in art.get("app") or []:
            target = app.get("target") if isinstance(app, dict) else app
            if isinstance(target, str) and target.lower().endswith(".app"):
                found.add(target.rsplit("/", 1)[-1].lower())
    return found


def parse(output: str | None) -> tuple[list[Package], set[str]]:
    """(packages, cask app bundle names) from brew's JSON. Pure function, unit-tested."""
    if not output or not output.strip():
        return [], set()
    try:
        data = json.loads(output)
    except ValueError:
        log.warning("brew printed something that is not JSON")
        return [], set()
    if not isinstance(data, dict):
        return [], set()
    packages: list[Package] = []
    apps: set[str] = set()
    for item in data.get("formulae") or []:
        if isinstance(item, dict) and item.get("name"):
            version = _formula_version(item)
            if version:
                packages.append(Package(str(item["name"]), version, "brew"))
    for item in data.get("casks") or []:
        if not isinstance(item, dict) or not item.get("token"):
            continue
        version = _version(item.get("installed"))
        if version:
            packages.append(Package(str(item["token"]), version, "brew"))
            apps |= _cask_apps(item)
    return packages, apps


def collect() -> list[Package]:
    CASK_APPS.clear()
    out = brewctl.run(["info", "--json=v2", "--installed"], timeout=300)
    packages, apps = parse(out)
    CASK_APPS.update(apps)
    return packages
