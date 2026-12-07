"""Applications in /Applications (read-only), from each bundle's Info.plist.

Skipped: Apple's own apps (com.apple.*, updated with macOS) and apps a Homebrew cask installed (those are reported as
Homebrew packages, see brew.CASK_APPS). The vendor is guessed from the bundle identifier ("com.google.Chrome" ->
"google"); it only helps matching a program to the vulnerability database.
"""
from __future__ import annotations

import logging
import plistlib
import re
from collections.abc import Iterable
from pathlib import Path

from agent.macos.collectors import brew
from agent.shared.models import Package

log = logging.getLogger(__name__)

ROOTS = (Path("/Applications"),)
_TLDS = {"com", "org", "net", "io", "app", "co", "us", "de", "uk", "fr", "nl", "jp", "se", "ch", "ru", "cn", "dev", "ai"}
_HAS_DIGIT = re.compile(r"\d")
MAX_APPS = 2000


def vendor_from_bundle_id(bundle_id: str | None) -> str | None:
    parts = [p for p in (bundle_id or "").split(".") if p]
    if len(parts) >= 2 and parts[0].lower() in _TLDS:
        return parts[1].lower()
    return None


def parse_app(info: dict, folder_name: str) -> tuple[Package | None, str]:
    """(package, bundle id) for one Info.plist; the package is None when the app has no usable name or version."""
    bundle_id = str(info.get("CFBundleIdentifier") or "")
    name = str(info.get("CFBundleDisplayName") or info.get("CFBundleName") or folder_name.removesuffix(".app")).strip()
    version = str(info.get("CFBundleShortVersionString") or info.get("CFBundleVersion") or "").strip()
    if not name or not version or not _HAS_DIGIT.search(version):
        return None, bundle_id
    return Package(name, version, "app", vendor=vendor_from_bundle_id(bundle_id)), bundle_id


def _bundles(roots: Iterable[Path]) -> list[Path]:
    """Top-level .app folders and the ones inside plain sub-folders ("/Applications/Utilities", "Microsoft Office")."""
    found: list[Path] = []
    for root in roots:
        try:
            entries = sorted(root.iterdir())
        except OSError:
            continue
        for entry in entries:
            if entry.suffix == ".app":
                found.append(entry)
            elif entry.is_dir() and not entry.is_symlink():
                try:
                    found.extend(sorted(p for p in entry.iterdir() if p.suffix == ".app"))
                except OSError:
                    continue
    return found


def collect(roots: Iterable[Path] = ROOTS, cask_apps: set[str] | None = None) -> list[Package]:
    skip = brew.CASK_APPS if cask_apps is None else cask_apps
    packages: list[Package] = []
    for bundle in _bundles(roots)[:MAX_APPS]:
        if bundle.name.lower() in skip:
            continue
        try:
            with open(bundle / "Contents" / "Info.plist", "rb") as f:
                info = plistlib.load(f)
        except Exception:  # noqa: BLE001 - one unreadable app is not fatal
            log.debug("could not read %s", bundle, exc_info=True)
            continue
        if not isinstance(info, dict):
            continue
        package, bundle_id = parse_app(info, bundle.name)
        if package is None or bundle_id.lower().startswith("com.apple."):
            continue
        packages.append(package)
    return packages
