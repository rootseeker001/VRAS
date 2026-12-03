"""Installed Windows software from the registry 'Uninstall' keys.

This is the same data source as 'Apps & features' / 'Programs and Features'.
We deliberately do NOT use WMI's Win32_Product: querying it makes Windows
re-validate (and sometimes repair) every MSI package, which is slow and has
side effects -- unacceptable for a monitoring agent running on production boxes.

Both the 64-bit and 32-bit (WOW6432Node) views are read.
"""
from __future__ import annotations

import logging
from collections.abc import Iterable, Iterator

from agent.shared.models import Package

log = logging.getLogger(__name__)

UNINSTALL_PATHS = (
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
)
_FIELDS = ("DisplayName", "DisplayVersion", "Publisher", "SystemComponent",
           "ParentKeyName", "ReleaseType")
_UPDATE_TYPES = {"update", "security update", "hotfix", "update rollup", "service pack"}


def parse_entries(entries: Iterable[dict]) -> list[Package]:
    """Turn raw registry value dicts into Packages (pure function, unit-tested)."""
    packages = []
    for entry in entries:
        name = entry.get("DisplayName")
        version = entry.get("DisplayVersion")
        if not name or not version:
            continue
        if entry.get("SystemComponent") == 1:  # hidden from Apps & features
            continue
        if entry.get("ParentKeyName"):  # a patch belonging to another product
            continue
        if str(entry.get("ReleaseType", "")).lower() in _UPDATE_TYPES:
            continue
        packages.append(Package(str(name), str(version), "registry",
                                entry.get("Publisher") or None))
    return packages


def _read_registry() -> Iterator[dict]:
    import winreg  # Windows-only; imported lazily so tests run anywhere

    for path in UNINSTALL_PATHS:
        try:
            root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0,
                                  winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
        except OSError:
            continue
        with root:
            index = 0
            while True:
                try:
                    sub_name = winreg.EnumKey(root, index)
                except OSError:
                    break  # no more subkeys
                index += 1
                try:
                    with winreg.OpenKey(root, sub_name) as sub:
                        entry = {}
                        for field in _FIELDS:
                            try:
                                entry[field] = winreg.QueryValueEx(sub, field)[0]
                            except OSError:
                                pass
                        yield entry
                except OSError:
                    log.debug("could not read registry key %s", sub_name)


def collect() -> list[Package]:
    try:
        return parse_entries(_read_registry())
    except ImportError:  # not running on Windows
        return []
