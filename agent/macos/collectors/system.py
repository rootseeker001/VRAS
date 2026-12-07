"""macOS's own version.

It goes out as the machine's operating system (the machine list shows when that release stops getting security
updates). macOS is NOT reported as a package: Apple publishes no machine-readable list of what each update fixes, so
matching it against vulnerability data would be guessing.
"""
from __future__ import annotations

import platform

from agent.shared.proc import run_command


def product_version() -> str | None:
    out = run_command(["/usr/bin/sw_vers", "-productVersion"], timeout=20, env={"SYSTEM_VERSION_COMPAT": "0"})
    version = (out or "").strip()
    return version or platform.mac_ver()[0] or None
