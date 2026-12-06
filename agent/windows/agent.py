"""VRAS Windows agent entry point.

Run from source:   python -m agent.windows.agent run --dry-run
Build an .exe:     see agent/README.md (must be built on Windows)
"""
from __future__ import annotations

import platform
import sys

from agent.shared.runner import main
from agent.windows.collectors import hardware, registry, system, updates

COLLECTORS = [registry.collect, system.collect]


def os_version() -> str:
    return f"{platform.system()} {platform.release()} ({platform.version()})"


if __name__ == "__main__":
    sys.exit(main(COLLECTORS, "windows", os_version, hardware=hardware.collect, updates=updates.collect))
