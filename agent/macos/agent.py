"""VRAS macOS agent entry point (read-only: inventory, hardware and waiting updates; Mac jobs come later).

Run from source:   python -m agent.macos.agent run --dry-run
Build a binary:    see agent/README.md
"""
from __future__ import annotations

import platform
import sys

from agent.macos import jobs as mac_jobs
from agent.macos.collectors import apps, brew, config, hardware, pip, system, updates
from agent.shared import npmglobal
from agent.shared.jobs import JobsSupport
from agent.shared.runner import main

# Order matters: brew runs first because it records which apps the casks installed, so apps can skip them.
COLLECTORS = [brew.collect, apps.collect, pip.collect, npmglobal.collect]
JOBS = JobsSupport(
    executor=mac_jobs.execute,
    install_timer=mac_jobs.install_timer,
    remove_timer=mac_jobs.remove_timer,
    is_privileged=mac_jobs.is_root,
    restart=mac_jobs.restart,
)


def os_version() -> str:
    version = system.product_version()
    return f"macOS {version}" if version else f"macOS {platform.mac_ver()[0]}".strip()


if __name__ == "__main__":
    sys.exit(main(COLLECTORS, "macos", os_version, hardware=hardware.collect, updates=updates.collect, jobs=JOBS, config_checks=config.collect))
