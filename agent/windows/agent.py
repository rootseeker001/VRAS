"""VRAS Windows agent entry point.

Run from source:   python -m agent.windows.agent run --dry-run
Build an .exe:     see agent/README.md (must be built on Windows)
"""
from __future__ import annotations

import platform
import sys

from agent.shared import npmglobal
from agent.shared.jobs import JobsSupport
from agent.shared.runner import main
from agent.windows import jobs as windows_jobs
from agent.windows.collectors import config, hardware, registry, system, updates

COLLECTORS = [registry.collect, npmglobal.collect, system.collect]
JOBS = JobsSupport(
    executor=windows_jobs.execute,
    install_timer=windows_jobs.install_timer,
    remove_timer=windows_jobs.remove_timer,
    is_privileged=windows_jobs.is_admin,
    restart=windows_jobs.restart,
)


def os_label(system: str, release: str, version: str) -> str:
    """"Windows 11 (10.0.26100)". Python still says release "10" on Windows 11 (build 22000 and newer), so say 11."""
    try:
        build = int(version.split(".")[2])
    except (IndexError, ValueError):
        build = 0
    if release == "10" and build >= 22000:
        release = "11"
    return f"{system} {release} ({version})"


def os_version() -> str:
    return os_label(platform.system(), platform.release(), platform.version())


if __name__ == "__main__":
    sys.exit(main(COLLECTORS, "windows", os_version, hardware=hardware.collect, updates=updates.collect, jobs=JOBS, config_checks=config.collect))
