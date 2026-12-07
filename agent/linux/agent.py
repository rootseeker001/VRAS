"""VRAS Linux agent entry point.

Run from source:   python -m agent.linux.agent run --dry-run
Build a binary:    see agent/README.md
"""
from __future__ import annotations

import platform
import sys

from agent.linux import jobs as linux_jobs
from agent.linux.collectors import config, dpkg, hardware, pip, rpm, system, updates
from agent.shared import npmglobal
from agent.shared.jobs import JobsSupport
from agent.shared.runner import main

COLLECTORS = [dpkg.collect, rpm.collect, pip.collect, npmglobal.collect, system.collect]
JOBS = JobsSupport(
    executor=linux_jobs.execute,
    install_timer=linux_jobs.install_timer,
    remove_timer=linux_jobs.remove_timer,
    is_privileged=linux_jobs.is_root,
    restart=linux_jobs.restart,
)


def os_version() -> str:
    try:
        with open("/etc/os-release", encoding="utf-8") as f:
            for line in f:
                if line.startswith("PRETTY_NAME="):
                    return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return platform.platform()


if __name__ == "__main__":
    sys.exit(main(COLLECTORS, "linux", os_version, hardware=hardware.collect, updates=updates.collect, jobs=JOBS, config_checks=config.collect))
