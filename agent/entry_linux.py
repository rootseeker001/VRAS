"""PyInstaller entry point for the Linux binary.

Why this file exists: PyInstaller registers its entry script as a top-level
module named after the file. Pointing it at agent/linux/agent.py would create a
module called 'agent' that shadows the 'agent' package and breaks every import.
"""
import sys

from agent.linux.agent import COLLECTORS, JOBS, os_version
from agent.linux.collectors import config, hardware, updates
from agent.shared.runner import main

if __name__ == "__main__":
    sys.exit(main(COLLECTORS, "linux", os_version, hardware=hardware.collect, updates=updates.collect, jobs=JOBS, config_checks=config.collect))
