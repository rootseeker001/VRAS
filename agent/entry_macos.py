"""PyInstaller entry point for the macOS binaries (Apple silicon and Intel are built separately).

Why this file exists: PyInstaller registers its entry script as a top-level module named after the file. Pointing it
at agent/macos/agent.py would create a module called 'agent' that shadows the 'agent' package.
"""
import sys

from agent.macos.agent import COLLECTORS, JOBS, os_version
from agent.macos.collectors import config, hardware, updates
from agent.shared.runner import main

if __name__ == "__main__":
    sys.exit(main(COLLECTORS, "macos", os_version, hardware=hardware.collect, updates=updates.collect, jobs=JOBS, config_checks=config.collect))
