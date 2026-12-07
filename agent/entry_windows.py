"""PyInstaller entry point for the Windows executable.

See entry_linux.py for why this isn't just agent/windows/agent.py.
"""
import sys

from agent.shared.runner import main
from agent.windows.agent import COLLECTORS, JOBS, os_version
from agent.windows.collectors import config, hardware, updates

if __name__ == "__main__":
    # `updates=` was missing from the 0.5.0 and 0.6.0 plans, so the Windows .exe never reported waiting updates.
    sys.exit(main(COLLECTORS, "windows", os_version, hardware=hardware.collect, updates=updates.collect, jobs=JOBS, config_checks=config.collect))
