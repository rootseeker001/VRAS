"""PyInstaller entry point for the Windows executable.

See entry_linux.py for why this isn't just agent/windows/agent.py.
"""
import sys

from agent.shared.runner import main
from agent.windows.agent import COLLECTORS, os_version
from agent.windows.collectors import hardware

if __name__ == "__main__":
    sys.exit(main(COLLECTORS, "windows", os_version, hardware=hardware.collect))
