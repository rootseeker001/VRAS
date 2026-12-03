"""The Windows OS build itself (e.g. 10.0.22631).

OS-level CVEs are some of the highest-impact findings on Windows, but the OS
doesn't appear under 'installed programs'. We report its build number
explicitly; the Phase 3 matcher will map it to the right Windows CPE.
"""
from __future__ import annotations

import platform

from agent.shared.models import Package


def collect() -> list[Package]:
    version = platform.version()  # e.g. "10.0.22631"
    return [Package("microsoft-windows", version, "manual")] if version else []
