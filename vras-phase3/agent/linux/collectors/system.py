"""The running Linux kernel.

Kernel CVEs are among the most common findings on a Linux host, but the kernel
image is not always visible as a normal package (custom or live-patched
kernels), so we report the running version explicitly. The name 'linux_kernel'
matches the NVD CPE product name, which will help the Phase 3 matcher.
"""
from __future__ import annotations

import platform

from agent.shared.models import Package


def collect() -> list[Package]:
    release = platform.release()
    return [Package("linux_kernel", release, "manual")] if release else []
