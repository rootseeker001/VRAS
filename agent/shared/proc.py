"""Small helper for running external commands safely (no shell, with a timeout)."""
from __future__ import annotations

import logging
import subprocess
from collections.abc import Sequence

log = logging.getLogger(__name__)


def run_command(args: Sequence[str], timeout: int = 120) -> str | None:
    """Run a command and return stdout, or None if it is missing or fails.

    Never raises for the common failure cases, so one broken package manager
    can't take down the whole inventory run.
    """
    try:
        proc = subprocess.run(
            list(args),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        log.debug("command not found: %s", args[0])
        return None
    except subprocess.TimeoutExpired:
        log.warning("command timed out after %ss: %s", timeout, args[0])
        return None
    if proc.returncode != 0:
        log.warning("command failed (%s): %s", proc.returncode, args[0])
        return None
    return proc.stdout
