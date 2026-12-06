"""Small helper for running external commands safely (no shell, with a timeout)."""
from __future__ import annotations

import logging
import os
import subprocess
from collections.abc import Mapping, Sequence

log = logging.getLogger(__name__)


def run_command(
    args: Sequence[str],
    timeout: int = 120,
    *,
    ok_codes: Sequence[int] = (0,),
    env: Mapping[str, str] | None = None,
) -> str | None:
    """Run a command and return stdout, or None if it is missing or fails.

    `ok_codes` lists exit codes that still mean success (dnf check-update exits 100 when updates are waiting);
    `env` adds or overrides environment variables (we ask for the English "C" locale when we parse text).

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
            env={**os.environ, **env} if env else None,
        )
    except FileNotFoundError:
        log.debug("command not found: %s", args[0])
        return None
    except subprocess.TimeoutExpired:
        log.warning("command timed out after %ss: %s", timeout, args[0])
        return None
    if proc.returncode not in ok_codes:
        log.warning("command failed (%s): %s", proc.returncode, args[0])
        return None
    return proc.stdout
