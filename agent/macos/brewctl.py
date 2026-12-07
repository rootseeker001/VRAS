"""Running Homebrew from the agent.

Homebrew refuses to run as root, and the agent runs as root (a LaunchDaemon), so every brew command goes through
`sudo -n -u <the account that owns Homebrew>`. That account is whoever owns the brew program (on Apple silicon
/opt/homebrew, on Intel /usr/local/Homebrew); we never guess one. A Homebrew owned by root is refused by Homebrew
itself, so we report nothing for it.

Automatic updates and analytics are switched off for every call: the agent reads what is installed and never
changes Homebrew's own copy of the formulae. (So "outdated" is as fresh as the owner's last `brew update`.)
"""
from __future__ import annotations

import logging
import os
from collections.abc import Callable, Sequence
from pathlib import Path

from agent.shared.proc import run_command

log = logging.getLogger(__name__)

BREW_PATHS = ("/opt/homebrew/bin/brew", "/usr/local/bin/brew")  # Apple silicon, Intel
BREW_ENV = {"HOMEBREW_NO_AUTO_UPDATE": "1", "HOMEBREW_NO_ANALYTICS": "1", "HOMEBREW_NO_ENV_HINTS": "1"}
SUDO = "/usr/bin/sudo"
ENV = "/usr/bin/env"


def find_brew(paths: Sequence[str] = BREW_PATHS) -> str | None:
    for p in paths:
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


def owner_of(path: str) -> str | None:
    """The account that owns the real brew program (symlinks followed)."""
    import pwd  # POSIX only: imported here so the tests can load this module on Windows too

    try:
        return pwd.getpwuid(Path(path).resolve().stat().st_uid).pw_name
    except (OSError, KeyError):
        return None


def command(
    args: Sequence[str],
    *,
    extra_env: dict[str, str] | None = None,
    brew: str | None = None,
    euid: int | None = None,
    owner_fn: Callable[[str], str | None] = owner_of,
) -> tuple[list[str], dict[str, str]] | None:
    """(argv, extra environment) for `brew <args>`, or None when Homebrew is missing or cannot be run safely."""
    brew = brew or find_brew()
    if not brew:
        return None
    euid = os.geteuid() if euid is None else euid
    env = {**BREW_ENV, **(extra_env or {})}
    if euid != 0:
        return [brew, *args], env
    owner = owner_fn(brew)
    if not owner or owner == "root":
        log.warning("Homebrew at %s is not owned by an ordinary account; skipping it", brew)
        return None
    env_args = [f"{k}={v}" for k, v in env.items()]
    return [SUDO, "-n", "-u", owner, "-H", ENV, *env_args, brew, *args], {}


def run(args: Sequence[str], timeout: int = 300) -> str | None:
    """stdout of `brew <args>`, or None (not installed, cannot be run, failed, or timed out)."""
    cmd = command(args)
    if cmd is None:
        return None
    argv, env = cmd
    return run_command(argv, timeout=timeout, env=env or None)


def capture(args: Sequence[str], timeout: int = 1800, extra_env: dict[str, str] | None = None) -> tuple[int | None, str]:
    """(exit code, output) of `brew <args>` for commands that may change things. Code None = could not run at all."""
    from agent.shared.proc import run_capture

    cmd = command(args, extra_env=extra_env)
    if cmd is None:
        return None, "Homebrew was not found, or it is owned by root (Homebrew refuses to run as root)."
    argv, env = cmd
    return run_capture(argv, timeout=timeout, env=env or None)
