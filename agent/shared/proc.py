"""Small helper for running external commands safely (no shell, with a timeout)."""
from __future__ import annotations

import logging
import os
import subprocess
import sys
from collections.abc import Mapping, Sequence

log = logging.getLogger(__name__)

# The program is a PyInstaller bundle. It starts with LD_LIBRARY_PATH pointing at its own unpacked folder (/tmp/_MEI...),
# which holds its own copies of libcrypto and friends, and every program it starts would load THOSE instead of the
# system's. apt itself survived this, but a package's install script ran `openssl` against the bundled library and
# failed ("version OPENSSL_3.6.0 not found"), leaving ca-certificates unconfigured (found live on Kali, 2026-12-21).
_LIBRARY_PATH_VARS = ("LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "DYLD_FALLBACK_LIBRARY_PATH", "LIBPATH")


def child_environment(extra: Mapping[str, str] | None = None, base: Mapping[str, str] | None = None) -> dict[str, str]:
    """The environment for a program we start: ours, minus the bundle's library path, plus `extra`.

    PyInstaller keeps the user's own value in <NAME>_ORIG; put that back, or drop the variable when there was none.
    Only done for the frozen program, so running from source is unchanged."""
    env = dict(os.environ if base is None else base)
    if getattr(sys, "frozen", False) or env.get("_PYI_APPLICATION_HOME_DIR"):
        for name in _LIBRARY_PATH_VARS:
            original = env.pop(name + "_ORIG", None)
            if original is None:
                env.pop(name, None)
            else:
                env[name] = original
    if extra:
        env.update(extra)
    return env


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
            env=child_environment(env),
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


PIPE_GRACE_SECONDS = 15


def _kill_tree(proc: subprocess.Popen) -> None:
    """Stop the command AND whatever it started. Killing only the command left its children holding the output pipe, so
    reading it never ended (a Windows Update job seemed to run 77 minutes after its 30-minute limit)."""
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True, timeout=30, check=False)  # noqa: S603, S607
        else:
            import signal

            os.killpg(proc.pid, signal.SIGKILL)
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        proc.kill()
    except OSError:
        pass


def run_capture(
    args: Sequence[str], timeout: int = 1800, *, env: Mapping[str, str] | None = None
) -> tuple[int | None, str]:
    """Run a command that CHANGES the machine and return (exit code, stdout+stderr as one text).

    The exit code is None when the command is missing or ran out of time. On a timeout the command is asked to stop
    (SIGTERM, so apt/dpkg can leave their databases in order) and only killed, with everything it started, if it ignores
    that for a minute. We never wait more than a few seconds for its output after that.
    """
    try:
        proc = subprocess.Popen(
            list(args), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
            env=child_environment(env), start_new_session=(os.name != "nt"),
        )  # fmt: skip
    except FileNotFoundError:
        return None, f"command not found: {args[0]}"
    except OSError as exc:
        return None, f"could not start {args[0]}: {exc}"
    try:
        out, _ = proc.communicate(timeout=timeout)
        return proc.returncode, out or ""
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            proc.wait(timeout=60)  # the command itself leaves in its own way; what it started (dpkg) is left to finish
        except subprocess.TimeoutExpired:
            _kill_tree(proc)
        try:
            out, _ = proc.communicate(timeout=PIPE_GRACE_SECONDS)
        except subprocess.TimeoutExpired as late:
            # a program it started still holds the output open: take what we have and stop reading
            out = late.output if isinstance(late.output, str) else (late.output or b"").decode("utf-8", "replace")
            if os.name != "nt" and proc.stdout:  # on Windows closing a pipe another thread is reading can itself hang
                try:
                    proc.stdout.close()
                except OSError:
                    pass
        return None, (out or "") + f"\n[stopped: still running after {timeout} seconds]"
