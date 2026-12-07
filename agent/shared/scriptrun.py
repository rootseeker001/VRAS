"""Running a saved script (item 18), the part both platforms share.

What this does and does not do:
  * The script text arrives inside the signed job. It is written to a file in a private folder (only this account can
    open it), run by the named interpreter and then the folder is deleted. The script is never passed on a command line.
  * No arguments, no input: the script cannot ask a question. Its standard input is empty.
  * The environment is a short list (a safe PATH, the language set to English), not a copy of ours.
  * It gets at most `timeout` seconds. Then it is asked to stop, and killed ten seconds later if it ignores that.
    Everything it started in its own process group is stopped with it.
  * A preview only asks the interpreter to check the syntax. Nothing in the script is executed.
  * The output (standard output and error together) is read from a file, so a script that prints a lot cannot use up
    this machine's memory; only the last part is kept, and anything that looks like a secret is hidden before it leaves.
  * It never restarts the machine and is never run a second time automatically.
"""
from __future__ import annotations

import logging
import os
import shutil
import subprocess
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from agent.shared import masking
from agent.shared.jobs import OUTPUT_KEEP, JobResult, JobSpec

log = logging.getLogger(__name__)

READ_KEEP = 64 * 1024  # the most of the output we read back; the last OUTPUT_KEEP characters are sent
GRACE_SECONDS = 10

# Runs a command with output going to a file. Returns (exit code or None, timed_out).
Launch = Callable[..., tuple[int | None, bool]]


@dataclass(frozen=True)
class Platform:
    shell: str  # "bash" | "powershell": the only shell this machine runs
    suffix: str  # ".sh" | ".ps1"
    command: Callable[[Path], list[str]]  # how to run the file
    check: Callable[[Path], list[str]]  # how to ask only for a syntax check
    env: Callable[[], dict[str, str]]  # the whole environment the script gets


def _stop(proc: subprocess.Popen) -> None:
    """Ask the script (and what it started) to stop; kill it if it does not."""
    try:
        if os.name == "posix":
            import signal

            os.killpg(proc.pid, signal.SIGTERM)
        else:
            proc.terminate()
        try:
            proc.wait(timeout=GRACE_SECONDS)
            return
        except subprocess.TimeoutExpired:
            pass
        if os.name == "posix":
            import signal

            os.killpg(proc.pid, signal.SIGKILL)
        else:
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True, timeout=30, check=False)  # noqa: S603,S607
            proc.kill()
        proc.wait(timeout=GRACE_SECONDS)
    except (OSError, subprocess.TimeoutExpired) as exc:
        log.warning("could not stop the script cleanly: %s", exc)


def launch(args: Sequence[str], *, timeout: int, env: Mapping[str, str], cwd: Path, out_path: Path) -> tuple[int | None, bool]:
    """The real thing: start the command with empty input and output into a file, wait for it, stop it at the time limit."""
    extra: dict = {"start_new_session": True} if os.name == "posix" else {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)}
    with open(out_path, "wb") as out:
        proc = subprocess.Popen(  # noqa: S603
            list(args), stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, env=dict(env), cwd=str(cwd), **extra
        )
        try:
            return proc.wait(timeout=timeout), False
        except subprocess.TimeoutExpired:
            _stop(proc)
            return None, True


def _read_tail(path: Path) -> str:
    try:
        size = path.stat().st_size
        with open(path, "rb") as f:
            if size > READ_KEEP:
                f.seek(size - READ_KEEP)
            data = f.read()
    except OSError:
        return ""
    return data.decode("utf-8", errors="replace")


def _private_dir(base: Path) -> Path:
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix="run-", dir=base))  # mkdtemp creates it with mode 0700


def run(spec: JobSpec, platform: Platform, workdir: Path, *, launcher: Launch = launch, clock: Callable[[], float] = time.monotonic) -> JobResult:
    """Run (or only syntax-check) the verified script and describe what happened."""
    if spec.shell != platform.shell:
        return JobResult("failed", f"Refused: this machine runs {platform.shell} scripts, not {spec.shell} ones.")
    try:
        folder = _private_dir(workdir)
    except OSError as exc:
        return JobResult("failed", f"Could not prepare a private folder for the script: {exc}"[:300])
    try:
        path = folder / f"script{platform.suffix}"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(spec.script)
        out_path = folder / "output.txt"
        args = platform.check(path) if spec.dry_run else platform.command(path)
        started = clock()
        try:
            code, timed_out = launcher(args, timeout=spec.timeout, env=platform.env(), cwd=folder, out_path=out_path)
        except OSError as exc:
            return JobResult("failed", f"Could not start {platform.shell}: {exc}"[:300])
        seconds = max(0, round(clock() - started))
        output = masking.mask_secrets(_read_tail(out_path))[-OUTPUT_KEEP:]
        if timed_out:
            return JobResult("failed", f"Stopped after {spec.timeout} seconds (the time limit).", output=output)
        if spec.dry_run:
            if code == 0:
                return JobResult("succeeded", "Syntax check passed. Nothing was run.", output=output)
            return JobResult("failed", "Syntax check failed. Nothing was run.", output=output)
        word = "succeeded" if code == 0 else "failed"
        return JobResult(word, f"Exit code {code} in {seconds} s.", output=output)
    finally:
        shutil.rmtree(folder, ignore_errors=True)
