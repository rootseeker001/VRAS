"""Configuration checks (read-only): what the agent reports about how a machine is set up.

The agent sends only a check id, a verdict and one short line of evidence. The wording (why it matters, how to fix it)
lives on the server, so it can be improved without a new agent. Nothing here changes the machine.

Verdicts:
  pass     the setting is as recommended
  fail     the setting is not as recommended
  unknown  could not be read (missing permission, tool not present, unexpected output): never counted as pass or fail
  na       does not apply to this machine (for example SSH settings when no SSH server is installed)
"""
from __future__ import annotations

import logging
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from agent.shared.proc import run_command

log = logging.getLogger(__name__)

PASS, FAIL, UNKNOWN, NA = "pass", "fail", "unknown", "na"
VERDICTS = (PASS, FAIL, UNKNOWN, NA)
MAX_DETAIL = 200
MAX_CHECKS = 60
_ID = re.compile(r"^(lin|win|mac)\.[a-z0-9_]{2,40}$")


@dataclass
class Result:
    verdict: str
    detail: str = ""


def ok(detail: str = "") -> Result:
    return Result(PASS, detail)


def bad(detail: str = "") -> Result:
    return Result(FAIL, detail)


def unknown(detail: str = "") -> Result:
    return Result(UNKNOWN, detail)


def na(detail: str = "") -> Result:
    return Result(NA, detail)


def tidy(text: object) -> str:
    """One short printable line: control characters removed, bounded."""
    return "".join(ch for ch in str(text or "") if ch.isprintable()).strip()[:MAX_DETAIL]


class Env:
    """The machine as the checks see it. Tests give it a folder and scripted command output."""

    def __init__(self, root: Path = Path("/"), run: Callable[..., str | None] = run_command):
        self.root = Path(root)
        self._run = run

    def path(self, p: str) -> Path:
        return self.root / p.lstrip("/")

    def read(self, p: str) -> str | None:
        try:
            return self.path(p).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    def exists(self, p: str) -> bool:
        return self.path(p).exists()

    def glob(self, directory: str, pattern: str) -> list[str]:
        try:
            return sorted(str(x.relative_to(self.root)).replace("\\", "/") for x in self.path(directory).glob(pattern))
        except OSError:
            return []

    def cmd(self, *args: str, timeout: int = 20, ok_codes: Sequence[int] = (0,)) -> str | None:
        return self._run(list(args), timeout=timeout, ok_codes=ok_codes)


Check = tuple[str, Callable[[Env], Result]]


def run_checks(checks: Sequence[Check], env: Env) -> list[dict]:
    """Run every check; one that crashes is reported as unknown and never stops the others."""
    out: list[dict] = []
    for cid, fn in checks[:MAX_CHECKS]:
        if not _ID.match(cid):
            continue
        try:
            r = fn(env)
            verdict, detail = (r.verdict, r.detail) if r.verdict in VERDICTS else (UNKNOWN, "")
        except Exception:  # noqa: BLE001 - a check is a bonus; never let it sink the report
            log.exception("configuration check %s crashed; reporting unknown", cid)
            verdict, detail = UNKNOWN, "The check could not be completed."
        out.append({"id": cid, "status": verdict, "detail": tidy(detail)})
    return out
