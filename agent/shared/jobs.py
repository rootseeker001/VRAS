"""Update-now jobs, agent side: check an order really is the server's, then hand it to the platform's executor.

The agent obeys nothing it has not verified. Before a job runs it must:
  1. be signed by the key this machine's owner pinned with 'allow-jobs' (Ed25519, checked here in plain Python),
  2. name THIS machine (a job approved for another machine is refused even though its signature is good),
  3. not be expired, and not be approved in the future (a few minutes of clock difference are tolerated),
  4. be a kind we know, with parameters of exactly the expected shape: at most 20 names, each a plain package name
     (or a KB number for Windows updates), so nothing can smuggle in an option such as `--allow-downgrades`,
  5. never have been run before on this machine (the ids already handled are remembered).
Anything else is refused and the refusal is reported to the server, so the dashboard shows why nothing happened.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from agent.shared import client, config, ed25519, masking
from agent.shared.config import AgentConfig

log = logging.getLogger(__name__)

SCRIPT_KIND = "run_script"
MAC_KINDS = frozenset({"brew_upgrade", "install_apple_updates"})
ALLOWED_KINDS = frozenset(
    {"upgrade_packages", "install_windows_updates", "winget_upgrade", "install_software", "remove_software", SCRIPT_KIND} | MAC_KINDS
)
MAX_SCRIPT_CHARS = 8000
SCRIPT_SHELLS = frozenset({"bash", "powershell"})
SCRIPT_TIMEOUT = (10, 900)  # seconds
MAX_PACKAGES = 20
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._\-]{0,99}$")
KB_RE = re.compile(r"^KB\d{4,9}$")
BREW_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._@\-]{0,99}$")  # openssl@3, python@3.12
# An Apple Software Update label, handed to `softwareupdate -i` as ONE argument (no shell): spaces are fine, a leading
# dash (an option) is not.
APPLE_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._+()@\-]{0,99}$")
# What each kind of job may name. A Windows update is named by KB number only; everything else by a plain package name.
NAME_RULES = {
    "upgrade_packages": NAME_RE, "install_windows_updates": KB_RE, "winget_upgrade": NAME_RE,
    "install_software": NAME_RE, "remove_software": NAME_RE,
    "brew_upgrade": BREW_RE, "install_apple_updates": APPLE_LABEL_RE,
}  # fmt: skip
# Normally a job is valid for two hours. One that waits for a maintenance window is signed until the end of the next
# window, which can be most of a week away; nothing legitimate is valid for longer than that.
MAX_LIFETIME = timedelta(days=9)
CLOCK_SKEW = timedelta(minutes=5)
SEEN_KEEP = 200
OUTPUT_KEEP = 4000


class Refused(Exception):
    """The job is not one this agent will run. The message is shown to the administrator."""


@dataclass(frozen=True)
class JobSpec:
    job_id: str
    kind: str
    packages: tuple[str, ...]
    dry_run: bool
    reboot: bool = False  # restart afterwards if the update says it must (only when the owner allowed restarts)
    script: str = ""  # run_script only: the text, its shell and its time limit
    shell: str = ""
    timeout: int = 0


@dataclass
class JobResult:
    status: str  # "succeeded" | "failed"
    summary: str
    packages: list[dict] = field(default_factory=list)  # [{"name", "before", "after"}]
    output: str = ""
    reboot_required: bool | None = None
    retryable: bool = False  # the failure looks temporary: the server may try again later

    def to_body(self) -> dict:
        body: dict = {
            "status": self.status,
            "summary": self.summary[:500],
            "packages": self.packages[:MAX_PACKAGES],
            "output": self.output[-OUTPUT_KEEP:],
        }
        if self.reboot_required is not None:
            body["reboot_required"] = self.reboot_required
        if self.retryable:
            body["retryable"] = True
        return body


Executor = Callable[[JobSpec], JobResult]


@dataclass(frozen=True)
class JobsSupport:
    """What a platform brings to the job channel. A platform that passes None has no update-now yet."""

    executor: Executor
    install_timer: Callable[[], bool]  # start polling about every 5 minutes; False if it could not
    remove_timer: Callable[[], None]
    is_privileged: Callable[[], bool]  # allow-jobs changes system files and must run as root/administrator
    restart: Callable[[], tuple[bool, str]] | None = None  # schedule a restart (10 minute warning): (ok, message)


def fingerprint(public_key_b64: str) -> str:
    import hashlib

    return hashlib.sha256(base64.b64decode(public_key_b64)).hexdigest()[:16]


def _parse_time(value: object, what: str) -> datetime:
    if not isinstance(value, str):
        raise Refused(f"the job has no {what}")
    try:
        when = datetime.fromisoformat(value)
    except ValueError:
        raise Refused(f"the job's {what} is not a date") from None
    if when.tzinfo is None:
        raise Refused(f"the job's {what} has no time zone")
    return when


def verify(cfg: AgentConfig, payload: str, signature: str, *, now: datetime | None = None) -> JobSpec:
    """Return the job if every check passes; raise Refused (with a reason for the administrator) otherwise."""
    now = now or datetime.now(UTC)
    if not cfg.jobs_enabled or not cfg.job_public_key:
        raise Refused("this machine has not been set up to accept jobs (run 'vras-agent allow-jobs')")
    try:
        key = base64.b64decode(cfg.job_public_key, validate=True)
        sig = base64.b64decode(signature, validate=True)
    except (binascii.Error, ValueError):
        raise Refused("the signature or the pinned key is not valid base64") from None
    if not ed25519.verify(key, payload.encode(), sig):
        raise Refused("the signature does not match the key pinned on this machine")
    try:
        body = json.loads(payload)
    except ValueError:
        raise Refused("the signed text is not JSON") from None
    if not isinstance(body, dict) or body.get("v") != 1:
        raise Refused("unknown job format")
    if str(body.get("agent_id", "")).lower() != cfg.agent_id.lower():
        raise Refused("the job was approved for a different machine")
    kind = body.get("kind")
    if kind not in ALLOWED_KINDS:
        raise Refused(f"unknown job kind {str(kind)[:40]!r}")
    approved = _parse_time(body.get("approved_at"), "approval time")
    expires = _parse_time(body.get("expires_at"), "expiry time")
    if expires <= now:
        raise Refused(f"the job has expired (this machine's clock says {now:%Y-%m-%d %H:%M} UTC; if that is wrong, correct the clock and time zone and try again)")
    if approved > now + CLOCK_SKEW:
        raise Refused("the job claims to be approved in the future (is this machine's clock right?)")
    if expires - approved > MAX_LIFETIME:
        raise Refused("the job's validity period is longer than this agent accepts")
    params = body.get("params")
    job_id = body.get("job_id")
    if not isinstance(job_id, str) or not re.fullmatch(r"[0-9a-fA-F-]{36}", job_id):
        raise Refused("the job has no valid id")
    if kind == SCRIPT_KIND:
        return _script_spec(cfg, job_id.lower(), params)
    if (
        not isinstance(params, dict)
        or set(params) not in ({"packages", "dry_run"}, {"packages", "dry_run", "reboot"})
        or not isinstance(params["dry_run"], bool)
        or params.get("reboot", "if_needed") != "if_needed"
    ):
        raise Refused("the job's parameters are not in the expected shape")
    packages = params["packages"]
    if not isinstance(packages, list) or not packages or len(packages) > MAX_PACKAGES:
        raise Refused(f"a job must name between 1 and {MAX_PACKAGES} packages")
    name_rule = NAME_RULES[kind]
    for name in packages:
        if not isinstance(name, str) or not name_rule.match(name):
            what = {
                "install_windows_updates": "a KB number such as KB5037771",
                "brew_upgrade": "a Homebrew package name",
                "install_apple_updates": "an Apple Software Update label",
            }.get(kind, "a plain package name")
            raise Refused(f"{str(name)[:40]!r} is not {what}")
    if len(set(packages)) != len(packages):
        raise Refused("a package is named twice")
    return JobSpec(
        job_id=job_id.lower(), kind=kind, packages=tuple(packages), dry_run=params["dry_run"], reboot="reboot" in params
    )


def _script_spec(cfg: AgentConfig, job_id: str, params: object) -> JobSpec:
    """The checks for a script run. The script is part of the signed text, so what runs is exactly what was approved."""
    if not cfg.allow_scripts:
        raise Refused("this machine has not been set up to run scripts (run 'vras-agent allow-jobs --allow-scripts')")
    if not isinstance(params, dict) or set(params) != {"shell", "script", "sha256", "dry_run", "timeout"}:
        raise Refused("the job's parameters are not in the expected shape")
    shell, script, digest, dry_run, timeout = (params[k] for k in ("shell", "script", "sha256", "dry_run", "timeout"))
    if shell not in SCRIPT_SHELLS:
        raise Refused(f"unknown script shell {str(shell)[:20]!r}")
    if not isinstance(script, str) or not script.strip() or len(script) > MAX_SCRIPT_CHARS or "\x00" in script:
        raise Refused(f"a script must be text of 1 to {MAX_SCRIPT_CHARS} characters")
    if not isinstance(digest, str) or digest != hashlib.sha256(script.encode("utf-8")).hexdigest():
        raise Refused("the script does not match its fingerprint")
    if not isinstance(dry_run, bool):
        raise Refused("the job's parameters are not in the expected shape")
    low, high = SCRIPT_TIMEOUT
    if not isinstance(timeout, int) or isinstance(timeout, bool) or not low <= timeout <= high:
        raise Refused(f"the time limit must be between {low} and {high} seconds")
    return JobSpec(job_id=job_id, kind=SCRIPT_KIND, packages=(), dry_run=dry_run, script=script, shell=shell, timeout=timeout)


# ---- failures that are worth trying again ----

_TRANSIENT = re.compile(
    r"could not get lock|unable to (?:acquire|lock) (?:the )?dpkg|dpkg frontend lock|another process is using|"
    r"temporary failure resolving|could not resolve host|failed to fetch|cannot download|connection (?:timed out|reset|refused)|"
    r"network is unreachable|temporary failure in name resolution|download failed|"
    r"waiting for process with pid|metadata timer|is locked by another|"
    r"another [`']?brew[`']? process is already|curl: \(\d+\)|failed to download|operation timed out|"
    r"can.t connect to the update server|software update (?:server|catalog)",
    re.IGNORECASE,
)


def transient(output: str) -> bool:
    """Does this package-manager output look like a passing problem (busy lock, no network) rather than a real error?"""
    return bool(_TRANSIENT.search(output or ""))


def _with_restart(cfg: AgentConfig, spec: JobSpec, result: JobResult, restart: Callable[[], tuple[bool, str]] | None) -> None:
    """Carry out the restart a job asked for. Only after a successful real run, only if the update says it needs one,
    and only if the machine's owner allowed restarts. What happened is put at the front of the summary."""
    if not spec.reboot or spec.dry_run or result.status != "succeeded":
        return
    if result.reboot_required is not True:
        note = "No restart was needed." if result.reboot_required is False else "This system cannot say whether a restart is needed, so none was scheduled."
    elif not cfg.allow_reboot or restart is None:
        note = "A restart is needed, but this machine's owner has not allowed VRAS to restart it."
    else:
        try:
            ok, message = restart()
        except Exception as exc:  # noqa: BLE001
            ok, message = False, f"{exc.__class__.__name__}: {exc}"
        note = "A restart was scheduled in 10 minutes." if ok else f"A restart is needed but could not be scheduled ({message[:120]})."
    result.summary = f"{note} {result.summary}"


# ---- remembering what was already run ----


def seen_path() -> Path:
    return config.default_path().with_name("jobs_seen.json")


def _load_seen(path: Path) -> list[str]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return [x for x in data if isinstance(x, str)]
    except (OSError, ValueError, TypeError):
        return []


def already_seen(job_id: str, path: Path | None = None) -> bool:
    return job_id in _load_seen(path or seen_path())


def mark_seen(job_id: str, path: Path | None = None) -> None:
    """Written BEFORE the job runs, so a crash in the middle cannot lead to the same job running twice."""
    path = path or seen_path()
    ids = [i for i in _load_seen(path) if i != job_id] + [job_id]
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(json.dumps(ids[-SEEN_KEEP:]), encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass


# ---- the poll ----


@dataclass
class Outcome:
    job_id: str
    status: str  # "succeeded" | "failed" | "refused"
    summary: str
    dry_run: bool = False


def _report(cfg: AgentConfig, job_id: str, result: JobResult, http=None) -> None:
    try:
        client.post_job_result(cfg, job_id, result.to_body(), http=http)
    except client.ServerError as exc:
        # The work is done (or was refused) and cannot be undone by retrying later; the server will mark the job failed
        # after a few hours if it never hears. Say so loudly in the log.
        log.error("could not report the result of job %s: %s", job_id, exc)


def poll(
    cfg: AgentConfig,
    executor: Executor,
    *,
    http=None,
    now: datetime | None = None,
    state: Path | None = None,
    restart: Callable[[], tuple[bool, str]] | None = None,
) -> Outcome | None:
    """Ask for a job; if there is one, verify it, run it and report. None means there was nothing to do."""
    if not cfg.jobs_enabled or not cfg.job_public_key:
        return None
    claimed = client.claim_job(cfg, http=http)
    if claimed is None:
        return None
    job_id = claimed["id"]
    try:
        spec = verify(cfg, claimed["payload"], claimed["signature"], now=now)
        if spec.job_id != job_id.lower():
            raise Refused("the signed job is not the one the server announced")
        if already_seen(spec.job_id, state):
            raise Refused("this job was already handled on this machine")
        mark_seen(spec.job_id, state)
    except Refused as exc:
        log.warning("refused job %s: %s", job_id, exc)
        _report(cfg, job_id, JobResult("failed", f"Refused by the agent: {exc}"), http)
        return Outcome(job_id, "refused", str(exc))
    what = f"{spec.shell} script {hashlib.sha256(spec.script.encode()).hexdigest()[:12]}" if spec.kind == SCRIPT_KIND else ", ".join(spec.packages)
    log.info("running job %s: %s %s%s", spec.job_id, spec.kind, what, " (preview)" if spec.dry_run else "")
    try:
        result = executor(spec)
    except Exception as exc:  # noqa: BLE001 - whatever went wrong, the administrator must hear about it
        log.exception("job %s crashed", spec.job_id)
        result = JobResult("failed", f"The agent hit an unexpected error: {exc.__class__.__name__}: {exc}"[:500])
    if spec.kind == SCRIPT_KIND:  # whatever the executor did, nothing that looks like a secret leaves the machine
        result.output = masking.mask_secrets(result.output)[-OUTPUT_KEEP:]
        result.retryable = False
        result.reboot_required = None
    _with_restart(cfg, spec, result, restart)
    _report(cfg, spec.job_id, result, http)
    return Outcome(spec.job_id, result.status, result.summary, spec.dry_run)
