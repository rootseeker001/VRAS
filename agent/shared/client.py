"""HTTPS client for the VRAS server: agent registration and inventory upload.

Design rules:
  * Refuse plain http:// except for localhost (or an explicit opt-in), because
    the agent token is a bearer credential.
  * Retry only what is worth retrying: network errors, 429, and 5xx, with
    exponential backoff + jitter. Never retry 401/403/4xx -- that just hammers
    the server with a request that can't succeed.
"""
from __future__ import annotations

import logging
import random
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from urllib.parse import urlparse

import httpx

from agent.shared.config import AgentConfig
from agent.shared.models import MAX_PACKAGES, Package
from agent.shared.version import JOB_LEVEL
from agent.shared.version import __version__

log = logging.getLogger(__name__)

_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class ServerError(Exception):
    """The server could not be reached or rejected the request."""


class AuthError(ServerError):
    """The server rejected our credentials (401/403). Not retryable."""


def check_url(url: str, allow_insecure: bool = False) -> None:
    parsed = urlparse(url)
    if parsed.scheme == "https" and parsed.hostname:
        return
    if parsed.scheme == "http" and (allow_insecure or parsed.hostname in _LOCAL_HOSTS):
        return
    raise ValueError(
        "Server URL must start with https:// (http:// is only allowed for localhost "
        "or with --allow-insecure)."
    )


def _detail(resp: httpx.Response) -> str:
    try:
        body = resp.json()
        if isinstance(body, dict) and body.get("detail"):
            return str(body["detail"])
    except ValueError:
        pass
    return resp.reason_phrase or "no detail"


def _retry_after(resp: httpx.Response) -> float:
    try:
        return max(0.0, float(resp.headers.get("Retry-After", "0")))
    except ValueError:
        return 0.0


def _post(
    http: httpx.Client,
    url: str,
    body: dict,
    headers: dict | None = None,
    max_attempts: int = 4,
    sleep: Callable[[float], None] = time.sleep,
) -> httpx.Response:
    last_error = "unknown error"
    for attempt in range(1, max_attempts + 1):
        wait = 0.0
        try:
            resp = http.post(url, json=body, headers=headers)
        except httpx.TransportError as exc:
            last_error = f"network error: {exc.__class__.__name__}"
        else:
            if resp.status_code in (401, 403):
                raise AuthError(f"HTTP {resp.status_code}: {_detail(resp)}")
            if resp.status_code == 429 or resp.status_code >= 500:
                last_error = f"HTTP {resp.status_code}"
                wait = _retry_after(resp)
            elif resp.status_code >= 400:
                raise ServerError(f"HTTP {resp.status_code}: {_detail(resp)}")
            else:
                return resp
        if attempt < max_attempts:
            delay = max(wait, min(2 ** attempt, 60) + random.uniform(0, 1))
            log.warning("attempt %d/%d failed (%s); retrying in %.1fs",
                        attempt, max_attempts, last_error, delay)
            sleep(delay)
    raise ServerError(f"giving up after {max_attempts} attempts ({last_error})")


def _client() -> httpx.Client:
    return httpx.Client(
        timeout=httpx.Timeout(30.0),
        headers={"User-Agent": f"vras-agent/{__version__}"},
    )


def register(
    server_url: str,
    org_token: str,
    hostname: str,
    os_type: str,
    os_version: str | None = None,
    ip_address: str | None = None,
    *,
    allow_insecure: bool = False,
    http: httpx.Client | None = None,
    max_attempts: int = 4,
    sleep: Callable[[float], None] = time.sleep,
) -> dict:
    """Exchange a one-time org token for an agent_id + agent_token."""
    check_url(server_url, allow_insecure)
    body = {"org_token": org_token, "hostname": hostname, "os_type": os_type}
    if os_version:
        body["os_version"] = os_version
    if ip_address:
        body["ip_address"] = ip_address
    owns_client = http is None
    http = http or _client()
    try:
        resp = _post(http, f"{server_url.rstrip('/')}/agents/register", body,
                     max_attempts=max_attempts, sleep=sleep)
    finally:
        if owns_client:
            http.close()
    data = resp.json()
    if "agent_id" not in data or "agent_token" not in data:
        raise ServerError("Registration response was missing agent_id or agent_token")
    return data


def submit_inventory(
    cfg: AgentConfig,
    packages: Sequence[Package],
    system: dict | None = None,
    updates: dict | None = None,
    jobs_enabled: bool | None = None,
    job_level: int | None = None,
    reboot_enabled: bool | None = None,
    projects: dict | None = None,
    config: dict | None = None,
    *,
    collected_at: datetime | None = None,
    http: httpx.Client | None = None,
    max_attempts: int = 4,
    sleep: Callable[[float], None] = time.sleep,
) -> dict:
    """POST the package list (and, when we have it, system details). The server answers 202 and scores asynchronously."""
    check_url(cfg.server_url, cfg.allow_insecure)
    if len(packages) > MAX_PACKAGES:
        log.warning("%d packages found; sending only the first %d (API limit)",
                    len(packages), MAX_PACKAGES)
        packages = packages[:MAX_PACKAGES]
    when = (collected_at or datetime.now(UTC)).isoformat()
    body: dict = {"packages": [p.to_dict() for p in packages], "collected_at": when}
    if system:
        body["system"] = system
    if updates is not None:  # an empty list is an answer ("nothing pending"), so only None is left out
        body["updates"] = updates
    if projects is not None:  # the owner's dependency files (an empty answer tells the server to forget old ones)
        body["projects"] = projects
    if config:  # configuration check results (read-only); left out when the checks did not run
        body["config"] = config
    if jobs_enabled is not None:  # Linux agents say whether their owner opted in to update-now jobs
        body["jobs_enabled"] = jobs_enabled
        if job_level is not None:
            body["job_level"] = job_level
        if reboot_enabled is not None:
            body["reboot_enabled"] = reboot_enabled
    owns_client = http is None
    http = http or _client()
    try:
        resp = _post(
            http,
            f"{cfg.server_url.rstrip('/')}/inventory",
            body,
            headers={"Authorization": f"Bearer {cfg.agent_token}"},
            max_attempts=max_attempts,
            sleep=sleep,
        )
    finally:
        if owns_client:
            http.close()
    return resp.json()


# ---- update-now jobs ----


def _agent_headers(cfg: AgentConfig) -> dict:
    return {"Authorization": f"Bearer {cfg.agent_token}"}


def fetch_job_key(cfg: AgentConfig, *, http: httpx.Client | None = None) -> str:
    """The server's job-signing public key (base64). Asked for once, when the owner runs 'allow-jobs'."""
    check_url(cfg.server_url, cfg.allow_insecure)
    owns_client = http is None
    http = http or _client()
    try:
        try:
            resp = http.get(f"{cfg.server_url.rstrip('/')}/agents/jobs/key", headers=_agent_headers(cfg))
        except httpx.TransportError as exc:
            raise ServerError(f"network error: {exc.__class__.__name__}") from exc
        if resp.status_code in (401, 403):
            raise AuthError(f"HTTP {resp.status_code}: {_detail(resp)}")
        if resp.status_code == 503:
            raise ServerError("This VRAS server has not switched on update-now jobs (no signing key is set).")
        if resp.status_code >= 400:
            raise ServerError(f"HTTP {resp.status_code}: {_detail(resp)}")
        key = resp.json().get("public_key")
    finally:
        if owns_client:
            http.close()
    if not isinstance(key, str) or not key:
        raise ServerError("The server did not return a signing key")
    return key


def claim_job(
    cfg: AgentConfig,
    *,
    http: httpx.Client | None = None,
    max_attempts: int = 3,
    sleep: Callable[[float], None] | None = None,
) -> dict | None:
    """Ask whether an approved job is waiting. Returns {id, payload, signature} or None."""
    check_url(cfg.server_url, cfg.allow_insecure)
    owns_client = http is None
    http = http or _client()
    try:
        resp = _post(http, f"{cfg.server_url.rstrip('/')}/agents/jobs/claim", {"enabled": True, "job_level": JOB_LEVEL, "reboot_enabled": cfg.allow_reboot, "scripts_enabled": cfg.allow_scripts},
                     headers=_agent_headers(cfg), max_attempts=max_attempts, sleep=sleep or time.sleep)  # fmt: skip
    finally:
        if owns_client:
            http.close()
    job = resp.json().get("job")
    if job is not None and not all(isinstance(job.get(k), str) for k in ("id", "payload", "signature")):
        raise ServerError("The server sent a job in a shape this agent does not understand")
    return job


def post_job_result(
    cfg: AgentConfig,
    job_id: str,
    body: dict,
    *,
    http: httpx.Client | None = None,
    max_attempts: int = 5,
    sleep: Callable[[float], None] | None = None,
) -> None:
    check_url(cfg.server_url, cfg.allow_insecure)
    owns_client = http is None
    http = http or _client()
    try:
        _post(http, f"{cfg.server_url.rstrip('/')}/agents/jobs/{job_id}/result", body,
              headers=_agent_headers(cfg), max_attempts=max_attempts, sleep=sleep or time.sleep)  # fmt: skip
    finally:
        if owns_client:
            http.close()
