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
