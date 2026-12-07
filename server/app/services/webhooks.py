"""Webhook alerts: a message to Slack, Microsoft Teams, Discord or any URL that accepts JSON.

The URL comes from a customer, so sending to it is a server-side request forgery risk: a customer
could point it at our own network or a cloud metadata address. The rules below close that off.
  * https only, port 443 only, no user:password in the URL, no IP-address hosts (a real name is required);
  * the name is looked up at SEND time and every address it returns must be a public one: if any
    address is private, loopback, link-local, carrier-grade NAT, multicast or reserved, nothing is sent;
  * the connection is then made to that checked address (not looked up a second time), so a name that
    changes its answer between check and use ("DNS rebinding") cannot slip through; the certificate
    is still checked against the real host name;
  * redirects are never followed; 5 second limit; only the first 2 KB of the answer is read (ticket creation reads more).
A failure never breaks the work that triggered it: it is recorded on the endpoint and shown in the dashboard.
"""

import asyncio
import ipaddress
import logging
import re
import socket
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlsplit

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from app.config import Settings
from app.services.scoring import meets_threshold

log = logging.getLogger(__name__)

KINDS = ("slack", "teams", "discord", "generic")
MAX_ENDPOINTS = 10  # per organization
MAX_URL = 500
TIMEOUT = 5.0
MAX_LINES = 10  # findings or machines listed in one message; the count is always exact
STALE_DAYS_MAX = 30  # machines silent for longer than this are assumed gone and are not announced

Resolver = Callable[[str], Awaitable[list[str]]]


class UnsafeUrl(ValueError):
    """The address cannot be used. The message is safe to show to the person who typed it."""


# ------------------------------------------------------------------ address checks

# Not caught by is_global on every Python version, and able to hide a private IPv4 address.
_EXTRA_BLOCKED = [ipaddress.ip_network(n) for n in ("64:ff9b::/96", "2002::/16", "2001::/32", "100.64.0.0/10")]


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped  # ::ffff:10.0.0.1 is the private address 10.0.0.1
    if not ip.is_global or ip.is_multicast:
        return False
    return not any(ip in net for net in _EXTRA_BLOCKED if net.version == ip.version)


def check_url(url: str) -> tuple[str, str]:
    """Syntax rules, no network. Returns (host, path_and_query). Raises UnsafeUrl."""
    if not url or len(url) > MAX_URL or re.search(r"\s", url):
        raise UnsafeUrl("Enter the full address, up to 500 characters, without spaces.")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise UnsafeUrl("That is not a valid web address.") from None
    if parts.scheme != "https":
        raise UnsafeUrl("The address must start with https://")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise UnsafeUrl("The address must not contain a user name or password.")
    if port not in (None, 443):
        raise UnsafeUrl("Only the standard HTTPS port (443) is allowed.")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host or "." not in host:
        raise UnsafeUrl("The address needs a full host name such as hooks.slack.com.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise UnsafeUrl("Use a host name, not an IP address.")
    if parts.fragment:
        raise UnsafeUrl("Remove the part after # from the address.")
    path = parts.path or "/"
    return host, path + (f"?{parts.query}" if parts.query else "")


async def _system_resolver(host: str) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(i[4][0] for i in infos))


async def resolve_public(host: str, resolver: Resolver | None = None) -> list[str]:
    """Every address of the host, all of which must be public. Raises UnsafeUrl."""
    try:
        addresses = await (resolver or _system_resolver)(host)
    except OSError:
        raise UnsafeUrl("That host name could not be found.") from None
    if not addresses:
        raise UnsafeUrl("That host name could not be found.")
    if not all(is_public_ip(a) for a in addresses):
        raise UnsafeUrl("That address points inside a private network, which is not allowed.")
    return addresses


@dataclass(frozen=True)
class HttpResult:
    """What came back. error is set when no answer arrived (unsafe address, no connection, timeout)."""

    status: int | None = None
    body: bytes = b""
    error: str | None = None


async def request_json(
    method: str,
    url: str,
    payload: dict | None = None,
    *,
    headers: dict[str, str] | None = None,
    max_body: int = 2048,
    resolver: Resolver | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    verify=True,
) -> HttpResult:
    """One request to a customer-supplied or fixed https address, with every protection described at the top. Never raises."""
    try:
        host, target = check_url(url)
        addresses = await resolve_public(host, resolver)
    except UnsafeUrl as exc:
        return HttpResult(error=str(exc))
    last = "Could not connect."
    # trust_env=False: ignore proxy variables, which would send our checked connection somewhere else.
    async with httpx.AsyncClient(
        transport=transport, verify=verify, timeout=httpx.Timeout(TIMEOUT), follow_redirects=False, trust_env=False
    ) as client:
        for address in addresses[:3]:
            netloc = f"[{address}]" if ":" in address else address
            try:
                async with client.stream(
                    method,
                    f"https://{netloc}{target}",
                    json=payload,
                    headers={"User-Agent": "VRAS-webhook/1", **(headers or {}), "Host": host},
                    extensions={"sni_hostname": host},  # certificate is checked against the real name
                ) as resp:
                    body = b""
                    async for chunk in resp.aiter_bytes():
                        body += chunk
                        if len(body) > max_body:
                            break
                    return HttpResult(status=resp.status_code, body=body[:max_body])
            except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
                if "CERTIFICATE_VERIFY_FAILED" in str(exc):  # another address would not fix a bad certificate
                    return HttpResult(error="The receiver's security certificate is not valid for this address.")
                last = "Could not connect."
                continue
            except httpx.TimeoutException:
                return HttpResult(error=f"No answer within {int(TIMEOUT)} seconds.")
            except httpx.HTTPError as exc:
                return HttpResult(error=f"Connection failed ({type(exc).__name__}).")
    return HttpResult(error=last)


async def post_json(
    url: str,
    payload: dict,
    *,
    resolver: Resolver | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    verify=True,
) -> tuple[bool, str]:
    """POST the payload. Returns (ok, short reason). Never raises."""
    res = await request_json("POST", url, payload, resolver=resolver, transport=transport, verify=verify)
    if res.error is not None:
        return False, res.error
    status = res.status or 0
    if 200 <= status < 300:
        return True, "ok"
    if 300 <= status < 400:
        return False, f"The address redirects ({status}); redirects are not followed."
    return False, f"The receiver answered HTTP {status}."


# ------------------------------------------------------------------ message building


def _clean(value: object, limit: int = 80) -> str:
    """Text that came from a machine or a feed: no control characters, bounded length."""
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value)).strip()
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _slack_escape(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


@dataclass(frozen=True)
class Message:
    event: str  # new_findings | machine_stale | test
    title: str
    lines: list[str]  # already cleaned, one item each
    more: int = 0  # items not listed
    link: str | None = None


def payload_for(kind: str, org_name: str, m: Message) -> dict:
    lines = list(m.lines) + ([f"…and {m.more} more"] if m.more else [])
    if kind == "slack":
        text_ = f"*{_slack_escape(m.title)}*\n" + "\n".join(_slack_escape(x) for x in lines)
        if m.link:
            text_ += f"\n<{m.link}|Open VRAS>"
        return {"text": text_[:3500]}
    if kind == "discord":
        text_ = f"**{m.title}**\n" + "\n".join(lines) + (f"\n{m.link}" if m.link else "")
        return {"content": text_[:1900], "allowed_mentions": {"parse": []}}  # never ping @everyone
    if kind == "teams":
        body = [{"type": "TextBlock", "text": m.title, "weight": "Bolder", "size": "Medium", "wrap": True}]
        body += [{"type": "TextBlock", "text": x, "wrap": True, "spacing": "None"} for x in lines]
        card = {
            "type": "AdaptiveCard",
            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
            "version": "1.4",
            "body": body,
        }
        if m.link:
            card["actions"] = [{"type": "Action.OpenUrl", "title": "Open VRAS", "url": m.link}]
        return {
            "type": "message",
            "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": card}],
        }
    return {  # generic
        "source": "VRAS",
        "event": m.event,
        "organization": org_name,
        "title": m.title,
        "items": lines,
        "more": m.more,
        "text": m.title + "\n" + "\n".join(lines),
        "link": m.link,
        "sent_at": datetime.now(UTC).isoformat(),
    }


def findings_message(hostname: str, findings: list[dict], link: str | None) -> Message:
    """findings: dicts with severity, cve_id, package, score, kev. Most severe first."""
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    ranked = sorted(findings, key=lambda f: (order.get(f["severity"], 9), -f["score"], f["cve_id"]))
    n = len(ranked)
    crit = sum(1 for f in ranked if f["severity"] == "CRITICAL")
    title = f"VRAS: {n} new finding{'s' if n != 1 else ''} on {_clean(hostname, 60)}"
    if crit:
        title += f" ({crit} critical)"
    lines = [
        f"{f['severity']} {f['score']:.0f} · {_clean(f['cve_id'], 30)} · {_clean(f['package'])}"
        + (" · CISA: exploited in the wild" if f.get("kev") else "")
        for f in ranked[:MAX_LINES]
    ]
    return Message("new_findings", title, lines, max(0, n - MAX_LINES), link)


def stale_message(machines: list[str], link: str | None) -> Message:
    n = len(machines)
    title = f"VRAS: {n} machine{'s have' if n != 1 else ' has'} stopped reporting (over 2 days)"
    lines = [_clean(x, 60) for x in machines[:MAX_LINES]]
    return Message("machine_stale", title, lines, max(0, n - MAX_LINES), link)


def test_message(org_name: str, link: str | None) -> Message:
    return Message(
        "test",
        "VRAS test message",
        [f"This channel is connected to {_clean(org_name, 60)}. You will get alerts here."],
        0,
        link,
    )


# ------------------------------------------------------------------ delivery and bookkeeping


@dataclass(frozen=True)
class Endpoint:
    id: object
    org_id: object
    name: str
    kind: str
    url: str


async def deliver(
    engine: AsyncEngine,
    endpoint: Endpoint,
    org_name: str,
    message: Message,
    *,
    resolver: Resolver | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[bool, str]:
    """Send one message and record the outcome on the endpoint."""
    ok, reason = await post_json(
        endpoint.url, payload_for(endpoint.kind, org_name, message), resolver=resolver, transport=transport
    )
    try:
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    """UPDATE webhook_endpoints SET last_attempt_at = now(),
                              last_ok_at = CASE WHEN :ok THEN now() ELSE last_ok_at END,
                              last_error = CASE WHEN :ok THEN NULL ELSE :err END,
                              failures = CASE WHEN :ok THEN 0 ELSE failures + 1 END
                       WHERE id = :id"""
                ),
                {"ok": ok, "err": None if ok else reason[:200], "id": endpoint.id},
            )
    except Exception:  # noqa: BLE001 - bookkeeping must never break the caller
        log.exception("Could not record webhook result for %s", endpoint.id)
    if not ok:
        log.warning("Webhook %s (%s) failed: %s", endpoint.name, endpoint.kind, reason)
    return ok, reason


@dataclass(frozen=True)
class Job:
    endpoint: Endpoint
    org_name: str
    message: Message


async def prepare_new_findings(
    conn: AsyncConnection, settings: Settings, org_id, hostname: str, findings: list[dict]
) -> list[Job]:
    """Which endpoints should hear about these new findings. Runs inside the caller's transaction."""
    if not findings:
        return []
    rows = (
        await conn.execute(
            text(
                """SELECT w.id, w.org_id, w.name, w.kind, w.url, w.on_new_finding, w.severity_threshold,
                          w.on_new_kev, o.name AS org_name
                   FROM webhook_endpoints w JOIN organizations o ON o.id = w.org_id
                   WHERE w.org_id = :o AND w.is_active AND (w.on_new_finding OR w.on_new_kev)"""
            ),
            {"o": org_id},
        )
    ).all()
    if not rows:
        return []
    if any(r.on_new_kev for r in rows):
        kev = {
            r.cve_id
            for r in await conn.execute(
                text("SELECT DISTINCT cve_id FROM exploit_references WHERE source = 'cisa_kev' AND cve_id = ANY(CAST(:c AS text[]))"),
                {"c": [f["cve_id"] for f in findings]},
            )
        }
        findings = [{**f, "kev": f["cve_id"] in kev} for f in findings]
    link = settings.dashboard_url.rstrip("/") + "/risks" if settings.dashboard_url else None
    jobs = []
    for r in rows:
        hits = [
            f
            for f in findings
            if (r.on_new_finding and meets_threshold(f["severity"], r.severity_threshold))
            or (r.on_new_kev and f.get("kev"))
        ]
        if hits:
            jobs.append(Job(Endpoint(r.id, r.org_id, r.name, r.kind, r.url), r.org_name, findings_message(hostname, hits, link)))
    return jobs


async def send_jobs(engine: AsyncEngine, jobs: list[Job], **kw) -> None:
    """Deliver in parallel. Never raises."""
    if not jobs:
        return
    results = await asyncio.gather(*(deliver(engine, j.endpoint, j.org_name, j.message, **kw) for j in jobs), return_exceptions=True)
    for r in results:
        if isinstance(r, Exception):
            log.error("Webhook delivery crashed: %r", r)


async def notify_stale_machines(engine: AsyncEngine, settings: Settings, **kw) -> int:
    """Daily job: tell each organization's stale-machine endpoints about machines that went quiet.
    Returns the number of machines announced."""
    announced = 0
    async with engine.begin() as conn:
        orgs = (
            await conn.execute(
                text(
                    """SELECT DISTINCT w.org_id, o.name FROM webhook_endpoints w JOIN organizations o ON o.id = w.org_id
                       WHERE w.is_active AND w.on_machine_stale"""
                )
            )
        ).all()
    link = settings.dashboard_url.rstrip("/") + "/machines" if settings.dashboard_url else None
    for org in orgs:
        async with engine.begin() as conn:
            machines = (
                await conn.execute(
                    text(
                        f"""SELECT id, COALESCE(display_name, hostname) AS label, last_seen_at FROM agents
                            WHERE org_id = :o AND is_active AND last_seen_at IS NOT NULL
                              AND last_seen_at < now() - interval '48 hours'
                              AND last_seen_at > now() - interval '{STALE_DAYS_MAX} days'
                              AND stale_alert_for IS DISTINCT FROM last_seen_at
                            ORDER BY last_seen_at DESC"""
                    ),
                    {"o": org.org_id},
                )
            ).all()
            endpoints = (
                await conn.execute(
                    text(
                        """SELECT id, org_id, name, kind, url FROM webhook_endpoints
                           WHERE org_id = :o AND is_active AND on_machine_stale"""
                    ),
                    {"o": org.org_id},
                )
            ).all()
        if not machines or not endpoints:
            continue
        message = stale_message([m.label for m in machines], link)
        results = await asyncio.gather(
            *(deliver(engine, Endpoint(e.id, e.org_id, e.name, e.kind, e.url), org.name, message, **kw) for e in endpoints)
        )
        if any(ok for ok, _ in results):  # told at least one channel: do not repeat tomorrow
            async with engine.begin() as conn:
                await conn.execute(
                    text("UPDATE agents SET stale_alert_for = last_seen_at WHERE id = ANY(CAST(:ids AS uuid[]))"),
                    {"ids": [str(m.id) for m in machines]},
                )
            announced += len(machines)
    return announced
