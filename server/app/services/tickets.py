"""Ticket hand-off: turn one Actions card into a ticket and put it where the team works.

Four ways, chosen per destination (an admin sets destinations up once):
  github_link  VRAS builds GitHub's "New issue" address with the title and text filled in. Nothing is sent or stored; the
               person opens it and presses Submit in their own GitHub session.
  webhook      VRAS POSTs the ticket as JSON to a secret URL (Jira Automation incoming webhook, Zapier, n8n, ...).
  github_api   VRAS creates the issue with a personal access token (stored encrypted).
  jira_api     VRAS creates the issue in a Jira Cloud project with an e-mail + API token (stored encrypted).
All outbound requests go through webhooks.request_json, so they get the same protections (https, public addresses, no
redirects). GitHub is always api.github.com; a Jira site must be a public https host.
E-mail and "copy as text" need no destination: the dashboard builds them from the same text.
"""

import base64
import json
import re
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

from app.services import guidance, webhooks

KINDS = ("github_link", "webhook", "github_api", "jira_api")
MAX_DESTINATIONS = 10
MAX_PER_HOUR = 60  # tickets created per organization per hour (a runaway script must not spam GitHub or Jira)
REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$")
JIRA_PROJECT_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,19}$")
GITHUB_API = "https://api.github.com"
MAX_URL_LENGTH = 7000  # GitHub refuses longer addresses
RESPONSE_LIMIT = 262144


@dataclass(frozen=True)
class TicketText:
    title: str
    body: str  # Markdown
    email_body: str  # plain text, short enough for a mailto: link


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def build(action: dict, org_name: str, dashboard_url: str | None, machine_limit: int = 25) -> TicketText:
    """The ticket for one action (an item of build_actions()'s lists)."""
    pkg, installed, target = action["package_name"], action["installed_version"], action["target_version"]
    machines = [m["hostname"] for m in action["machines"]]
    count = action["machine_count"]
    on = f"on {_plural(count, 'machine')}"
    if target:
        title = f"Update {pkg} {installed} → {target}+ {on}"
    else:
        title = f"{pkg} {installed}: no fix released yet {on}"
    title = f"[{action['worst_severity']}] {title}"[:200]

    lines = [
        f"**Severity:** {action['worst_severity']} (highest risk score {action['top_score']:g} of 100)",
        (
            f"**Clears:** {_plural(action['findings_cleared'], 'finding')} {on}"
            + (
                (f", about {round(action['risk_removed_pct'])}% of the open risk" if round(action["risk_removed_pct"]) >= 1 else ", under 1% of the open risk")
                if action["risk_removed_pct"] > 0
                else ""
            )
            if target
            else f"**Open:** {_plural(action['findings_remaining'], 'finding')} {on}, none with a released fix"
        ),
    ]
    if action["kev_count"]:
        due = f", CISA due date {action['kev_due']}" if action.get("kev_due") else ""
        lines.append(f"**Exploited in the wild:** {_plural(action['kev_count'], 'CVE')} on CISA's known-exploited list{due}")
    if action["ransomware"]:
        lines.append("**Known to be used by ransomware groups**")
    if target:
        lines.append(f"**Plan for:** {guidance.RESTART_LABELS[guidance.build(action).restart]}")
    if action["findings_remaining"] and target:
        lines.append(f"**Not covered:** {_plural(action['findings_remaining'], 'other finding')} in this package has no fix yet")
    if action["cve_ids"]:
        lines.append("**CVEs:** " + ", ".join(action["cve_ids"]) + (" …" if action["findings_cleared"] > len(action["cve_ids"]) else ""))
    if machines:
        shown = machines[:machine_limit]
        more = count - len(shown)
        lines.append("**Machines:** " + ", ".join(shown) + (f" and {more} more" if more > 0 else ""))
    parts = ["\n".join(f"- {x}" for x in lines)]
    command = action["fix_command"] if target else None  # a package with no fix has nothing to run
    if command:
        parts.append("Run on each machine:\n\n```\n" + command + "\n```")
    else:
        parts.append("There is nothing to install yet. Check again after the next update, or reduce exposure (remove the package or limit who can reach it).")
    if dashboard_url:
        parts.append(f"Details: {dashboard_url.rstrip('/')}/actions")
    parts.append(f"_Created by VRAS for {org_name}._")
    body = "\n\n".join(parts)

    short = [title, ""]
    short += [re.sub(r"\*\*", "", f"- {x}") for x in lines[:4]]
    if command:
        short += ["", "Run on each machine:", command]
    if dashboard_url:
        short += ["", f"Details: {dashboard_url.rstrip('/')}/actions"]
    return TicketText(title, body, "\n".join(short)[:1500])


# ------------------------------------------------------------------ destinations


def github_new_issue_url(repo: str, action: dict, org_name: str, dashboard_url: str | None) -> str:
    """GitHub's pre-filled "New issue" page. The machine list is shortened until the address fits."""
    for limit in (25, 10, 3, 0):
        t = build(action, org_name, dashboard_url, limit)
        url = f"https://github.com/{repo}/issues/new?title={quote(t.title, safe='')}&body={quote(t.body, safe='')}"
        if len(url) <= MAX_URL_LENGTH:
            return url
    t = build(action, org_name, None, 0)
    return f"https://github.com/{repo}/issues/new?title={quote(t.title, safe='')}&body={quote(t.body[:1500], safe='')}"


def webhook_payload(action: dict, text: TicketText, org_name: str) -> dict:
    """Generic ticket JSON. Jira Automation, Zapier or n8n can map any of these fields."""
    return {
        "event": "vras.ticket",
        "organization": org_name,
        "title": text.title,
        "summary": text.title,
        "body": text.body,
        "description": text.body,
        "severity": action["worst_severity"],
        "package": action["package_name"],
        "installed_version": action["installed_version"],
        "target_version": action["target_version"],
        "fix_command": action["fix_command"],
        "machine_count": action["machine_count"],
        "machines": [m["hostname"] for m in action["machines"]],
        "cve_ids": action["cve_ids"],
        "kev_count": action["kev_count"],
        "kev_due": str(action["kev_due"]) if action.get("kev_due") else None,
        "ransomware": action["ransomware"],
    }


@dataclass(frozen=True)
class Created:
    ok: bool
    detail: str
    url: str | None = None
    ref: str | None = None


def _json(body: bytes) -> dict:
    try:
        data = json.loads(body.decode("utf-8", "replace"))
        return data if isinstance(data, dict) else {}
    except ValueError:
        return {}


def normalize_site(site: str) -> str:
    """'https://example.atlassian.net/' → 'https://example.atlassian.net'. Raises UnsafeUrl."""
    host, _ = webhooks.check_url(site if "://" in site else f"https://{site}")
    return f"https://{host}"


def _github_headers(token: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }


def _github_reason(status: int, body: bytes) -> str:
    if status == 401:
        return "GitHub did not accept the token (wrong, expired or revoked)."
    if status == 403:
        return "GitHub refused: the token lacks permission to create issues in this repository, or a rate limit was hit."
    if status in (404, 410):
        return "GitHub cannot find this repository, or issues are switched off, or the token cannot see it."
    if status == 422:
        return "GitHub rejected the issue: " + (_json(body).get("message") or "invalid")[:150]
    return f"GitHub answered HTTP {status}."


async def github_check(repo: str, token: str, **kw) -> Created:
    res = await webhooks.request_json("GET", f"{GITHUB_API}/repos/{repo}", headers=_github_headers(token), max_body=RESPONSE_LIMIT, **kw)
    if res.error:
        return Created(False, res.error)
    if res.status != 200:
        return Created(False, _github_reason(res.status or 0, res.body))
    if _json(res.body).get("has_issues") is False:
        return Created(False, "Issues are switched off for this repository.")
    return Created(True, "Connected.")


async def github_create(repo: str, token: str, text: TicketText, **kw) -> Created:
    res = await webhooks.request_json(
        "POST", f"{GITHUB_API}/repos/{repo}/issues", {"title": text.title, "body": text.body},
        headers=_github_headers(token), max_body=RESPONSE_LIMIT, **kw,
    )  # fmt: skip
    if res.error:
        return Created(False, res.error)
    if res.status != 201:
        return Created(False, _github_reason(res.status or 0, res.body))
    data = _json(res.body)
    url = data.get("html_url") if isinstance(data.get("html_url"), str) and data["html_url"].startswith("https://github.com/") else None
    return Created(True, "Issue created.", url, f"#{data.get('number')}" if data.get("number") else None)


def _jira_headers(email: str, token: str) -> dict[str, str]:
    basic = base64.b64encode(f"{email}:{token}".encode()).decode()
    return {"Authorization": f"Basic {basic}", "Accept": "application/json"}


def _jira_reason(status: int, body: bytes) -> str:
    if status == 401:
        return "Jira did not accept the e-mail and API token."
    if status == 403:
        return "Jira refused: this account may not create issues in the project."
    if status == 404:
        return "Jira cannot find the project (check the site address and the project key)."
    if status == 400:
        errors = _json(body).get("errors")
        detail = "; ".join(f"{k}: {v}" for k, v in errors.items())[:200] if isinstance(errors, dict) and errors else "invalid"
        return f"Jira rejected the issue ({detail})."
    return f"Jira answered HTTP {status}."


def _adf(markdown: str) -> dict:
    """Atlassian's document format: plain paragraphs, with fenced code kept as a code block."""
    content: list[dict] = []
    for block in re.split(r"\n{2,}", markdown):
        if block.startswith("```"):
            code = block.strip("`\n")
            content.append({"type": "codeBlock", "content": [{"type": "text", "text": code or " "}]})
        else:
            clean = re.sub(r"[*_]{1,2}", "", block)
            content.append({"type": "paragraph", "content": [{"type": "text", "text": clean or " "}]})
    return {"type": "doc", "version": 1, "content": content}


async def jira_check(site: str, project: str, email: str, token: str, **kw) -> Created:
    res = await webhooks.request_json(
        "GET", f"{site}/rest/api/3/project/{quote(project, safe='')}", headers=_jira_headers(email, token), max_body=RESPONSE_LIMIT, **kw
    )
    if res.error:
        return Created(False, res.error)
    if res.status != 200:
        return Created(False, _jira_reason(res.status or 0, res.body))
    return Created(True, "Connected.")


async def jira_create(site: str, project: str, issue_type: str, email: str, token: str, text: TicketText, **kw) -> Created:
    payload = {
        "fields": {
            "project": {"key": project},
            "summary": text.title[:250],
            "issuetype": {"name": issue_type},
            "description": _adf(text.body),
        }
    }
    res = await webhooks.request_json(
        "POST", f"{site}/rest/api/3/issue", payload, headers=_jira_headers(email, token), max_body=RESPONSE_LIMIT, **kw
    )
    if res.error:
        return Created(False, res.error)
    if res.status != 201:
        return Created(False, _jira_reason(res.status or 0, res.body))
    key = _json(res.body).get("key")
    if not isinstance(key, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]+-\d+", key):
        return Created(True, "Issue created.")
    return Created(True, "Issue created.", f"{site}/browse/{key}", key)


def site_host(site: str) -> str:
    return urlsplit(site).hostname or site
