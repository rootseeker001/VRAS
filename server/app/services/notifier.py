"""Alert emails through Resend (https://resend.com, free tier is enough to start).

Without RESEND_API_KEY nothing is sent; the alert is still recorded in the
database so the dashboard can show it.
"""

import logging
from html import escape

import httpx

from app.config import Settings

log = logging.getLogger(__name__)


def build_digest(rule_name: str, findings: list[dict], limit: int = 50) -> tuple[str, str]:
    """(subject, html) for one alert rule and the findings that newly triggered it."""
    subject = f"[VRAS] {len(findings)} new finding(s) matched '{rule_name}'"
    rows = "".join(
        "<tr>"
        f"<td>{escape(f['severity'])}</td><td>{escape(f['cve_id'])}</td>"
        f"<td>{escape(f['hostname'])}</td><td>{escape(f['package'])}</td>"
        f"<td>{f['score']:.1f}</td></tr>"
        for f in findings[:limit]
    )
    more = f"<p>...and {len(findings) - limit} more.</p>" if len(findings) > limit else ""
    html = (
        f"<p>Alert rule <b>{escape(rule_name)}</b> matched new findings:</p>"
        "<table border='1' cellpadding='4' cellspacing='0'>"
        "<tr><th>Severity</th><th>CVE</th><th>Machine</th><th>Package</th><th>Score</th></tr>"
        f"{rows}</table>{more}"
    )
    return subject, html


async def send_email(
    settings: Settings, to: list[str], subject: str, html: str, client: httpx.AsyncClient | None = None
) -> bool:
    """True if the provider accepted the message."""
    if not settings.resend_api_key or not to:
        log.info("Alert email not sent (no RESEND_API_KEY or no recipients): %s", subject)
        return False
    payload = {"from": settings.alert_from_email, "to": to, "subject": subject, "html": html}
    headers = {"Authorization": f"Bearer {settings.resend_api_key}"}
    own = client is None
    client = client or httpx.AsyncClient()
    try:
        resp = await client.post(
            "https://api.resend.com/emails", json=payload, headers=headers, timeout=20
        )
        if resp.status_code >= 300:
            log.error("Resend rejected the alert email: %s %s", resp.status_code, resp.text[:200])
            return False
        return True
    except httpx.HTTPError as exc:
        log.error("Alert email failed: %s", exc)
        return False
    finally:
        if own:
            await client.aclose()
