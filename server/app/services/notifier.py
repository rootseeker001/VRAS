"""Outgoing e-mail: alerts, invitations and the weekly summary.

Two ways out, chosen by configuration:
* SMTP (SMTP_HOST set): any provider, e.g. a Gmail account with an app password;
* Resend's HTTP API (RESEND_API_KEY set): needs a verified domain for real recipients.
With neither nothing is sent; the alert is still recorded in the database so the dashboard can show it.
"""

import asyncio
import base64
import logging
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formataddr, parseaddr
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


Attachment = tuple[str, bytes, str]  # (file name, content, MIME type such as "text/csv")


def email_configured(settings: Settings) -> bool:
    return bool(settings.smtp_host or settings.resend_api_key)


def _smtp_sender(settings: Settings) -> str:
    return settings.smtp_from or formataddr(("VRAS", settings.smtp_user))


def _send_smtp_blocking(
    settings: Settings, to: list[str], subject: str, html: str, attachments: list[Attachment] | None = None
) -> None:
    msg = EmailMessage()
    msg["From"] = _smtp_sender(settings)
    msg["To"] = ", ".join(to)
    msg["Subject"] = subject
    msg["Reply-To"] = parseaddr(msg["From"])[1]
    msg.set_content("This message is best read in an HTML-capable e-mail program.")
    msg.add_alternative(html, subtype="html")
    for filename, data, mime in attachments or []:
        maintype, _, subtype = mime.partition("/")
        msg.add_attachment(data, maintype=maintype, subtype=subtype or "octet-stream", filename=filename)
    context = ssl.create_default_context()
    if settings.smtp_port == 465:
        server: smtplib.SMTP = smtplib.SMTP_SSL(settings.smtp_host, settings.smtp_port, timeout=20, context=context)
    else:
        server = smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=20)
    with server:
        if settings.smtp_port != 465:
            server.starttls(context=context)
        if settings.smtp_user:
            server.login(settings.smtp_user, settings.smtp_password)
        server.send_message(msg)


async def send_email(
    settings: Settings,
    to: list[str],
    subject: str,
    html: str,
    client: httpx.AsyncClient | None = None,
    attachments: list[Attachment] | None = None,
) -> bool:
    """True if the provider accepted the message."""
    if not to:
        return False
    if settings.smtp_host:
        try:
            await asyncio.to_thread(_send_smtp_blocking, settings, to, subject, html, attachments)
            return True
        except (OSError, smtplib.SMTPException) as exc:
            log.error("SMTP e-mail failed (%s): %s", subject, exc)
            return False
    if not settings.resend_api_key:
        log.info("E-mail not sent (no SMTP_HOST or RESEND_API_KEY configured): %s", subject)
        return False
    payload: dict = {"from": settings.alert_from_email, "to": to, "subject": subject, "html": html}
    if attachments:
        payload["attachments"] = [
            {"filename": name, "content": base64.b64encode(data).decode()} for name, data, _ in attachments
        ]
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
