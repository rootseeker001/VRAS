"""MSP partner accounts (Phase 2 item 3).

A partner is a managed-service provider with several client organizations. This module holds the rules:

* who is staff of which partner, and how a person is found by e-mail,
* the client overview, client creation, the shared machine pool,
* the logo check (a small PNG or JPEG is re-encoded, so what is stored is always a plain, small PNG),
* the branding that documents carry (`branding_for_org`).

Branding changes how a document looks, never what it says about the findings. The VRAS name stays in the body text of the
documents; only the "Powered by VRAS" credit line can be hidden, and the insurer pack's signature is always VRAS's.
"""

import csv
import io
import json
import re
from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.errors import ApiError

STAFF_ROLES = ("admin", "analyst", "viewer")
MAX_LOGO_UPLOAD = 300 * 1024  # what we accept
MAX_LOGO_STORED = 100 * 1024  # what we keep (the column enforces it too)
LOGO_BOX = (360, 120)  # the largest size kept, in pixels; PDFs show it far smaller
HEX = re.compile(r"^#[0-9a-fA-F]{6}$")
DEFAULT_COLOR = "#1d4ed8"


@dataclass(frozen=True)
class Branding:
    """What a document needs to carry a partner's look. Any field can be empty."""

    partner_name: str
    name: str | None
    color: str | None
    logo: bytes | None  # PNG
    hide_credit: bool

    @property
    def display_name(self) -> str:
        return self.name or self.partner_name

    @property
    def accent(self) -> str:
        return self.color or DEFAULT_COLOR


# ---- who is staff ----


async def membership(conn: AsyncConnection, user_id: UUID) -> dict | None:
    """The partner this person works for, with their role there."""
    r = (
        await conn.execute(
            text(
                """SELECT p.id, p.name, p.machine_pool, pm.role FROM partner_members pm
                   JOIN partners p ON p.id = pm.partner_id WHERE pm.user_id = :u"""
            ),
            {"u": user_id},
        )
    ).first()
    return None if r is None else {"id": r.id, "name": r.name, "machine_pool": r.machine_pool, "role": r.role}


async def machines_used(conn: AsyncConnection, partner_id: UUID) -> int:
    return (
        await conn.execute(
            text(
                """SELECT count(*) FROM agents a JOIN organizations o ON o.id = a.org_id
                   WHERE o.partner_id = :p AND a.is_active"""
            ),
            {"p": partner_id},
        )
    ).scalar_one()


async def find_user_by_email(conn: AsyncConnection, email: str) -> UUID | None:
    """An existing VRAS account for this e-mail. There are no partner invitations: the person signs up first."""
    e = email.strip().lower()
    for sql in (
        "SELECT user_id FROM org_members WHERE lower(email) = :e LIMIT 1",
        "SELECT user_id FROM partner_members WHERE lower(email) = :e LIMIT 1",
    ):
        r = (await conn.execute(text(sql), {"e": e})).first()
        if r:
            return r.user_id
    # A person who signed up but has not created an organization yet exists only in the login provider's table.
    if (await conn.execute(text("SELECT to_regclass('auth.users')"))).scalar_one() is not None:
        r = (await conn.execute(text("SELECT id FROM auth.users WHERE lower(email) = :e LIMIT 1"), {"e": e})).first()
        if r:
            return r.id
    return None


async def add_staff(conn: AsyncConnection, partner_id: UUID, email: str, role: str) -> dict:
    if role not in STAFF_ROLES:
        raise ApiError(400, "BAD_ROLE", "Role must be admin, analyst or viewer")
    user_id = await find_user_by_email(conn, email)
    if user_id is None:
        raise ApiError(
            404,
            "NO_SUCH_ACCOUNT",
            "No VRAS account uses that e-mail. Ask the person to sign up first, then add them.",
        )
    taken = (
        await conn.execute(
            text("SELECT partner_id FROM partner_members WHERE user_id = :u"), {"u": user_id}
        )
    ).first()
    if taken is not None:
        raise ApiError(409, "ALREADY_STAFF", "That person already works for a partner account")
    await conn.execute(
        text("INSERT INTO partner_members (partner_id, user_id, email, role) VALUES (:p, :u, lower(:e), :r)"),
        {"p": partner_id, "u": user_id, "e": email.strip(), "r": role},
    )
    return {"user_id": user_id, "email": email.strip().lower(), "role": role}


async def log(conn: AsyncConnection, partner_id: UUID, actor_email: str | None, action: str, detail: dict | None = None) -> None:
    await conn.execute(
        text("INSERT INTO partner_log (partner_id, actor_email, action, detail) VALUES (:p, :e, :a, CAST(:d AS jsonb))"),
        {"p": partner_id, "e": actor_email, "a": action, "d": json.dumps(detail or {})},
    )


# ---- clients ----


async def clients(conn: AsyncConnection, partner_id: UUID) -> list[dict]:
    rows = await conn.execute(
        text(
            """SELECT o.id, o.name, o.created_at, o.suspended_at,
                      (SELECT count(*) FROM agents a WHERE a.org_id = o.id AND a.is_active) AS machines,
                      (SELECT count(*) FROM risk_scores r WHERE r.org_id = o.id AND r.status = 'open'
                                                              AND r.severity_label = 'CRITICAL') AS critical,
                      (SELECT count(*) FROM risk_scores r WHERE r.org_id = o.id AND r.status = 'open'
                                                              AND r.severity_label = 'HIGH') AS high,
                      (SELECT count(*) FROM risk_scores r WHERE r.org_id = o.id AND r.status = 'open') AS open_total,
                      (SELECT max(a.last_seen_at) FROM agents a WHERE a.org_id = o.id) AS last_seen_at
               FROM organizations o WHERE o.partner_id = :p
               ORDER BY critical DESC, high DESC, lower(o.name) LIMIT 2000"""
        ),
        {"p": partner_id},
    )
    return [
        {
            "id": r.id,
            "name": r.name,
            "machine_count": r.machines,
            "open_critical": r.critical,
            "open_high": r.high,
            "open_total": r.open_total,
            "last_seen_at": r.last_seen_at,
            "created_at": r.created_at,
            "suspended": r.suspended_at is not None,
        }
        for r in rows
    ]


def _cell(v: object) -> str:
    s = str(v if v is not None else "")
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def clients_csv(rows: list[dict]) -> bytes:
    out = io.StringIO(newline="")
    w = csv.writer(out)
    w.writerow(["client", "machines", "open_critical", "open_high", "open_total", "last_seen", "suspended"])
    for c in rows:
        seen = c["last_seen_at"].isoformat() if c["last_seen_at"] else ""
        w.writerow([_cell(c["name"]), c["machine_count"], c["open_critical"], c["open_high"], c["open_total"], seen, "yes" if c["suspended"] else "no"])
    return out.getvalue().encode("utf-8-sig")


# ---- logo ----


def normalize_logo(data: bytes) -> bytes:
    """A PNG or JPEG, re-encoded as a small PNG. Re-encoding drops anything hidden in the upload (metadata, trailers)."""
    from PIL import Image, UnidentifiedImageError

    if not data:
        raise ApiError(400, "BAD_LOGO", "No image was sent")
    if len(data) > MAX_LOGO_UPLOAD:
        raise ApiError(413, "LOGO_TOO_LARGE", f"The logo must be under {MAX_LOGO_UPLOAD // 1024} KB")
    try:
        with Image.open(io.BytesIO(data)) as probe:
            if probe.format not in ("PNG", "JPEG"):
                raise ApiError(400, "BAD_LOGO", "The logo must be a PNG or JPEG image")
            if probe.width * probe.height > 25_000_000:
                raise ApiError(400, "BAD_LOGO", "That image has too many pixels; use a small logo")
            img = probe.convert("RGBA")
    except ApiError:
        raise
    except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError) as exc:
        raise ApiError(400, "BAD_LOGO", "That file is not a readable PNG or JPEG image") from exc
    img.thumbnail(LOGO_BOX)
    out = io.BytesIO()
    img.save(out, format="PNG", optimize=True)
    png = out.getvalue()
    if len(png) > MAX_LOGO_STORED:
        raise ApiError(413, "LOGO_TOO_LARGE", "The logo is still over 100 KB after resizing; use a simpler image")
    return png


# ---- branding ----


async def branding_for_org(conn: AsyncConnection, org_id: UUID) -> Branding | None:
    """The look documents of this organization carry, or None when it has no partner or its partner set nothing."""
    r = (
        await conn.execute(
            text(
                """SELECT p.name, p.brand_name, p.brand_color, p.brand_logo, p.hide_vras_credit
                   FROM organizations o JOIN partners p ON p.id = o.partner_id WHERE o.id = :o"""
            ),
            {"o": org_id},
        )
    ).first()
    if r is None:
        return None
    if not (r.brand_name or r.brand_color or r.brand_logo or r.hide_vras_credit):
        return None
    return Branding(
        partner_name=r.name,
        name=r.brand_name,
        color=r.brand_color,
        logo=bytes(r.brand_logo) if r.brand_logo else None,
        hide_credit=r.hide_vras_credit,
    )


def clean_color(value: str | None) -> str | None:
    if value is None or not value.strip():
        return None
    v = value.strip()
    if not HEX.match(v):
        raise ApiError(400, "BAD_COLOR", "The accent colour must look like #1d4ed8")
    return v.lower()
