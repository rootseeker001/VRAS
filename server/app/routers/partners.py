"""MSP partner accounts: the all-clients page, client creation, staff, shared machine pool (read-only here) and branding."""

import base64
from uuid import UUID

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.db import get_conn
from app.deps import OrgCtx, PartnerCtx, current_org, current_partner, require_partner_role
from app.errors import ApiError
from app.routers.orgs import make_slug
from app.schemas.api import (
    OrgBranding,
    PartnerBranding,
    PartnerBrandingUpdate,
    PartnerClient,
    PartnerClientCreate,
    PartnerLogItem,
    PartnerOverview,
    PartnerRef,
    PartnerStaff,
    PartnerStaffAdd,
    PartnerStaffUpdate,
)
from app.services import audit, partners

router = APIRouter(tags=["MSP partner"])

MAX_CLIENTS = 500


def _data_url(png: bytes | None) -> str | None:
    return None if not png else "data:image/png;base64," + base64.b64encode(bytes(png)).decode()


async def _ref(conn: AsyncConnection, p: PartnerCtx) -> PartnerRef:
    pool = (await conn.execute(text("SELECT machine_pool FROM partners WHERE id = :p"), {"p": p.partner_id})).scalar_one()
    return PartnerRef(id=p.partner_id, name=p.partner_name, role=p.role, machine_pool=pool, machines_used=await partners.machines_used(conn, p.partner_id))


@router.get("/partner", response_model=PartnerOverview)
async def overview(p: PartnerCtx = Depends(current_partner), conn: AsyncConnection = Depends(get_conn, scope="function")) -> PartnerOverview:
    """The all-clients page: every client organization with its machines and open critical and high findings."""
    rows = await partners.clients(conn, p.partner_id)
    return PartnerOverview(partner=await _ref(conn, p), clients=[PartnerClient(**r) for r in rows])


@router.get("/partner/clients.csv")
async def clients_csv(p: PartnerCtx = Depends(current_partner), conn: AsyncConnection = Depends(get_conn, scope="function")) -> Response:
    content = partners.clients_csv(await partners.clients(conn, p.partner_id))
    return Response(
        content=content,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="vras-clients.csv"', "Cache-Control": "no-store"},
    )


@router.post("/partner/clients", status_code=201, response_model=PartnerClient)
async def create_client(
    body: PartnerClientCreate,
    p: PartnerCtx = Depends(require_partner_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> PartnerClient:
    """Create a client organization under this partner. Partner staff reach it at once; invite the client's own people from its Team page."""
    n = (await conn.execute(text("SELECT count(*) FROM organizations WHERE partner_id = :p"), {"p": p.partner_id})).scalar_one()
    if n >= MAX_CLIENTS:
        raise ApiError(409, "CLIENT_LIMIT", f"A partner account can hold {MAX_CLIENTS} clients. Contact the VRAS owner for more.")
    name = body.name.strip()
    if not name:
        raise ApiError(400, "BAD_NAME", "Give the client a name")
    org = (
        await conn.execute(
            text("INSERT INTO organizations (name, slug, partner_id) VALUES (:n, :s, :p) RETURNING id, created_at"),
            {"n": name, "s": make_slug(name), "p": p.partner_id},
        )
    ).one()
    await audit.record(conn, org.id, p.user_id, p.email, "partner.client_created", str(org.id), {"partner": p.partner_name})
    await partners.log(conn, p.partner_id, p.email, "client.create", {"client": name})
    return PartnerClient(
        id=org.id, name=name, machine_count=0, open_critical=0, open_high=0, open_total=0,
        last_seen_at=None, created_at=org.created_at, suspended=False,
    )  # fmt: skip


@router.get("/partner/staff", response_model=list[PartnerStaff])
async def staff(p: PartnerCtx = Depends(current_partner), conn: AsyncConnection = Depends(get_conn, scope="function")) -> list[PartnerStaff]:
    rows = await conn.execute(
        text("SELECT user_id, email, role, added_at FROM partner_members WHERE partner_id = :p ORDER BY added_at, email"),
        {"p": p.partner_id},
    )
    return [PartnerStaff(user_id=r.user_id, email=r.email, role=r.role, added_at=r.added_at) for r in rows]


@router.post("/partner/staff", status_code=201, response_model=PartnerStaff)
async def add_staff(
    body: PartnerStaffAdd,
    p: PartnerCtx = Depends(require_partner_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> PartnerStaff:
    """Give an existing VRAS account access to every client. The person signs up first; there are no partner invitations."""
    added = await partners.add_staff(conn, p.partner_id, body.email, body.role)
    await partners.log(conn, p.partner_id, p.email, "staff.add", {"email": added["email"], "role": body.role})
    row = (
        await conn.execute(
            text("SELECT user_id, email, role, added_at FROM partner_members WHERE partner_id = :p AND user_id = :u"),
            {"p": p.partner_id, "u": added["user_id"]},
        )
    ).one()
    return PartnerStaff(user_id=row.user_id, email=row.email, role=row.role, added_at=row.added_at)


async def _other_admins(conn: AsyncConnection, partner_id: UUID, user_id: UUID) -> int:
    return (
        await conn.execute(
            text("SELECT count(*) FROM partner_members WHERE partner_id = :p AND role = 'admin' AND user_id <> :u"),
            {"p": partner_id, "u": user_id},
        )
    ).scalar_one()


async def _staff_row(conn: AsyncConnection, partner_id: UUID, user_id: UUID):
    r = (
        await conn.execute(
            text("SELECT user_id, email, role, added_at FROM partner_members WHERE partner_id = :p AND user_id = :u"),
            {"p": partner_id, "u": user_id},
        )
    ).first()
    if r is None:
        raise ApiError(404, "NOT_FOUND", "That person is not on this partner's staff")
    return r


@router.patch("/partner/staff/{user_id}", response_model=PartnerStaff)
async def change_staff_role(
    user_id: UUID,
    body: PartnerStaffUpdate,
    p: PartnerCtx = Depends(require_partner_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> PartnerStaff:
    cur = await _staff_row(conn, p.partner_id, user_id)
    if cur.role == "admin" and body.role != "admin" and await _other_admins(conn, p.partner_id, user_id) == 0:
        raise ApiError(409, "LAST_ADMIN", "A partner account needs at least one admin")
    await conn.execute(text("UPDATE partner_members SET role = :r WHERE partner_id = :p AND user_id = :u"), {"r": body.role, "p": p.partner_id, "u": user_id})
    await partners.log(conn, p.partner_id, p.email, "staff.role", {"email": cur.email, "role": body.role})
    return PartnerStaff(user_id=cur.user_id, email=cur.email, role=body.role, added_at=cur.added_at)


@router.delete("/partner/staff/{user_id}", status_code=204)
async def remove_staff(
    user_id: UUID,
    p: PartnerCtx = Depends(require_partner_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> Response:
    cur = await _staff_row(conn, p.partner_id, user_id)
    if cur.role == "admin" and await _other_admins(conn, p.partner_id, user_id) == 0:
        raise ApiError(409, "LAST_ADMIN", "A partner account needs at least one admin")
    await conn.execute(text("DELETE FROM partner_members WHERE partner_id = :p AND user_id = :u"), {"p": p.partner_id, "u": user_id})
    await partners.log(conn, p.partner_id, p.email, "staff.remove", {"email": cur.email})
    return Response(status_code=204)


async def _branding_out(conn: AsyncConnection, partner_id: UUID) -> PartnerBranding:
    r = (
        await conn.execute(
            text("SELECT brand_name, brand_color, brand_logo, hide_vras_credit FROM partners WHERE id = :p"), {"p": partner_id}
        )
    ).one()
    return PartnerBranding(brand_name=r.brand_name, brand_color=r.brand_color, hide_vras_credit=r.hide_vras_credit, logo_data_url=_data_url(r.brand_logo))


@router.get("/partner/branding", response_model=PartnerBranding)
async def get_branding(p: PartnerCtx = Depends(current_partner), conn: AsyncConnection = Depends(get_conn, scope="function")) -> PartnerBranding:
    return await _branding_out(conn, p.partner_id)


@router.put("/partner/branding", response_model=PartnerBranding)
async def set_branding(
    body: PartnerBrandingUpdate,
    p: PartnerCtx = Depends(require_partner_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> PartnerBranding:
    """Name, accent colour and the optional hiding of the "Powered by VRAS" credit. All three fields are required; send null or "" to clear one."""
    name = (body.brand_name or "").strip() or None
    color = partners.clean_color(body.brand_color)
    await conn.execute(
        text("UPDATE partners SET brand_name = :n, brand_color = :c, hide_vras_credit = :h, updated_at = now() WHERE id = :p"),
        {"n": name, "c": color, "h": body.hide_vras_credit, "p": p.partner_id},
    )
    await partners.log(conn, p.partner_id, p.email, "branding.update", {"name": name, "color": color, "hide_credit": body.hide_vras_credit})
    return await _branding_out(conn, p.partner_id)


@router.post("/partner/logo", response_model=PartnerBranding)
async def upload_logo(
    request: Request,
    p: PartnerCtx = Depends(require_partner_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> PartnerBranding:
    """The request body is the image itself (PNG or JPEG, under 300 KB). It is resized and stored as a small PNG."""
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > partners.MAX_LOGO_UPLOAD:
        raise ApiError(413, "LOGO_TOO_LARGE", f"The logo must be under {partners.MAX_LOGO_UPLOAD // 1024} KB")
    png = partners.normalize_logo(await request.body())
    await conn.execute(text("UPDATE partners SET brand_logo = :l, updated_at = now() WHERE id = :p"), {"l": png, "p": p.partner_id})
    await partners.log(conn, p.partner_id, p.email, "branding.logo", {"bytes": len(png)})
    return await _branding_out(conn, p.partner_id)


@router.delete("/partner/logo", response_model=PartnerBranding)
async def remove_logo(
    p: PartnerCtx = Depends(require_partner_role("admin")), conn: AsyncConnection = Depends(get_conn, scope="function")
) -> PartnerBranding:
    await conn.execute(text("UPDATE partners SET brand_logo = NULL, updated_at = now() WHERE id = :p"), {"p": p.partner_id})
    await partners.log(conn, p.partner_id, p.email, "branding.logo_removed")
    return await _branding_out(conn, p.partner_id)


@router.get("/partner/activity", response_model=list[PartnerLogItem])
async def activity(p: PartnerCtx = Depends(current_partner), conn: AsyncConnection = Depends(get_conn, scope="function")) -> list[PartnerLogItem]:
    rows = await conn.execute(
        text("SELECT id, actor_email, action, detail, created_at FROM partner_log WHERE partner_id = :p ORDER BY created_at DESC, id DESC LIMIT 100"),
        {"p": p.partner_id},
    )
    return [PartnerLogItem(id=r.id, actor_email=r.actor_email, action=r.action, detail=r.detail or {}, created_at=r.created_at) for r in rows]


@router.get("/branding", response_model=OrgBranding)
async def org_branding(org: OrgCtx = Depends(current_org), conn: AsyncConnection = Depends(get_conn, scope="function")) -> OrgBranding:
    """The look this organization's documents carry (set by its MSP partner). Empty for everyone else."""
    r = (
        await conn.execute(
            text(
                """SELECT p.name, p.brand_name, p.brand_color, p.brand_logo, p.hide_vras_credit
                   FROM organizations o JOIN partners p ON p.id = o.partner_id WHERE o.id = :o"""
            ),
            {"o": org.org_id},
        )
    ).first()
    if r is None:
        return OrgBranding(managed_by=None, brand_name=None, brand_color=None, hide_vras_credit=False, logo_data_url=None)
    return OrgBranding(
        managed_by=r.name, brand_name=r.brand_name, brand_color=r.brand_color,
        hide_vras_credit=r.hide_vras_credit, logo_data_url=_data_url(r.brand_logo),
    )  # fmt: skip
