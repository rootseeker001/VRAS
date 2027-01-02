"""Insurer evidence pack (9g): a one-page, dated, signed summary for cyber-insurance questionnaires.

Admins make and download it. Two public routes let an insurer check a pack without an account: the signing key's public
half, and a verify route that takes the downloaded .json and says whether it is genuine and unchanged.
"""

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.db import get_conn
from app.deps import OrgCtx, require_role
from app.schemas.api import EvidenceKey, EvidenceVerifyResult, InsurerPackView
from app.services import audit, insurer, insurer_files, partners

router = APIRouter(tags=["Insurer evidence"])


async def _pack(conn: AsyncConnection, org: OrgCtx, days: int, group_id: UUID | None) -> dict:
    name = (await conn.execute(text("SELECT name FROM organizations WHERE id = :o"), {"o": org.org_id})).scalar_one()
    return await insurer.build_pack(conn, org.org_id, name, days=days, group_id=group_id)


@router.get("/insurer-pack", response_model=InsurerPackView)
async def view_pack(
    days: int = Query(default=90, ge=30, le=365),
    group_id: UUID | None = None,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> dict:
    """The pack as data. Not signed until it is downloaded."""
    pack = await _pack(conn, org, days, group_id)
    key = insurer.public_info() if insurer.configured() else None
    return {"pack": pack, "signing_configured": insurer.configured(), "key_id": key["key_id"] if key else None}


async def _download(kind: str, days: int, group_id: UUID | None, org: OrgCtx, conn: AsyncConnection) -> Response:
    if not insurer.configured():
        insurer.public_info()  # raises 503 EVIDENCE_SIGNING_NOT_CONFIGURED
    pack = await _pack(conn, org, days, group_id)
    signature = insurer.sign(pack)
    if kind == "json":
        content, media = insurer_files.json_bytes(pack, signature), "application/json"
    else:
        content, media = insurer_files.pdf_bytes(pack, signature, await partners.branding_for_org(conn, org.org_id)), "application/pdf"
    await audit.record(
        conn, org.org_id, org.user_id, org.email, "insurer_pack.export", "insurer_pack",
        {"format": kind, "period_days": days, "group": bool(group_id), "fingerprint": pack["fingerprint"][:16], "key_id": signature["key_id"]},
    )
    return Response(
        content=content,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{insurer_files.filename(pack, kind)}"', "Cache-Control": "no-store"},
    )


@router.get("/insurer-pack/pdf")
async def download_pdf(
    days: int = Query(default=90, ge=30, le=365),
    group_id: UUID | None = None,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> Response:
    return await _download("pdf", days, group_id, org, conn)


@router.get("/insurer-pack/json")
async def download_json(
    days: int = Query(default=90, ge=30, le=365),
    group_id: UUID | None = None,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> Response:
    return await _download("json", days, group_id, org, conn)


# ------------------------------------------------------------------ public


class VerifyIn(BaseModel):
    """Either `raw`, the downloaded file's own text (what the page sends), or the parsed `pack` and `signature`."""

    raw: str | None = Field(default=None, max_length=1_000_000)
    pack: dict[str, Any] | None = None
    signature: dict[str, Any] | None = None


@router.get("/evidence/key", response_model=EvidenceKey)
async def public_key() -> dict:
    """The public half of the key that signs evidence packs. No sign-in needed."""
    return insurer.public_info()


@router.post("/evidence/verify", response_model=EvidenceVerifyResult)
async def verify(body: VerifyIn) -> dict:
    """Is this pack genuine and unchanged? No sign-in needed; nothing is stored or logged."""
    if body.raw is not None:
        return insurer.verify_text(body.raw)
    return insurer.verify(body.pack, body.signature)
