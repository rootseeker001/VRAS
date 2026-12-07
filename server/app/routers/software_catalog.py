"""The software catalog and deployment: everyone in the team can read the catalog; admins keep it and deploy from it."""

from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncConnection

from app.db import get_conn
from app.deps import OrgCtx, current_org, require_role
from app.errors import ApiError
from app.schemas.api import BatchApproveOut, CatalogIn, CatalogOut, DeployIn, DeployOut
from app.services import audit, software

router = APIRouter(prefix="/catalog", tags=["Software catalog"])

_COLS = "id, name, apt_name, dnf_name, winget_id, notes, created_by_email, created_at"


def _out(r) -> CatalogOut:
    return CatalogOut(
        id=r.id, name=r.name, apt_name=r.apt_name, dnf_name=r.dnf_name, winget_id=r.winget_id, notes=r.notes,
        created_by_email=r.created_by_email, created_at=r.created_at,
    )  # fmt: skip


def _exists() -> ApiError:
    return ApiError(409, "CATALOG_ITEM_EXISTS", "A program with that name is already in the catalog")


@router.get("", response_model=list[CatalogOut])
async def list_catalog(
    org: OrgCtx = Depends(current_org), conn: AsyncConnection = Depends(get_conn, scope="function")
) -> list[CatalogOut]:
    rows = await conn.execute(text(f"SELECT {_COLS} FROM software_catalog WHERE org_id = :o ORDER BY lower(name), id"), {"o": org.org_id})
    return [_out(r) for r in rows]


@router.post("", response_model=CatalogOut, status_code=201)
async def add_item(
    body: CatalogIn,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> CatalogOut:
    await conn.execute(text("SELECT 1 FROM organizations WHERE id = :o FOR UPDATE"), {"o": org.org_id})
    count = (await conn.execute(text("SELECT count(*) FROM software_catalog WHERE org_id = :o"), {"o": org.org_id})).scalar_one()
    if count >= software.MAX_CATALOG_ITEMS:
        raise ApiError(409, "CATALOG_LIMIT", f"The catalog can hold at most {software.MAX_CATALOG_ITEMS} programs")
    try:
        async with conn.begin_nested():
            row = (
                await conn.execute(
                    text(
                        f"""INSERT INTO software_catalog (org_id, name, apt_name, dnf_name, winget_id, notes, created_by_email)
                            VALUES (:o, :n, :a, :d, :w, :t, :e) RETURNING {_COLS}"""
                    ),
                    {"o": org.org_id, "n": body.name, "a": body.apt_name, "d": body.dnf_name, "w": body.winget_id, "t": body.notes, "e": org.email},
                )
            ).one()
    except IntegrityError:
        raise _exists() from None
    await audit.record(conn, org.org_id, org.user_id, org.email, "catalog.create", str(row.id), {"name": body.name})
    return _out(row)


@router.put("/{item_id}", response_model=CatalogOut)
async def update_item(
    item_id: UUID,
    body: CatalogIn,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> CatalogOut:
    try:
        async with conn.begin_nested():
            row = (
                await conn.execute(
                    text(
                        f"""UPDATE software_catalog SET name = :n, apt_name = :a, dnf_name = :d, winget_id = :w, notes = :t
                            WHERE id = :i AND org_id = :o RETURNING {_COLS}"""
                    ),
                    {"i": item_id, "o": org.org_id, "n": body.name, "a": body.apt_name, "d": body.dnf_name, "w": body.winget_id, "t": body.notes},
                )
            ).first()
    except IntegrityError:
        raise _exists() from None
    if row is None:
        raise ApiError(404, "CATALOG_ITEM_NOT_FOUND", "That program is not in the catalog")
    await audit.record(conn, org.org_id, org.user_id, org.email, "catalog.update", str(item_id), {"name": body.name})
    return _out(row)


@router.delete("/{item_id}", status_code=204)
async def delete_item(
    item_id: UUID,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> None:
    row = (
        await conn.execute(text("DELETE FROM software_catalog WHERE id = :i AND org_id = :o RETURNING name"), {"i": item_id, "o": org.org_id})
    ).first()
    if row is None:
        raise ApiError(404, "CATALOG_ITEM_NOT_FOUND", "That program is not in the catalog")
    await audit.record(conn, org.org_id, org.user_id, org.email, "catalog.delete", str(item_id), {"name": row.name})


@router.post("/deploy", response_model=DeployOut, status_code=201)
async def deploy(
    body: DeployIn,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> DeployOut:
    """Install or remove one catalog program on chosen machines or on a whole group. One request per machine is made;
    machines that cannot take it are listed with the reason."""
    return await software.deploy(conn, org, body)


@router.post("/batches/{batch_id}/approve", response_model=BatchApproveOut)
async def approve_batch(
    batch_id: UUID,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> BatchApproveOut:
    approved, skipped = await software.approve_batch(conn, org, batch_id)
    return BatchApproveOut(approved=approved, skipped=skipped)
