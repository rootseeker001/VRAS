"""Update-now jobs, dashboard side: admins request, approve, reject and cancel; everyone in the team can be shown them."""

from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncConnection

from app.db import get_conn
from app.deps import OrgCtx, require_role
from app.schemas.api import JobCreate, JobOut, JobsResponse
from app.services import agent_jobs, signing

router = APIRouter(prefix="/jobs", tags=["Jobs"])


@router.get("", response_model=JobsResponse)
async def list_jobs(
    agent_id: UUID | None = None,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> JobsResponse:
    return JobsResponse(items=await agent_jobs.list_jobs(conn, org, agent_id), jobs_configured=signing.configured())


@router.post("", status_code=201, response_model=JobOut)
async def create_job(
    body: JobCreate,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> JobOut:
    """Ask a machine to install named updates now. A preview (dry_run) is approved at once; a real run waits for approval."""
    return await agent_jobs.create(conn, org, body)


@router.post("/{job_id}/approve", response_model=JobOut)
async def approve_job(
    job_id: UUID,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> JobOut:
    return await agent_jobs.approve(conn, org, job_id)


@router.post("/{job_id}/reject", response_model=JobOut)
async def reject_job(
    job_id: UUID,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> JobOut:
    return await agent_jobs.reject(conn, org, job_id)


@router.post("/{job_id}/cancel", response_model=JobOut)
async def cancel_job(
    job_id: UUID,
    org: OrgCtx = Depends(require_role("admin")),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> JobOut:
    return await agent_jobs.cancel(conn, org, job_id)
