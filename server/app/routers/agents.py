"""Agent-facing endpoints: register once, then submit inventory on a schedule."""

import logging
from datetime import UTC, datetime, timedelta

from uuid import UUID

from fastapi import APIRouter, BackgroundTasks, Depends
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.db import get_conn
from app.deps import AgentCtx, current_agent
from app.errors import ApiError
from app.services import agent_jobs, audit, config_checks, hardware, signing, updates
from app.schemas.api import (
    AgentRegisterRequest,
    AgentRegisterResponse,
    InventorySubmitRequest,
    InventorySubmitResponse,
    JobClaimIn,
    JobClaimOut,
    JobKeyOut,
    JobResultIn,
)
from app.security import AGENT_TOKEN_PREFIX, hash_token, new_token
from app.services.jobs import dispatch_processing
from app.services.pipeline import ingest_inventory, save_projects

router = APIRouter(tags=["Agent"])
log = logging.getLogger(__name__)


@router.post("/agents/register", status_code=201, response_model=AgentRegisterResponse)
async def register_agent(
    body: AgentRegisterRequest, conn: AsyncConnection = Depends(get_conn, scope="function")
) -> AgentRegisterResponse:
    """Swap a one-time org token for a machine-specific agent token."""
    token_row = (
        await conn.execute(
            text(
                """SELECT id, org_id FROM org_tokens
                   WHERE token_hash = :h AND used_at IS NULL AND expires_at > NOW()
                   FOR UPDATE"""  # lock: two machines cannot spend the same token
            ),
            {"h": hash_token(body.org_token)},
        )
    ).first()
    if token_row is None:
        raise ApiError(401, "AUTH_INVALID_ORG_TOKEN", "Invalid or expired org_token")

    limits = (
        await conn.execute(
            text(
                """SELECT o.max_agents, o.suspended_at, o.partner_id,
                          (SELECT count(*) FROM agents a WHERE a.org_id = o.id AND a.is_active) AS used
                   FROM organizations o WHERE o.id = :o"""
            ),
            {"o": token_row.org_id},
        )
    ).one()
    if limits.suspended_at is not None:
        raise ApiError(403, "ORG_SUSPENDED", "This organization is suspended. Contact the VRAS owner.")
    if limits.partner_id is not None:
        # A client of an MSP partner draws from the partner's shared machine pool, not its own plan.
        pool = (
            await conn.execute(
                text(
                    """SELECT p.machine_pool,
                              (SELECT count(*) FROM agents a JOIN organizations x ON x.id = a.org_id
                               WHERE x.partner_id = p.id AND a.is_active) AS used
                       FROM partners p WHERE p.id = :p"""
                ),
                {"p": limits.partner_id},
            )
        ).one()
        if pool.used >= pool.machine_pool:
            raise ApiError(
                403,
                "AGENT_LIMIT_REACHED",
                f"The machine pool of this organization's service provider allows {pool.machine_pool} machines",
            )
    elif limits.used >= limits.max_agents:
        raise ApiError(
            403,
            "AGENT_LIMIT_REACHED",
            f"This organization's plan allows {limits.max_agents} machines",
        )

    agent_token = new_token(AGENT_TOKEN_PREFIX)
    # Hostnames are not unique: "kali", "ubuntu" and "DESKTOP-ABC123" are defaults many machines
    # share, and refusing them blocked real installs. Each machine is identified by its agent id.
    agent = (
        await conn.execute(
            text(
                """INSERT INTO agents (org_id, token_hash, hostname, os_type, os_version, ip_address)
                   VALUES (:o, :h, :host, :os, :osv, CAST(:ip AS inet))
                   RETURNING id, created_at"""
            ),
            {
                "o": token_row.org_id,
                "h": hash_token(agent_token),
                "host": body.hostname,
                "os": body.os_type,
                "osv": body.os_version,
                "ip": str(body.ip_address) if body.ip_address else None,
            },
        )
    ).one()

    await conn.execute(
        text("UPDATE org_tokens SET used_at = NOW(), used_by_agent_id = :a WHERE id = :t"),
        {"a": agent.id, "t": token_row.id},
    )
    await audit.record(
        conn, token_row.org_id, None, None, "machine.register", str(agent.id), {"hostname": body.hostname}
    )
    return AgentRegisterResponse(
        agent_id=agent.id, agent_token=agent_token, registered_at=agent.created_at
    )


@router.post("/inventory", status_code=202, response_model=InventorySubmitResponse)
async def submit_inventory(
    body: InventorySubmitRequest,
    background: BackgroundTasks,
    agent: AgentCtx = Depends(current_agent),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> InventorySubmitResponse:
    """Store the package list now; matching and scoring run in the background."""
    collected = body.collected_at
    if collected is not None:
        if collected.tzinfo is None:
            collected = collected.replace(tzinfo=UTC)
        if collected > datetime.now(UTC) + timedelta(minutes=5):
            collected = None  # clock-skewed agent: use server time instead
    result = await ingest_inventory(
        conn, agent.agent_id, [p.model_dump() for p in body.packages], collected
    )
    if body.system is not None:
        await hardware.save(conn, agent.agent_id, agent.org_id, body.system)
    if body.updates is not None:
        await updates.save(conn, agent.agent_id, agent.org_id, body.updates)
    if body.projects is not None:
        await save_projects(conn, agent.agent_id, body.projects)
    if body.config is not None:
        os_type = (await conn.execute(text("SELECT os_type FROM agents WHERE id = :a"), {"a": agent.agent_id})).scalar_one()
        await config_checks.save(conn, agent.agent_id, os_type, body.config.checks)
    if body.jobs_enabled is not None:
        await conn.execute(
            text("UPDATE agents SET jobs_enabled = :j, job_level = :l, reboot_enabled = :r, scripts_enabled = (scripts_enabled AND :j) WHERE id = :a"),
            {"j": body.jobs_enabled, "l": body.job_level or 1, "r": bool(body.reboot_enabled) and body.jobs_enabled, "a": agent.agent_id},
        )
    dispatch_processing(background, agent.agent_id)
    return InventorySubmitResponse(
        snapshot_id=result.snapshot_id,
        packages_received=len(body.packages),
        message="Inventory accepted. Risk scores will be updated within 60 seconds.",
    )


@router.get("/agents/jobs/key", response_model=JobKeyOut)
async def job_public_key(agent: AgentCtx = Depends(current_agent)) -> JobKeyOut:
    """The public key that approved jobs are signed with. The agent pins it when its owner runs 'allow-jobs'."""
    return JobKeyOut(public_key=signing.public_key_b64())


@router.post("/agents/jobs/claim", response_model=JobClaimOut)
async def claim_job(
    body: JobClaimIn,
    agent: AgentCtx = Depends(current_agent),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> JobClaimOut:
    """The agent asks "anything for me?". It also tells us whether its owner has opted in."""
    job = await agent_jobs.claim(conn, agent.agent_id, agent.org_id, body.enabled, body.job_level, body.reboot_enabled, body.scripts_enabled)
    return JobClaimOut(job=job)


@router.post("/agents/jobs/{job_id}/result", status_code=204)
async def job_result(
    job_id: UUID,
    body: JobResultIn,
    agent: AgentCtx = Depends(current_agent),
    conn: AsyncConnection = Depends(get_conn, scope="function"),
) -> None:
    await agent_jobs.record_result(conn, agent.agent_id, agent.org_id, job_id, body)
