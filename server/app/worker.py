"""Optional Celery worker (only used when CELERY_ENABLED=true).

    celery -A app.worker.celery_app worker --loglevel=info
    celery -A app.worker.celery_app beat   --loglevel=info     # runs the daily schedule below

Most small deployments do not need this: the API processes inventories itself and
the feeds can be synced from GitHub Actions. Use Celery when you want processing
to survive web-server restarts or to scale it separately.
"""

import asyncio
import logging
from uuid import UUID

import httpx
from celery import Celery
from celery.schedules import crontab

from app.config import get_settings
from app.db import make_engine
from app.services import sync
from app.services.pipeline import process_agent, rescore_all

log = logging.getLogger(__name__)
settings = get_settings()

celery_app = Celery("vras", broker=settings.redis_url)
celery_app.conf.update(
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    beat_schedule={
        "sync-feeds-daily": {"task": "vras.sync_all", "schedule": crontab(hour=3, minute=30)},
    },
)


async def _with_engine(fn):
    engine = make_engine(null_pool=True)  # a fresh event loop per task: no pooled connections
    try:
        return await fn(engine)
    finally:
        await engine.dispose()


@celery_app.task(name="vras.process_agent", autoretry_for=(Exception,), retry_backoff=True, max_retries=3)
def process_agent_task(agent_id: str) -> dict:
    result = asyncio.run(_with_engine(lambda e: process_agent(e, UUID(agent_id))))
    return {"findings": result.findings, "new": result.new_findings, "alerts": result.alerts}


@celery_app.task(name="vras.sync_all")
def sync_all_task() -> str:
    async def run(engine):
        async with httpx.AsyncClient(headers={"User-Agent": "vras-sync/0.1"}) as client:
            await sync.sync_nvd(engine, settings, client)
            await sync.sync_epss(engine, settings, client)
            await sync.sync_exploitdb(engine, settings, client)
        return await rescore_all(engine, settings)

    return f"rescored {asyncio.run(_with_engine(run))} machines"
