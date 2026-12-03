"""Where background work runs.

Default: inside the web process (FastAPI BackgroundTasks) - nothing extra to deploy.
With CELERY_ENABLED=true the same work is queued to a Celery worker instead.
"""

import logging
from uuid import UUID

from fastapi import BackgroundTasks

from app.config import get_settings
from app.db import get_engine
from app.services.pipeline import process_agent

log = logging.getLogger(__name__)


async def process_inventory(agent_id: UUID) -> None:
    """Never raises: a failure here must not affect the (already sent) HTTP response."""
    try:
        result = await process_agent(get_engine(), agent_id)
        log.info("processed agent %s: %s", agent_id, result)
    except Exception:
        log.exception("processing agent %s failed", agent_id)


def dispatch_processing(background: BackgroundTasks, agent_id: UUID) -> None:
    if get_settings().celery_enabled:
        from app.worker import process_agent_task

        process_agent_task.delay(str(agent_id))
    else:
        background.add_task(process_inventory, agent_id)
