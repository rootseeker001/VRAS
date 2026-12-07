"""Finding history housekeeping.

The history itself is written by database triggers (migration 013), so no application code has
to remember to record anything. This module only keeps the table from growing without limit:
the free database is 500 MB, and an organization with a few thousand findings fixed each month
would otherwise add a few hundred kilobytes forever.
"""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.config import Settings, get_settings
from app.services import config_checks


async def prune_history(engine: AsyncEngine, settings: Settings | None = None) -> int:
    """Delete closed findings (and configuration check changes) older than HISTORY_KEEP_DAYS. Open findings and current results are never removed."""
    days = (settings or get_settings()).history_keep_days
    if days <= 0:
        return 0
    async with engine.begin() as conn:
        result = await conn.execute(
            text(
                """DELETE FROM finding_history
                   WHERE closed_at IS NOT NULL AND closed_at < now() - make_interval(days => :d)"""
            ),
            {"d": days},
        )
        removed = result.rowcount or 0
        # configuration check changes (9h) are history too: same retention
        removed += await config_checks.prune(conn, days)
    return removed
