"""Feed sync jobs. Each run is logged in the `sync_jobs` table so you can see
what ran, how many records it touched and why it failed.

Run them from the command line (see app/cli.py), e.g. daily from GitHub Actions.
"""

import asyncio
import json
import logging
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.config import Settings
from app.services.feeds import debian_tracker, epss, exploitdb, kev, nvd, rhel_osv, ubuntu_osv
from app.services.feeds.distrofixes import replace_distro_fixes

log = logging.getLogger(__name__)


async def _start_job(engine: AsyncEngine, job_type: str) -> UUID:
    async with engine.begin() as conn:
        row = await conn.execute(
            text("INSERT INTO sync_jobs (job_type, status) VALUES (:t, 'running') RETURNING id"),
            {"t": job_type},
        )
        return row.scalar_one()


async def _finish_job(
    engine: AsyncEngine, job_id: UUID, status: str, records: int, error: str | None, meta: dict
) -> None:
    async with engine.begin() as conn:
        await conn.execute(
            text(
                """UPDATE sync_jobs SET status = :s, completed_at = NOW(), records_synced = :r,
                          error_message = :e, meta = CAST(:m AS jsonb) WHERE id = :id"""
            ),
            {"s": status, "r": records, "e": error, "m": json.dumps(meta), "id": job_id},
        )


async def run_job(
    engine: AsyncEngine,
    job_type: str,
    work: Callable[[], Awaitable[tuple[int, dict]]],
    progress: dict | None = None,
) -> int:
    """Run `work` (returns (records, meta)) and log the outcome. Re-raises failures.
    `progress` is saved as the job's meta if it fails, so the next run can resume."""
    job_id = await _start_job(engine, job_type)
    try:
        records, meta = await work()
    except Exception as exc:
        log.exception("%s sync failed", job_type)
        await _finish_job(engine, job_id, "failed", 0, str(exc)[:2000], progress or {})
        raise
    await _finish_job(engine, job_id, "success", records, None, meta)
    log.info("%s sync finished: %d records", job_type, records)
    return records


class DatabaseTooLargeError(RuntimeError):
    pass


async def check_db_size(engine: AsyncEngine, limit_mb: int) -> None:
    """Stop a sync before it fills the database (Supabase's free tier turns read-only at 500 MB)."""
    if limit_mb <= 0:
        return
    async with engine.begin() as conn:
        size_mb = (await conn.execute(text("SELECT pg_database_size(current_database())"))).scalar_one() / 1048576
    if size_mb > limit_mb:
        raise DatabaseTooLargeError(
            f"Database is {size_mb:.0f} MB, above the {limit_mb} MB limit (DB_SIZE_LIMIT_MB). "
            "Raise NVD_MIN_YEAR or upgrade the database plan."
        )


async def vacuum_feed_tables(engine: AsyncEngine) -> None:
    """Re-use the space left by updated rows. Postgres' automatic cleanup lags behind a big sync,
    and on the 500 MB free tier that lag is the difference between fitting and not fitting."""
    async with engine.connect() as conn:
        conn = await conn.execution_options(isolation_level="AUTOCOMMIT")  # VACUUM can't run in a transaction
        for table in ("cves", "cpe_matches", "distro_fixes"):
            await conn.execute(text(f"VACUUM (ANALYZE) {table}"))
        # VACUUM makes dead space reusable but never shrinks indexes. The daily EPSS replace and
        # the NVD rewrites bloated three indexes from ~35 MB to ~60 MB in one day on real data,
        # so rebuild the churned ones (a few seconds each; writers wait, readers don't).
        for table in ("epss_scores", "cpe_matches"):
            await conn.execute(text(f"REINDEX TABLE {table}"))


# ------------------------------------------------------------------ NVD


async def _last_nvd_cursor(engine: AsyncEngine) -> datetime | None:
    async with engine.begin() as conn:
        value = (
            await conn.execute(
                text(
                    """SELECT meta->>'until' FROM sync_jobs
                       WHERE job_type = 'nvd' AND status = 'success'
                       ORDER BY started_at DESC LIMIT 1"""
                )
            )
        ).scalar()
    return datetime.fromisoformat(value) if value else None


async def _resume_point(engine: AsyncEngine, since: datetime) -> datetime | None:
    """Where an interrupted first-time download should continue: the start of the date window
    that was in progress when the last run failed (all earlier windows are complete)."""
    async with engine.begin() as conn:
        value = (
            await conn.execute(
                text(
                    """SELECT meta->>'resume_from' FROM sync_jobs
                       WHERE job_type = 'nvd' AND status = 'failed' AND meta->>'mode' = 'pub'
                         AND meta->>'since' = :since AND meta->>'resume_from' IS NOT NULL
                         AND EXISTS (SELECT 1 FROM cves)   -- ignore it if the CVE tables were cleared
                       ORDER BY started_at DESC LIMIT 1"""
                ),
                {"since": since.isoformat()},
            )
        ).scalar()
    return datetime.fromisoformat(value) if value else None


async def sync_nvd(
    engine: AsyncEngine,
    settings: Settings,
    client: httpx.AsyncClient,
    *,
    full: bool = False,
    now: datetime | None = None,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> int:
    """First run (or full=True): every CVE published since NVD_MIN_YEAR.
    Later runs: only CVEs modified since the last successful run."""
    now = now or datetime.now(UTC)

    async def work() -> tuple[int, dict]:
        cursor = None if full else await _last_nvd_cursor(engine)
        if cursor is None:
            mode, start = "pub", datetime(settings.nvd_min_year, 1, 1, tzinfo=UTC)
        else:
            mode, start = "lastMod", cursor - timedelta(hours=1)  # small overlap, upserts are safe
        total = 0
        progress.update(mode=mode, since=start.isoformat(), until=now.isoformat())
        if mode == "pub":
            resume = await _resume_point(engine, start)
            if resume and not full:
                log.info("Resuming the interrupted NVD download from %s", resume.isoformat())
                start = resume
            progress["resume_from"] = start.isoformat()
        async for page in nvd.fetch_pages(
            client, settings.nvd_base_url, settings.nvd_api_key, start, now, mode, sleep,
            on_window=lambda w: progress.update(resume_from=w.isoformat()),
        ):
            parsed, rejected = [], []
            for vuln in page:
                if nvd.is_rejected(vuln):
                    rejected.append(vuln["cve"]["id"])
                    continue
                item = nvd.parse_vulnerability(vuln)
                if item and nvd.keep_cve(item, settings.nvd_min_year):
                    parsed.append(item)
            async with engine.begin() as conn:  # one transaction per page
                total += await nvd.store_cves(conn, parsed)
                await nvd.delete_cves(conn, rejected)
            await check_db_size(engine, settings.db_size_limit_mb)
        return total, {"mode": mode, "since": progress["since"], "until": now.isoformat()}

    progress: dict = {}
    return await run_job(engine, "nvd", work, progress)


# ------------------------------------------------------------------ EPSS / ExploitDB


async def sync_epss(engine: AsyncEngine, settings: Settings, client: httpx.AsyncClient) -> int:
    async def work() -> tuple[int, dict]:
        content = await epss.download(client, settings.epss_url_list)
        score_date, rows = epss.parse_epss_csv(content)
        if not rows:
            raise RuntimeError("EPSS file contained no rows")
        async with engine.begin() as conn:
            await epss.store_epss(conn, score_date, rows, settings.epss_keep_days)
        return len(rows), {"score_date": str(score_date)}

    return await run_job(engine, "epss", work)


async def sync_exploitdb(
    engine: AsyncEngine, settings: Settings, client: httpx.AsyncClient
) -> int:
    async def work() -> tuple[int, dict]:
        content = await exploitdb.download(client, settings.exploitdb_url)
        refs = exploitdb.parse_exploitdb_csv(content)
        if not refs:
            raise RuntimeError("ExploitDB file contained no CVE references")
        async with engine.begin() as conn:
            await exploitdb.store_exploits(conn, refs)
        return len(refs), {}

    return await run_job(engine, "exploitdb", work)


# ------------------------------------------------------------------ CISA KEV / distro fixes


async def sync_kev(engine: AsyncEngine, settings: Settings, client: httpx.AsyncClient) -> int:
    async def work() -> tuple[int, dict]:
        doc = await kev.download(client, settings.kev_url_list)
        entries = kev.parse_kev(doc)
        if not entries:
            raise RuntimeError("The KEV catalog contained no entries")
        async with engine.begin() as conn:
            tracked = await kev.store_kev(conn, entries)
        return tracked, {"catalog_size": len(entries), "catalog_version": doc.get("catalogVersion")}

    return await run_job(engine, "kev", work)


async def sync_debian(engine: AsyncEngine, settings: Settings, client: httpx.AsyncClient) -> int:
    async def work() -> tuple[int, dict]:
        data = await debian_tracker.download(client, settings.debian_tracker_url)
        rows = debian_tracker.parse_tracker(data)
        del data  # the raw tracker is large; free it before storing
        if not rows:
            raise RuntimeError("The Debian tracker contained no fixed CVEs")
        async with engine.begin() as conn:
            stored = await replace_distro_fixes(conn, debian_tracker.DISTRO, rows)
        await check_db_size(engine, settings.db_size_limit_mb)
        return stored, {"parsed": len(rows)}

    return await run_job(engine, "debian", work)


async def sync_ubuntu(engine: AsyncEngine, settings: Settings) -> int:
    async def work() -> tuple[int, dict]:
        root = Path(settings.ubuntu_osv_dir)
        rows = list(ubuntu_osv.iter_rows(root, settings.nvd_min_year))
        if not rows:
            raise RuntimeError(f"No Ubuntu CVE records found under {root}")
        async with engine.begin() as conn:
            stored = await replace_distro_fixes(conn, ubuntu_osv.DISTRO, rows)
        await check_db_size(engine, settings.db_size_limit_mb)
        return stored, {"parsed": len(rows)}

    return await run_job(engine, "ubuntu", work)


async def sync_rhel(engine: AsyncEngine, settings: Settings) -> int:
    async def work() -> tuple[int, dict]:
        root = Path(settings.rhel_osv_dir)
        rows = rhel_osv.iter_rows(root, settings.nvd_min_year)
        if not rows:
            raise RuntimeError(f"No AlmaLinux or Rocky Linux errata with CVEs found under {root}")
        async with engine.begin() as conn:
            stored = await replace_distro_fixes(conn, rhel_osv.DISTRO, rows)
        await check_db_size(engine, settings.db_size_limit_mb)
        return stored, {"parsed": len(rows)}

    return await run_job(engine, "rhel", work)
