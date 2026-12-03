"""Async database access. We use plain SQL (sqlalchemy.text) on a Connection.

Why not the ORM? The schema already lives in SQL, the queries are mostly
set-based (upserts, joins), and plain SQL keeps the code close to what the
database actually does.
"""

from collections.abc import AsyncIterator

from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, create_async_engine
from sqlalchemy.pool import NullPool

from app.config import get_settings

_engine: AsyncEngine | None = None


def build_engine_args(database_url: str) -> tuple[str, dict]:
    """Turn a normal Postgres URL into (async URL, connect_args).

    * postgres:// and postgresql:// -> postgresql+asyncpg://
    * ?sslmode=require is not understood by asyncpg, so we translate it.
    * Supabase's pooler (pgbouncer, transaction mode) cannot use prepared
      statements, so we turn the statement cache off for it.
    """
    if not database_url:
        raise RuntimeError("DATABASE_URL is not set (see server/.env.example)")
    url = make_url(database_url)
    if url.drivername in ("postgres", "postgresql"):
        url = url.set(drivername="postgresql+asyncpg")

    query = dict(url.query)
    connect_args: dict = {}
    sslmode = query.pop("sslmode", None)
    if sslmode in ("require", "verify-ca", "verify-full"):
        connect_args["ssl"] = "require"
    url = url.set(query=query)

    host = url.host or ""
    if "pooler" in host or url.port == 6543:
        connect_args["statement_cache_size"] = 0
        url = url.update_query_dict({"prepared_statement_cache_size": "0"})
    return url.render_as_string(hide_password=False), connect_args


def make_engine(null_pool: bool = False) -> AsyncEngine:
    """Build a new engine. Short-lived scripts (CLI, Celery tasks) use null_pool=True so
    connections never outlive the event loop that created them."""
    settings = get_settings()
    url, connect_args = build_engine_args(settings.database_url)
    kwargs: dict = {"connect_args": connect_args}
    if null_pool or settings.db_use_null_pool:
        kwargs["poolclass"] = NullPool
    else:
        kwargs.update(pool_size=5, max_overflow=5, pool_pre_ping=True, pool_recycle=1800)
    return create_async_engine(url, **kwargs)


def get_engine() -> AsyncEngine:
    """The shared engine used by the web app."""
    global _engine
    if _engine is None:
        _engine = make_engine()
    return _engine


async def dispose_engine() -> None:
    global _engine
    if _engine is not None:
        await _engine.dispose()
        _engine = None


async def get_conn() -> AsyncIterator[AsyncConnection]:
    """FastAPI dependency: one transaction per request.

    Commits when the request handler finishes normally, rolls back if it raises.
    """
    async with get_engine().begin() as conn:
        yield conn
