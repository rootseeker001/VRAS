"""Shared test setup.

Database tests need a real PostgreSQL (we use Postgres-specific SQL). Point
TEST_ADMIN_URL at a server you can create databases on; by default we try a
local one on port 54329, and CI provides one. If none is reachable the database
tests are skipped, not failed.
"""

import asyncio
import os
import re
import time
import uuid
from pathlib import Path

import asyncpg
import jwt
import pytest

SERVER_DIR = Path(__file__).resolve().parent.parent
ADMIN_URL = os.environ.get("TEST_ADMIN_URL", "postgresql://postgres@127.0.0.1:54329/postgres")
TEST_DB = "vras_test"
TEST_DB_URL = re.sub(r"/[^/?]+(\?|$)", rf"/{TEST_DB}\1", ADMIN_URL, count=1)
JWT_SECRET = "test-secret-test-secret-test-secret-0123456789"

# Must be set before the app (and its cached settings) is imported.
os.environ.update(
    {
        "DATABASE_URL": TEST_DB_URL,
        "DB_USE_NULL_POOL": "true",
        "SUPABASE_JWT_SECRET": JWT_SECRET,
        "SUPABASE_URL": "",
        "RESEND_API_KEY": "",
        "CELERY_ENABLED": "false",
        "APP_ENV": "test",
        "JOB_SIGNING_KEY": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",  # 32 bytes of 0x01: a throwaway test key
        "SECRETS_KEY": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",  # 32 bytes of 0x02: a throwaway test key
    }
)

STUBS = """
CREATE SCHEMA IF NOT EXISTS auth;
CREATE OR REPLACE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS $$ SELECT NULL::uuid $$;
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'anon') THEN CREATE ROLE anon NOLOGIN; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'authenticated') THEN
    CREATE ROLE authenticated NOLOGIN; END IF;
END $$;
"""


async def _build_database() -> str | None:
    """Create a fresh test database with the real schema. Returns an error message on failure."""
    try:
        admin = await asyncpg.connect(ADMIN_URL, timeout=5)
    except (TimeoutError, OSError, asyncpg.PostgresError) as exc:
        return f"no test PostgreSQL reachable at {ADMIN_URL}: {exc}"
    try:
        await admin.execute(f"DROP DATABASE IF EXISTS {TEST_DB} WITH (FORCE)")
        await admin.execute(f"CREATE DATABASE {TEST_DB}")
        await admin.execute(f"ALTER DATABASE {TEST_DB} SET search_path = public, extensions")
    finally:
        await admin.close()
    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        await conn.execute(STUBS)
        await conn.execute((SERVER_DIR.parent / "docs" / "schema.sql").read_text())
        for migration in sorted((SERVER_DIR / "migrations").glob("*.sql")):
            await conn.execute(migration.read_text())
    finally:
        await conn.close()
    return None


@pytest.fixture(scope="session")
def database():
    error = asyncio.run(_build_database())
    if error:
        if os.environ.get("CI"):  # never let a missing database turn CI green by skipping
            pytest.fail(error, pytrace=False)
        pytest.skip(error)
    return TEST_DB_URL


@pytest.fixture
async def db(database):
    """A clean database for each test (all data removed, schema kept)."""
    from sqlalchemy import text

    from app.db import dispose_engine, get_engine

    engine = get_engine()
    async with engine.begin() as conn:
        await conn.execute(text("TRUNCATE organizations, partners, cves, sync_jobs, distro_fixes, kev_catalog, osv_checks, osv_vulns RESTART IDENTITY CASCADE"))
    yield engine
    await dispose_engine()


@pytest.fixture
async def client(db):
    import httpx

    from app.main import create_app

    app = create_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        yield c


def make_jwt(user_id: uuid.UUID | None = None, *, secret: str = JWT_SECRET, expires_in: int = 3600,
             email: str = "admin@example.com", alg: str = "HS256", **extra) -> str:  # fmt: skip
    now = int(time.time())
    claims = {
        "sub": str(user_id or uuid.uuid4()),
        "aud": "authenticated",
        "email": email,
        "iat": now,
        "exp": now + expires_in,
        **extra,
    }
    return jwt.encode(claims, secret, algorithm=alg)


def auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}
