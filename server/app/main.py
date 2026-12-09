"""VRAS API application."""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text

from app.config import get_settings
from app.db import dispose_engine, get_engine
from app.errors import install_error_handlers
from app.ratelimit import SlidingWindow
from app.routers import actions, admin, agents, alerts, api_keys, billing, compliance, config_checks, dashboard, exploit_watch, groups, insurer, jobs, maintenance, orgs, packages, partners, policies, saved_reports, sla, scripts, software, software_catalog, team, tickets, webhooks

MAX_BODY_BYTES = 8 * 1024 * 1024  # 10,000 packages is about 2 MB; this leaves headroom

API_DESCRIPTION = """\
**Vulnerability Risk Assessment System - REST API v1.** All paths below are under `/api/v1`.

## Two kinds of clients
- **Agents** (the executable on each managed machine) register once with a single-use *org token*
  (`vras_org_...`, created by an admin, valid 24 h) and receive an *agent token* (`vras_agent_...`).
  The agent token is the Bearer token for `POST /inventory`. Tokens are shown once and stored only as
  SHA-256 hashes.
- **The dashboard** sends the user's Supabase login token (a JWT) as the Bearer token. Users who
  belong to several organizations choose one with the `X-Org-Id` header. Roles: `viewer` < `analyst`
  < `admin`.

- **API keys** (`vras_key_...`) are read-only keys an organization admin creates under Settings, API keys.
  They are sent as the Bearer token like the others, act as a `viewer` of one organization, and can only
  call `GET` on the reporting endpoints (`/dashboard/summary`, `/risks`, `/actions`, `/machines`,
  `/software`, `/groups`, `/sla`, `/reports/...`); anything else answers 403 `API_KEY_SCOPE`. A key is
  shown once, stored only as a hash, can expire, and can be revoked at any time.

## Risk score
`final_score = min(100, cvss * 7 + epss * 200 + (10 if public exploit else 0))`, where `cvss` is
0-10 and `epss` is 0-1. Severity: CRITICAL >= 80, HIGH >= 60, MEDIUM >= 30, else LOW
(thresholds are configurable on the server).

## Errors
Every error is JSON `{"detail": "...", "code": "MACHINE_READABLE_CODE"}`.
"""


@asynccontextmanager
async def lifespan(_: FastAPI):
    logging.basicConfig(level=logging.INFO)
    yield
    await dispose_engine()


def _with_security_headers(response, production: bool):
    """Headers that make a JSON API harder to misuse from a browser."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Cache-Control", "no-store")  # responses are per-user data
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
    response.headers.setdefault("X-Frame-Options", "DENY")
    if production:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


def create_app() -> FastAPI:
    settings = get_settings()
    production = settings.app_env == "production"
    app = FastAPI(
        title="VRAS API",
        version="1.0.0",
        description=API_DESCRIPTION,
        lifespan=lifespan,
        docs_url=None if production else "/docs",
        redoc_url=None,
        openapi_url=None if production else "/openapi.json",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-Org-Id"],
        expose_headers=["Content-Disposition"],  # the dashboard reads the file name of a download from it
        max_age=600,
    )
    install_error_handlers(app)

    app.state.auth_failures = SlidingWindow(settings.rate_limit_fail_max, settings.rate_limit_fail_window)
    app.state.registrations = SlidingWindow(settings.rate_limit_register_max, settings.rate_limit_register_window)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        """Body-size cap, per-IP throttles and security headers for every response."""
        length = request.headers.get("content-length")
        if length and length.isdigit() and int(length) > MAX_BODY_BYTES:
            return _with_security_headers(
                JSONResponse({"detail": "Request body too large", "code": "BODY_TOO_LARGE"}, status_code=413),
                production,
            )
        ip = request.client.host if request.client else "unknown"
        failures: SlidingWindow = app.state.auth_failures
        registrations: SlidingWindow = app.state.registrations
        registering = request.method == "POST" and request.url.path == "/api/v1/agents/register"
        for blocked, window in ((failures.blocked(ip), failures), (registering and registrations.blocked(ip), registrations)):
            if blocked:
                return _with_security_headers(
                    JSONResponse(
                        {"detail": "Too many requests, slow down", "code": "RATE_LIMITED"},
                        status_code=429,
                        headers={"Retry-After": str(window.retry_after(ip))},
                    ),
                    production,
                )
        if registering:
            registrations.hit(ip)
        response = await call_next(request)
        if response.status_code == 401:
            failures.hit(ip)
        return _with_security_headers(response, production)

    for router in (agents.router, dashboard.router, actions.router, groups.router, jobs.router, maintenance.router, policies.router, sla.router, saved_reports.router, software.router, software_catalog.router, scripts.router, api_keys.router, alerts.router, webhooks.router, tickets.router, exploit_watch.router, config_checks.router, packages.router, compliance.router, insurer.router, partners.router, orgs.router, team.router, billing.router, admin.router):
        app.include_router(router, prefix="/api/v1")

    @app.get("/health", tags=["Health"])
    async def health():
        return {"status": "ok"}

    @app.get("/health/db", tags=["Health"])
    async def health_db():
        async with get_engine().connect() as conn:
            await conn.execute(text("SELECT 1"))
        return {"status": "ok", "database": "reachable"}

    return app


app = create_app()
