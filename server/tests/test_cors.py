"""The dashboard lives on another address than the API, so every method it uses must pass the browser's CORS check.

A method missing from `allow_methods` fails inside the browser ("Cannot reach the server") and never reaches the
server, so no ordinary API test can see it. This happened with PUT (branding, deadlines, groups and others).
"""

import re
from pathlib import Path

import pytest

from app.config import get_settings

API = "/api/v1"
METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"]


def _origin() -> str:
    return get_settings().cors_origin_list[0]


@pytest.mark.parametrize("method", METHODS)
async def test_preflight_is_allowed_for_every_method_the_dashboard_uses(client, method):
    r = await client.options(
        f"{API}/partner/branding",
        headers={
            "Origin": _origin(),
            "Access-Control-Request-Method": method,
            "Access-Control-Request-Headers": "authorization,content-type,x-org-id",
        },
    )
    assert r.status_code == 200, f"{method}: {r.text}"
    assert r.headers["access-control-allow-origin"] == _origin()
    assert method in r.headers["access-control-allow-methods"]


async def test_preflight_from_another_site_is_refused(client):
    r = await client.options(
        f"{API}/partner/branding",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "PUT"},
    )
    assert "access-control-allow-origin" not in r.headers


def test_every_method_in_the_dashboard_client_is_allowed():
    """Reads the dashboard's own api.ts so a new kind of request cannot be added without the server allowing it."""
    api_ts = Path(__file__).resolve().parents[2] / "dashboard" / "src" / "lib" / "api.ts"
    if not api_ts.exists():
        pytest.skip("dashboard sources are not next to the server")
    used = set(re.findall(r'request(?:<[^(]*>)?\(\s*"([A-Z]+)"', api_ts.read_text(encoding="utf-8")))
    assert used, "the pattern no longer finds any request calls in api.ts"
    assert used <= set(METHODS), f"the dashboard uses {sorted(used - set(METHODS))}: add it to the CORS allow_methods and to METHODS here"


async def test_the_file_name_of_a_download_is_readable_by_the_dashboard(client):
    """Without this the browser hides Content-Disposition and every download is saved as vras-report.csv."""
    r = await client.get("/health", headers={"Origin": _origin()})
    assert "content-disposition" in r.headers["access-control-expose-headers"].lower()
