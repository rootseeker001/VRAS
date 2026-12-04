"""Throttling of failed logins / registrations, and security headers on every response."""

from app.ratelimit import SlidingWindow
from tests.helpers import onboard, register_machine

API = "/api/v1"
BAD = {"authorization": "Bearer vras_agent_not_a_real_token"}


def test_sliding_window_expires_old_hits():
    w = SlidingWindow(limit=2, window_seconds=10)
    w.hit("a", now=0)
    w.hit("a", now=1)
    assert w.blocked("a", now=2)
    assert w.retry_after("a", now=2) == 9
    assert not w.blocked("a", now=11)  # the first hit has aged out
    assert not w.blocked("b", now=2)  # other keys are independent


def test_sliding_window_has_a_memory_ceiling(monkeypatch):
    monkeypatch.setattr("app.ratelimit._MAX_TRACKED_KEYS", 50)
    w = SlidingWindow(limit=5, window_seconds=60)
    for i in range(500):
        w.hit(f"ip{i}", now=1)
    assert len(w._hits) <= 50


async def test_repeated_failed_logins_are_throttled(client):
    client._transport.app.state.auth_failures.limit = 3
    for _ in range(3):
        assert (await client.post(f"{API}/inventory", json={"packages": []}, headers=BAD)).status_code == 401
    blocked = await client.post(f"{API}/inventory", json={"packages": []}, headers=BAD)
    assert blocked.status_code == 429
    assert blocked.json()["code"] == "RATE_LIMITED"
    assert int(blocked.headers["Retry-After"]) >= 1
    # the block applies to everything from that IP, including a genuine user, until the window passes
    assert (await client.get("/health")).status_code == 429


async def test_successful_requests_never_count_against_the_failure_limit(client):
    client._transport.app.state.auth_failures.limit = 3
    admin = await onboard(client)
    for _ in range(10):
        assert (await client.get(f"{API}/machines", headers=admin.h)).status_code == 200


async def test_registration_attempts_are_throttled(client):
    client._transport.app.state.registrations.limit = 2
    admin = await onboard(client)
    await register_machine(client, admin, "a")
    await register_machine(client, admin, "b")
    tok = (await client.post(f"{API}/org/tokens", headers=admin.h)).json()["org_token"]
    res = await client.post(f"{API}/agents/register", json={"org_token": tok, "hostname": "c", "os_type": "linux"})
    assert res.status_code == 429


async def test_every_response_carries_security_headers(client):
    for path in ("/health", f"{API}/me"):  # a success and a 401
        res = await client.get(path)
        assert res.headers["X-Content-Type-Options"] == "nosniff"
        assert res.headers["Cache-Control"] == "no-store"
        assert res.headers["X-Frame-Options"] == "DENY"
        assert "frame-ancestors 'none'" in res.headers["Content-Security-Policy"]
