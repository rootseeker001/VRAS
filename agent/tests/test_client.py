import json

import httpx
import pytest

from agent.shared import client
from agent.shared.config import AgentConfig
from agent.shared.models import Package

CFG = AgentConfig("https://vras.example.com/api/v1", "agent-1", "vras_agent_secret")
PKGS = [Package("openssl", "1.1.1k", "dpkg")]


def make_http(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_register_success():
    def handler(request):
        assert request.url.path == "/api/v1/agents/register"
        body = json.loads(request.content)
        assert body["org_token"] == "vras_org_x" and body["os_type"] == "linux"
        return httpx.Response(201, json={"agent_id": "a1", "agent_token": "t1"})

    data = client.register("https://vras.example.com/api/v1", "vras_org_x", "host", "linux",
                           http=make_http(handler))
    assert data["agent_id"] == "a1"


def test_register_bad_org_token_is_auth_error():
    http = make_http(lambda r: httpx.Response(401, json={"detail": "Invalid or expired org_token"}))
    with pytest.raises(client.AuthError, match="expired"):
        client.register("https://x.example/api/v1", "bad", "h", "linux", http=http)


def test_register_conflict_is_server_error_not_retried():
    calls = []

    def handler(request):
        calls.append(1)
        return httpx.Response(409, json={"detail": "already registered"})

    with pytest.raises(client.ServerError, match="already registered"):
        client.register("https://x.example/api/v1", "t", "h", "linux", http=make_http(handler))
    assert len(calls) == 1


def test_submit_sends_bearer_token_and_payload():
    def handler(request):
        assert request.headers["Authorization"] == "Bearer vras_agent_secret"
        body = json.loads(request.content)
        assert body["packages"] == [{"name": "openssl", "version": "1.1.1k", "install_source": "dpkg"}]
        assert "collected_at" in body
        return httpx.Response(202, json={"snapshot_id": "s1", "packages_received": 1})

    resp = client.submit_inventory(CFG, PKGS, http=make_http(handler))
    assert resp["snapshot_id"] == "s1"


def test_submit_retries_5xx_then_succeeds():
    responses = iter([httpx.Response(503), httpx.Response(502),
                      httpx.Response(202, json={"snapshot_id": "s1"})])
    sleeps = []
    resp = client.submit_inventory(CFG, PKGS, http=make_http(lambda r: next(responses)),
                                   sleep=sleeps.append)
    assert resp["snapshot_id"] == "s1"
    assert len(sleeps) == 2 and sleeps[1] > sleeps[0] - 1  # backoff grows (modulo jitter)


def test_submit_retries_network_errors():
    attempts = []

    def handler(request):
        attempts.append(1)
        if len(attempts) < 3:
            raise httpx.ConnectError("boom")
        return httpx.Response(202, json={"snapshot_id": "s2"})

    resp = client.submit_inventory(CFG, PKGS, http=make_http(handler), sleep=lambda s: None)
    assert resp["snapshot_id"] == "s2" and len(attempts) == 3


def test_submit_401_not_retried():
    calls = []

    def handler(request):
        calls.append(1)
        return httpx.Response(401, json={"detail": "Invalid agent token"})

    with pytest.raises(client.AuthError):
        client.submit_inventory(CFG, PKGS, http=make_http(handler), sleep=lambda s: None)
    assert len(calls) == 1


def test_submit_gives_up_after_max_attempts():
    calls = []

    def handler(request):
        calls.append(1)
        return httpx.Response(500)

    with pytest.raises(client.ServerError, match="giving up after 3"):
        client.submit_inventory(CFG, PKGS, http=make_http(handler), max_attempts=3,
                                sleep=lambda s: None)
    assert len(calls) == 3


def test_retry_after_header_is_respected():
    responses = iter([httpx.Response(429, headers={"Retry-After": "30"}),
                      httpx.Response(202, json={})])
    sleeps = []
    client.submit_inventory(CFG, PKGS, http=make_http(lambda r: next(responses)),
                            sleep=sleeps.append)
    assert sleeps[0] >= 30


def test_plain_http_rejected_for_remote_hosts():
    with pytest.raises(ValueError, match="https"):
        client.check_url("http://vras.example.com/api/v1")
    client.check_url("http://localhost:8000/api/v1")  # allowed for local dev
    client.check_url("http://vras.example.com/api/v1", allow_insecure=True)


def test_package_list_is_capped_at_api_limit():
    seen = {}

    def handler(request):
        seen["n"] = len(json.loads(request.content)["packages"])
        return httpx.Response(202, json={})

    many = [Package(f"p{i}", "1", "pip") for i in range(10_050)]
    client.submit_inventory(CFG, many, http=make_http(handler))
    assert seen["n"] == 10_000
