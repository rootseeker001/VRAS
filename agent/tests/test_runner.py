import json

import httpx

from agent.shared import config, runner
from agent.shared.models import Package


def good():
    return [Package("openssl", "1.1.1k", "dpkg")]


def crashing():
    raise RuntimeError("collector exploded")


def empty():
    return []


def test_dry_run_prints_json_and_uploads_nothing(capsys):
    code = runner.main([good], "linux", lambda: "TestOS", ["run", "--dry-run"])
    assert code == 0
    out = json.loads(capsys.readouterr().out)
    assert out["packages"] == [{"name": "openssl", "version": "1.1.1k", "install_source": "dpkg"}]


def test_crashing_collector_does_not_abort_the_others(capsys):
    code = runner.main([crashing, good], "linux", lambda: "x", ["run", "--dry-run"])
    assert code == 0
    assert json.loads(capsys.readouterr().out)["packages"]


def test_nothing_collected_exits_2():
    assert runner.main([empty], "linux", lambda: "x", ["run", "--dry-run"]) == 2


def test_run_without_registration_exits_1(tmp_path, monkeypatch):
    monkeypatch.setenv("VRAS_CONFIG", str(tmp_path / "missing.json"))
    assert runner.main([good], "linux", lambda: "x", ["run"]) == 1


def test_register_without_token_exits_1(monkeypatch):
    monkeypatch.delenv("VRAS_ORG_TOKEN", raising=False)
    code = runner.main([good], "linux", lambda: "x", ["register", "--server", "https://x.example/api/v1"])
    assert code == 1


def test_register_then_run_end_to_end(tmp_path, monkeypatch):
    cfg_path = tmp_path / "sub" / "agent.json"
    monkeypatch.setenv("VRAS_CONFIG", str(cfg_path))
    monkeypatch.setenv("VRAS_ORG_TOKEN", "vras_org_abc")

    def handler(request):
        if request.url.path.endswith("/agents/register"):
            return httpx.Response(201, json={"agent_id": "agent-42", "agent_token": "tok-42"})
        assert request.headers["Authorization"] == "Bearer tok-42"
        return httpx.Response(202, json={"snapshot_id": "snap-1"})

    transport = httpx.MockTransport(handler)
    real_client = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: real_client(transport=transport))

    server = "https://vras.example.com/api/v1"
    assert runner.main([good], "linux", lambda: "x", ["register", "--server", server]) == 0
    cfg = config.load()
    assert cfg.agent_id == "agent-42" and cfg.agent_token == "tok-42"
    assert runner.main([good], "linux", lambda: "x", ["run"]) == 0


def test_auth_failure_exits_3(tmp_path, monkeypatch):
    cfg_path = tmp_path / "agent.json"
    monkeypatch.setenv("VRAS_CONFIG", str(cfg_path))
    config.save(config.AgentConfig("https://vras.example.com/api/v1", "a", "revoked"))
    transport = httpx.MockTransport(lambda r: httpx.Response(401, json={"detail": "Invalid agent token"}))
    real_client = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: real_client(transport=transport))
    assert runner.main([good], "linux", lambda: "x", ["run"]) == 3


def test_config_file_is_private(tmp_path):
    import os
    import sys

    path = config.save(config.AgentConfig("https://x/api/v1", "a", "secret"), tmp_path / "c.json")
    if sys.platform != "win32":
        assert oct(os.stat(path).st_mode & 0o777) == "0o600"


def test_version_flag_prints_the_version(capsys):
    import pytest

    from agent.shared.runner import main
    from agent.shared.version import __version__

    with pytest.raises(SystemExit) as exc:
        main([], "linux", lambda: "x", ["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == f"vras-agent {__version__}"
