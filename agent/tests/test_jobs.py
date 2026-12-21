"""The agent's job checks: what it will run, what it refuses, and what it tells the server."""
import base64
import json
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest

cryptography = pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import serialization as ser  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from agent.shared import client, config, jobs, runner  # noqa: E402
from agent.shared.config import AgentConfig  # noqa: E402
from agent.shared.version import JOB_LEVEL  # noqa: E402

AGENT_ID = "11111111-2222-3333-4444-555555555555"
NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)
KEY = Ed25519PrivateKey.generate()
PUB = base64.b64encode(KEY.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)).decode()
CFG = AgentConfig("https://vras.example.com/api/v1", AGENT_ID, "tok", jobs_enabled=True, job_public_key=PUB)


def make(**over):
    """A signed job. Keyword overrides replace top-level payload fields; `params` replaces the parameters."""
    body = {
        "v": 1, "job_id": str(uuid.uuid4()), "agent_id": AGENT_ID, "org_id": str(uuid.uuid4()), "kind": "upgrade_packages",
        "params": {"packages": ["openssl", "curl"], "dry_run": False},
        "approved_at": (NOW - timedelta(minutes=1)).isoformat(), "expires_at": (NOW + timedelta(hours=2)).isoformat(),
        "nonce": "abcdef0123456789",
    }  # fmt: skip
    body.update(over)
    payload = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return payload, base64.b64encode(KEY.sign(payload.encode())).decode()


def check(payload_sig, cfg=CFG):
    return jobs.verify(cfg, *payload_sig, now=NOW)


def test_a_good_job_is_accepted():
    spec = check(make())
    assert spec.packages == ("openssl", "curl") and spec.dry_run is False and spec.kind == "upgrade_packages"


@pytest.mark.parametrize(
    "over, reason",
    [
        ({"agent_id": "99999999-2222-3333-4444-555555555555"}, "different machine"),
        ({"kind": "run_anything"}, "unknown job kind"),
        ({"expires_at": (NOW - timedelta(seconds=1)).isoformat()}, "expired"),
        ({"approved_at": (NOW + timedelta(hours=1)).isoformat()}, "future"),
        ({"approved_at": (NOW - timedelta(days=10)).isoformat()}, "longer than"),
        ({"approved_at": "yesterday"}, "not a date"),
        ({"approved_at": "2026-12-06T11:59:00"}, "no time zone"),
        ({"v": 2}, "unknown job format"),
        ({"job_id": "not-a-uuid"}, "no valid id"),
        ({"params": {"packages": [], "dry_run": False}}, "between 1 and 20"),
        ({"params": {"packages": [f"p{i}" for i in range(21)], "dry_run": False}}, "between 1 and 20"),
        ({"params": {"packages": ["--allow-downgrades"], "dry_run": False}}, "plain package name"),
        ({"params": {"packages": ["a;b"], "dry_run": False}}, "plain package name"),
        ({"params": {"packages": ["a", "a"], "dry_run": False}}, "twice"),
        ({"params": {"packages": ["a"], "dry_run": "no"}}, "expected shape"),
        ({"params": {"packages": ["a"], "dry_run": False, "extra": "-y"}}, "expected shape"),
        ({"params": {"packages": [1], "dry_run": False}}, "plain package name"),
        ({"params": "x"}, "expected shape"),
    ],
)  # fmt: skip
def test_a_correctly_signed_but_wrong_job_is_refused(over, reason):
    with pytest.raises(jobs.Refused, match=reason):
        check(make(**over))


def test_a_signature_from_another_key_is_refused():
    payload, _ = make()
    other = Ed25519PrivateKey.generate()
    forged = base64.b64encode(other.sign(payload.encode())).decode()
    with pytest.raises(jobs.Refused, match="does not match"):
        check((payload, forged))


def test_changing_one_character_breaks_the_signature():
    payload, sig = make()
    with pytest.raises(jobs.Refused, match="does not match"):
        check((payload.replace("curl", "bash"), sig))
    with pytest.raises(jobs.Refused, match="does not match"):
        check((payload, base64.b64encode(b"\x00" * 64).decode()))
    with pytest.raises(jobs.Refused, match="base64"):
        check((payload, "!!not base64!!"))


def test_without_opting_in_nothing_is_accepted():
    with pytest.raises(jobs.Refused, match="allow-jobs"):
        check(make(), AgentConfig(CFG.server_url, AGENT_ID, "tok"))
    with pytest.raises(jobs.Refused, match="allow-jobs"):
        check(make(), AgentConfig(CFG.server_url, AGENT_ID, "tok", jobs_enabled=True))  # no pinned key


def test_a_garbage_signed_text_is_refused():
    payload = "not json at all"
    sig = base64.b64encode(KEY.sign(payload.encode())).decode()
    with pytest.raises(jobs.Refused, match="not JSON"):
        check((payload, sig))


# ---------------------------------------------------------------- poll


class Server:
    """A fake VRAS server: hands out one job and records what the agent reports."""

    def __init__(self, job=None):
        self.job, self.results, self.claims = job, [], 0

    def handler(self, request):
        path = request.url.path
        assert request.headers["Authorization"] == "Bearer tok"
        if path.endswith("/agents/jobs/claim"):
            self.claims += 1
            body = json.loads(request.content)
            assert (body["enabled"], body["job_level"]) == (True, JOB_LEVEL)
            assert isinstance(body["reboot_enabled"], bool)
            job, self.job = self.job, None
            return httpx.Response(200, json={"job": job})
        if "/agents/jobs/" in path and path.endswith("/result"):
            self.results.append((path.split("/")[-2], json.loads(request.content)))
            return httpx.Response(204)
        return httpx.Response(404)

    @property
    def http(self):
        return httpx.Client(transport=httpx.MockTransport(self.handler))


def announce(payload_sig):
    payload, sig = payload_sig
    return {"id": json.loads(payload)["job_id"], "payload": payload, "signature": sig}


def ok_executor(spec):
    return jobs.JobResult("succeeded", f"did {len(spec.packages)}", [{"name": "openssl", "before": "1", "after": "2"}], "log")


def test_poll_with_nothing_waiting_does_nothing(tmp_path):
    server = Server()
    assert jobs.poll(CFG, ok_executor, http=server.http, now=NOW, state=tmp_path / "seen.json") is None
    assert server.results == []


def test_poll_runs_a_good_job_once_and_reports_it(tmp_path):
    state = tmp_path / "seen.json"
    job = announce(make())
    server = Server(job)
    ran = []
    out = jobs.poll(CFG, lambda s: (ran.append(s), ok_executor(s))[1], http=server.http, now=NOW, state=state)
    assert out.status == "succeeded" and len(ran) == 1
    job_id, body = server.results[0]
    assert job_id == job["id"] and body["status"] == "succeeded" and body["packages"][0]["after"] == "2"
    # the very same order handed out again (a replay) is refused, not run
    server.job = job
    again = jobs.poll(CFG, lambda s: (ran.append(s), ok_executor(s))[1], http=server.http, now=NOW, state=state)
    assert again.status == "refused" and len(ran) == 1
    assert "already handled" in server.results[1][1]["summary"] and server.results[1][1]["status"] == "failed"


def test_poll_refuses_and_reports_a_forged_job(tmp_path):
    payload, _ = make()
    forged = base64.b64encode(Ed25519PrivateKey.generate().sign(payload.encode())).decode()
    server = Server(announce((payload, forged)))
    ran = []
    out = jobs.poll(CFG, lambda s: ran.append(s), http=server.http, now=NOW, state=tmp_path / "s.json")
    assert out.status == "refused" and ran == []
    assert server.results[0][1]["status"] == "failed" and "Refused by the agent" in server.results[0][1]["summary"]


def test_poll_refuses_when_the_server_announces_a_different_id(tmp_path):
    job = announce(make())
    job["id"] = str(uuid.uuid4())
    out = jobs.poll(CFG, ok_executor, http=Server(job).http, now=NOW, state=tmp_path / "s.json")
    assert out.status == "refused" and "not the one" in out.summary


def test_poll_reports_a_crashing_executor_as_failed(tmp_path):
    def boom(spec):
        raise RuntimeError("disk on fire")

    server = Server(announce(make()))
    out = jobs.poll(CFG, boom, http=server.http, now=NOW, state=tmp_path / "s.json")
    assert out.status == "failed" and "disk on fire" in server.results[0][1]["summary"]


def test_a_machine_that_did_not_opt_in_never_calls_the_server(tmp_path):
    server = Server(announce(make()))
    assert jobs.poll(AgentConfig(CFG.server_url, AGENT_ID, "tok"), ok_executor, http=server.http, now=NOW) is None
    assert server.claims == 0


def test_seen_ids_survive_and_are_capped(tmp_path):
    path = tmp_path / "seen.json"
    for i in range(jobs.SEEN_KEEP + 20):
        jobs.mark_seen(f"id-{i}", path)
    assert jobs.already_seen(f"id-{jobs.SEEN_KEEP + 19}", path) and not jobs.already_seen("id-0", path)
    assert len(json.loads(path.read_text())) == jobs.SEEN_KEEP
    path.write_text("{not json")
    assert not jobs.already_seen("anything", path)  # a damaged file is an empty memory, not a crash


def test_the_result_body_is_capped():
    body = jobs.JobResult("failed", "x" * 900, [{"name": str(i)} for i in range(30)], "o" * 9000 + "TAIL").to_body()
    assert len(body["summary"]) == 500 and len(body["packages"]) == 20
    assert len(body["output"]) == 4000 and body["output"].endswith("TAIL")
    assert "reboot_required" not in body


def test_the_result_is_retried_but_a_dead_server_does_not_crash_the_agent(tmp_path, monkeypatch):
    monkeypatch.setattr(client.time, "sleep", lambda s: None)
    calls = []

    def handler(request):
        if request.url.path.endswith("/claim"):
            return httpx.Response(200, json={"job": announce(make())})
        calls.append(1)
        return httpx.Response(503)

    out = jobs.poll(CFG, ok_executor, http=httpx.Client(transport=httpx.MockTransport(handler)), now=NOW, state=tmp_path / "s.json")
    assert out.status == "succeeded" and len(calls) == 5


def test_a_malformed_claim_is_an_error(tmp_path):
    http = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"job": {"id": 5}})))
    with pytest.raises(client.ServerError, match="shape"):
        client.claim_job(CFG, http=http)


# ---------------------------------------------------------------- the commands


def support(calls):
    return jobs.JobsSupport(
        executor=ok_executor,
        install_timer=lambda: calls.append("install") or True,
        remove_timer=lambda: calls.append("remove"),
        is_privileged=lambda: True,
    )


def good():
    from agent.shared.models import Package

    return [Package("openssl", "3.0.2", "dpkg")]


def patch_server(monkeypatch, handler):
    transport = httpx.MockTransport(handler)
    real = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: real(transport=transport))


def test_allow_jobs_pins_the_key_and_starts_polling_and_revoke_undoes_it(tmp_path, monkeypatch):
    monkeypatch.setenv("VRAS_CONFIG", str(tmp_path / "agent.json"))
    config.save(AgentConfig(CFG.server_url, AGENT_ID, "tok"))
    patch_server(monkeypatch, lambda r: httpx.Response(200, json={"public_key": PUB}) if r.url.path.endswith("/jobs/key") else httpx.Response(404))
    calls: list[str] = []
    assert runner.main([good], "linux", lambda: "x", ["allow-jobs"], jobs=support(calls)) == 0
    cfg = config.load()
    assert cfg.jobs_enabled and cfg.job_public_key == PUB and calls == ["install"]
    assert runner.main([good], "linux", lambda: "x", ["allow-jobs", "--revoke"], jobs=support(calls)) == 0
    cfg = config.load()
    assert not cfg.jobs_enabled and cfg.job_public_key == "" and calls == ["install", "remove"]


def test_allow_jobs_needs_root_and_a_platform_that_supports_it(tmp_path, monkeypatch):
    monkeypatch.setenv("VRAS_CONFIG", str(tmp_path / "agent.json"))
    config.save(AgentConfig(CFG.server_url, AGENT_ID, "tok"))
    assert runner.main([good], "windows", lambda: "x", ["allow-jobs"]) == 1  # no jobs support passed
    not_root = jobs.JobsSupport(ok_executor, lambda: True, lambda: None, lambda: False)
    assert runner.main([good], "linux", lambda: "x", ["allow-jobs"], jobs=not_root) == 1
    assert not config.load().jobs_enabled


def test_allow_jobs_says_so_when_the_server_has_jobs_switched_off(tmp_path, monkeypatch):
    monkeypatch.setenv("VRAS_CONFIG", str(tmp_path / "agent.json"))
    config.save(AgentConfig(CFG.server_url, AGENT_ID, "tok"))
    patch_server(monkeypatch, lambda r: httpx.Response(503, json={"detail": "off", "code": "JOBS_NOT_CONFIGURED"}))
    assert runner.main([good], "linux", lambda: "x", ["allow-jobs"], jobs=support([])) == 1
    assert not config.load().jobs_enabled


def test_the_jobs_command_runs_a_job_and_then_reports_a_fresh_inventory(tmp_path, monkeypatch):
    monkeypatch.setenv("VRAS_CONFIG", str(tmp_path / "agent.json"))
    config.save(CFG)
    monkeypatch.setattr(jobs, "datetime", type("D", (), {"now": staticmethod(lambda tz=None: NOW), "fromisoformat": datetime.fromisoformat}))
    server = Server(announce(make()))
    uploads = []

    def handler(request):
        if request.url.path.endswith("/inventory"):
            uploads.append(json.loads(request.content))
            return httpx.Response(202, json={"snapshot_id": "s"})
        return server.handler(request)

    patch_server(monkeypatch, handler)
    assert runner.main([good], "linux", lambda: "x", ["jobs"], jobs=support([])) == 0
    assert server.results and uploads and uploads[0]["jobs_enabled"] is True
    uploads.clear()
    assert runner.main([good], "linux", lambda: "x", ["jobs"], jobs=support([])) == 0  # nothing waiting now
    assert uploads == []


def test_the_jobs_command_is_a_quiet_no_op_when_not_opted_in(tmp_path, monkeypatch):
    monkeypatch.setenv("VRAS_CONFIG", str(tmp_path / "agent.json"))
    config.save(AgentConfig(CFG.server_url, AGENT_ID, "tok"))
    patch_server(monkeypatch, lambda r: pytest.fail("must not call the server"))
    assert runner.main([good], "linux", lambda: "x", ["jobs"], jobs=support([])) == 0


def test_the_hourly_report_says_whether_jobs_are_on(tmp_path, monkeypatch):
    monkeypatch.setenv("VRAS_CONFIG", str(tmp_path / "agent.json"))
    config.save(CFG)
    seen = []
    patch_server(monkeypatch, lambda r: (seen.append(json.loads(r.content)), httpx.Response(202, json={"snapshot_id": "s"}))[1])
    assert runner.main([good], "linux", lambda: "x", ["run"], jobs=support([])) == 0
    assert seen[0]["jobs_enabled"] is True
    seen.clear()
    assert runner.main([good], "windows", lambda: "x", ["run"]) == 0  # a platform without jobs says nothing
    assert "jobs_enabled" not in seen[0]


def test_config_round_trips_the_new_fields_and_old_files_still_load(tmp_path):
    path = tmp_path / "c.json"
    config.save(CFG, path)
    assert config.load(path).job_public_key == PUB
    path.write_text(json.dumps({"server_url": "https://x/api/v1", "agent_id": "a", "agent_token": "t"}))
    old = config.load(path)
    assert old.jobs_enabled is False and old.job_public_key == ""


# ---- Windows kinds (item 14) ----


def test_windows_kinds_are_accepted_with_their_own_name_rules():
    kb = check(make(kind="install_windows_updates", params={"packages": ["KB5037771"], "dry_run": True}))
    assert kb.kind == "install_windows_updates" and kb.packages == ("KB5037771",)
    wg = check(make(kind="winget_upgrade", params={"packages": ["Mozilla.Firefox", "7zip.7zip"], "dry_run": False}))
    assert wg.kind == "winget_upgrade"


@pytest.mark.parametrize(
    "kind, name",
    [
        ("install_windows_updates", "5037771"),
        ("install_windows_updates", "Mozilla.Firefox"),
        ("install_windows_updates", "KB12"),
        ("install_windows_updates", "KB5037771; calc"),
        ("winget_upgrade", "--force"),
        ("winget_upgrade", "a b"),
        ("winget_upgrade", "evil&calc"),
    ],
)
def test_windows_names_that_do_not_fit_the_kind_are_refused(kind, name):
    with pytest.raises(jobs.Refused, match="not a|not KB|KB number"):
        check(make(kind=kind, params={"packages": [name], "dry_run": False}))


# ---------------------------------------------------------------- maintenance windows, restarts, retries (0.8.0)


def test_a_job_that_waits_for_a_window_may_be_valid_for_days_but_not_forever():
    approved = (NOW - timedelta(minutes=1)).isoformat()
    ok = check(make(approved_at=approved, expires_at=(NOW + timedelta(days=6)).isoformat()))
    assert ok.packages == ("openssl", "curl")
    with pytest.raises(jobs.Refused, match="longer than"):
        check(make(approved_at=approved, expires_at=(NOW + timedelta(days=12)).isoformat()))


def test_a_restart_request_is_part_of_the_signed_parameters():
    spec = check(make(params={"packages": ["openssl"], "dry_run": False, "reboot": "if_needed"}))
    assert spec.reboot is True
    assert check(make()).reboot is False
    for bad in ("always", True, "", None, "never"):
        with pytest.raises(jobs.Refused, match="expected shape"):
            check(make(params={"packages": ["openssl"], "dry_run": False, "reboot": bad}))
    with pytest.raises(jobs.Refused, match="expected shape"):
        check(make(params={"packages": ["openssl"], "dry_run": False, "restart": "now"}))


def reboot_support(calls, ok=True):
    return lambda: (calls.append("restart"), (ok, "" if ok else "no permission"))[1]


def run_poll(tmp_path, params, executor, cfg=CFG, restart=None):
    server = Server(announce(make(params=params)))
    out = jobs.poll(cfg, executor, http=server.http, now=NOW, state=tmp_path / "s.json", restart=restart)
    return out, server.results[0][1]


def needs_reboot(spec):
    return jobs.JobResult("succeeded", "Upgraded 1 of 1.", [], "", True)


def test_the_machine_restarts_only_when_asked_allowed_and_needed(tmp_path):
    calls: list[str] = []
    allowed = AgentConfig(CFG.server_url, AGENT_ID, "tok", jobs_enabled=True, job_public_key=PUB, allow_reboot=True)
    asked = {"packages": ["openssl"], "dry_run": False, "reboot": "if_needed"}
    out, body = run_poll(tmp_path, asked, needs_reboot, allowed, reboot_support(calls))
    assert calls == ["restart"] and body["summary"].startswith("A restart was scheduled in 10 minutes.")


@pytest.mark.parametrize("why", ["not asked", "owner said no", "no restart needed", "unknown", "failed run", "preview"])
def test_every_other_case_leaves_the_machine_alone(tmp_path, why):
    calls: list[str] = []
    allowed = AgentConfig(CFG.server_url, AGENT_ID, "tok", jobs_enabled=True, job_public_key=PUB, allow_reboot=True)
    params = {"packages": ["openssl"], "dry_run": False, "reboot": "if_needed"}
    cfg, result = allowed, needs_reboot
    if why == "not asked":
        params = {"packages": ["openssl"], "dry_run": False}
    elif why == "owner said no":
        cfg = CFG  # allow_reboot is False
    elif why == "no restart needed":
        result = lambda s: jobs.JobResult("succeeded", "ok", [], "", False)  # noqa: E731
    elif why == "unknown":
        result = lambda s: jobs.JobResult("succeeded", "ok", [], "", None)  # noqa: E731
    elif why == "failed run":
        result = lambda s: jobs.JobResult("failed", "bad", [], "", True)  # noqa: E731
    elif why == "preview":
        params = {"packages": ["openssl"], "dry_run": True, "reboot": "if_needed"}
    out, body = run_poll(tmp_path, params, result, cfg, reboot_support(calls))
    assert calls == []
    if why == "owner said no":
        assert "has not allowed VRAS to restart" in body["summary"]
    if why == "unknown":
        assert "cannot say whether a restart is needed" in body["summary"]


def test_a_restart_that_cannot_be_scheduled_is_reported(tmp_path):
    allowed = AgentConfig(CFG.server_url, AGENT_ID, "tok", jobs_enabled=True, job_public_key=PUB, allow_reboot=True)
    _, body = run_poll(tmp_path, {"packages": ["openssl"], "dry_run": False, "reboot": "if_needed"}, needs_reboot, allowed, reboot_support([], ok=False))
    assert body["status"] == "succeeded" and "could not be scheduled (no permission)" in body["summary"]
    boom = lambda: (_ for _ in ()).throw(OSError("no shutdown binary"))  # noqa: E731
    _, body = run_poll(tmp_path / "b", {"packages": ["openssl"], "dry_run": False, "reboot": "if_needed"}, needs_reboot, allowed, boom)
    assert "could not be scheduled" in body["summary"]


def test_a_temporary_failure_is_flagged_for_retry():
    assert jobs.JobResult("failed", "x", retryable=True).to_body()["retryable"] is True
    assert "retryable" not in jobs.JobResult("failed", "x").to_body()
    for text in (
        "E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 123",
        "Temporary failure resolving 'archive.ubuntu.com'",
        "Failed to fetch http://x/y  Connection timed out",
        "Error: Failed to download metadata for repo 'appstream': Cannot download repomd.xml",
        "Waiting for process with pid 1234 to finish",
    ):
        assert jobs.transient(text), text
    for text in ("E: Unable to correct problems, you have held broken packages.", "dpkg: error processing package openssl (--configure)", ""):
        assert not jobs.transient(text), text


def test_allow_reboot_is_remembered_cleared_and_reported(tmp_path, monkeypatch):
    monkeypatch.setenv("VRAS_CONFIG", str(tmp_path / "agent.json"))
    config.save(AgentConfig(CFG.server_url, AGENT_ID, "tok"))
    patch_server(monkeypatch, lambda r: httpx.Response(200, json={"public_key": PUB}) if r.url.path.endswith("/jobs/key") else httpx.Response(404))
    withrestart = jobs.JobsSupport(ok_executor, lambda: True, lambda: None, lambda: True, restart=lambda: (True, ""))
    assert runner.main([good], "linux", lambda: "x", ["allow-jobs", "--allow-reboot"], jobs=withrestart) == 0
    assert config.load().allow_reboot is True
    assert runner.main([good], "linux", lambda: "x", ["allow-jobs"], jobs=withrestart) == 0  # running it again without the flag turns it off
    assert config.load().allow_reboot is False
    assert runner.main([good], "linux", lambda: "x", ["allow-jobs", "--allow-reboot"], jobs=withrestart) == 0
    assert runner.main([good], "linux", lambda: "x", ["allow-jobs", "--revoke"], jobs=withrestart) == 0
    assert config.load().allow_reboot is False
    # a platform with no way to restart cannot be switched into allowing it
    norestart = jobs.JobsSupport(ok_executor, lambda: True, lambda: None, lambda: True)
    assert runner.main([good], "linux", lambda: "x", ["allow-jobs", "--allow-reboot"], jobs=norestart) == 0
    assert config.load().allow_reboot is False


def test_the_inventory_says_what_the_agent_understands(tmp_path, monkeypatch):
    monkeypatch.setenv("VRAS_CONFIG", str(tmp_path / "agent.json"))
    config.save(AgentConfig(CFG.server_url, AGENT_ID, "tok", jobs_enabled=True, job_public_key=PUB, allow_reboot=True))
    seen = {}

    def handler(request):
        seen.update(json.loads(request.content))
        return httpx.Response(202, json={"snapshot_id": "s"})

    patch_server(monkeypatch, handler)
    assert runner.main([good], "linux", lambda: "x", ["run"], jobs=support([])) == 0
    assert (seen["jobs_enabled"], seen["job_level"], seen["reboot_enabled"]) == (True, JOB_LEVEL, True)


# ---- programs the agent starts must not inherit the bundle's library path (found live on Kali, 2026-12-21) ----


def test_a_frozen_agent_gives_started_programs_the_users_own_library_path(monkeypatch):
    import sys

    from agent.shared.proc import child_environment

    base = {"PATH": "/usr/bin", "LD_LIBRARY_PATH": "/tmp/_MEIabc123", "LD_LIBRARY_PATH_ORIG": "/opt/mine", "HOME": "/root"}
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    env = child_environment({"LC_ALL": "C"}, base)
    assert env["LD_LIBRARY_PATH"] == "/opt/mine" and env["LC_ALL"] == "C" and env["HOME"] == "/root"
    assert "LD_LIBRARY_PATH_ORIG" not in env
    # with no original value the variable is removed, so the system's libraries are used
    env = child_environment(None, {"PATH": "/usr/bin", "LD_LIBRARY_PATH": "/tmp/_MEIabc123"})
    assert "LD_LIBRARY_PATH" not in env and env["PATH"] == "/usr/bin"


def test_running_from_source_leaves_the_environment_alone(monkeypatch):
    import sys

    from agent.shared.proc import child_environment

    monkeypatch.delattr(sys, "frozen", raising=False)
    base = {"LD_LIBRARY_PATH": "/my/libs", "PATH": "/usr/bin"}
    assert child_environment(None, base) == base
