"""Remote script run on the agent (item 18): the checks, the Linux runner (real bash), the Windows runner (scripted), masking."""
import hashlib
import json
import shutil
import stat
import sys
import time
from pathlib import Path

import pytest

cryptography = pytest.importorskip("cryptography")

from agent.linux import jobs as linux_jobs  # noqa: E402
from agent.shared import config, jobs, masking, runner, scriptrun  # noqa: E402
from agent.shared.config import AgentConfig  # noqa: E402
from agent.shared.version import JOB_LEVEL  # noqa: E402
from agent.tests.test_jobs import AGENT_ID, CFG, PUB, Server, announce, check, make  # noqa: E402
from agent.windows import jobs as windows_jobs  # noqa: E402

SCRIPT = "echo hello\n"
SCFG = AgentConfig(CFG.server_url, AGENT_ID, "tok", jobs_enabled=True, job_public_key=PUB, allow_scripts=True)
posix = pytest.mark.skipif(sys.platform == "win32" or not shutil.which("bash"), reason="needs bash")


def params(script=SCRIPT, **over):
    base = {
        "shell": "bash", "script": script, "sha256": hashlib.sha256(script.encode()).hexdigest(),
        "dry_run": False, "timeout": 60,
    }  # fmt: skip
    base.update(over)
    return base


def job(**over):
    return make(kind="run_script", params=params(**over))


def spec(script=SCRIPT, **over):
    return check(job(script=script, **over), SCFG)


# ---------------------------------------------------------------- the checks


def test_a_good_script_job_is_accepted():
    s = spec()
    assert s.kind == "run_script" and s.script == SCRIPT and s.shell == "bash" and s.timeout == 60
    assert s.packages == () and s.dry_run is False


def test_a_script_is_refused_unless_the_owner_switched_scripts_on():
    with pytest.raises(jobs.Refused, match="allow-scripts"):
        check(job(), CFG)  # jobs on, scripts off
    with pytest.raises(jobs.Refused, match="not been set up"):
        check(job(), AgentConfig(CFG.server_url, AGENT_ID, "tok", allow_scripts=True))  # jobs off


@pytest.mark.parametrize(
    "over, reason",
    [
        ({"shell": "zsh"}, "unknown script shell"),
        ({"script": ""}, "1 to 8000"),
        ({"script": "  \n", "sha256": hashlib.sha256(b"  \n").hexdigest()}, "1 to 8000"),
        ({"script": "x" * 8001, "sha256": hashlib.sha256(b"x" * 8001).hexdigest()}, "1 to 8000"),
        ({"script": "a\x00b", "sha256": hashlib.sha256(b"a\x00b").hexdigest()}, "1 to 8000"),
        ({"sha256": "0" * 64}, "fingerprint"),
        ({"sha256": 5}, "fingerprint"),
        ({"dry_run": "yes"}, "expected shape"),
        ({"timeout": 9}, "between 10 and 900"),
        ({"timeout": 901}, "between 10 and 900"),
        ({"timeout": "60"}, "between 10 and 900"),
        ({"timeout": True}, "between 10 and 900"),
    ],
)  # fmt: skip
def test_a_signed_but_wrong_script_job_is_refused(over, reason):
    with pytest.raises(jobs.Refused, match=reason):
        check(job(**over), SCFG)


def test_the_parameters_must_have_exactly_the_expected_names():
    for bad in ({**params(), "args": "-x"}, {k: v for k, v in params().items() if k != "timeout"}, {"packages": ["a"], "dry_run": False}, "echo hi"):
        with pytest.raises(jobs.Refused, match="expected shape"):
            check(make(kind="run_script", params=bad), SCFG)


def test_a_tampered_script_breaks_the_signature_and_a_swapped_script_breaks_the_fingerprint():
    payload, sig = job()
    with pytest.raises(jobs.Refused, match="does not match the key"):
        check((payload.replace("echo hello", "echo HELLO"), sig), SCFG)
    swapped = job(script="rm -rf /\n", sha256=hashlib.sha256(SCRIPT.encode()).hexdigest())  # signed, but the text is not the approved one
    with pytest.raises(jobs.Refused, match="fingerprint"):
        check(swapped, SCFG)


def test_other_kinds_still_cannot_carry_script_parameters():
    with pytest.raises(jobs.Refused, match="expected shape"):
        check(make(params=params()), SCFG)


# ---------------------------------------------------------------- masking


def test_the_agent_and_server_masking_files_are_identical():
    here = Path(masking.__file__).read_text(encoding="utf-8")
    server = Path(__file__).resolve().parents[2] / "server" / "app" / "services" / "masking.py"
    if server.exists():  # the agent is also built on its own, without the server folder
        assert here == server.read_text(encoding="utf-8")


def test_secrets_are_hidden_and_ordinary_text_is_not():
    assert "hunter2" not in masking.mask_secrets("db_password=hunter2")
    assert masking.mask_secrets("Disk free: 40 GB") == "Disk free: 40 GB"


# ---------------------------------------------------------------- Linux, with a real bash


def run_linux(tmp_path, script, **over):
    return linux_jobs.run_script(spec(script, **over), workdir=tmp_path / "scripts")


@posix
def test_a_script_runs_and_its_output_and_exit_code_come_back(tmp_path):
    r = run_linux(tmp_path, "echo out\necho err >&2\n")
    assert r.status == "succeeded" and r.summary.startswith("Exit code 0 in ") and r.retryable is False
    assert "out" in r.output and "err" in r.output and r.packages == []


@posix
def test_a_failing_script_is_reported_as_failed_with_its_exit_code(tmp_path):
    r = run_linux(tmp_path, "echo bad\nexit 7\n")
    assert r.status == "failed" and "Exit code 7" in r.summary and "bad" in r.output and r.retryable is False


@posix
def test_the_script_has_no_input_no_arguments_and_a_short_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("VRAS_SECRET_ENV", "leak-me")
    r = run_linux(tmp_path, 'echo "args=$#"; echo "env=${VRAS_SECRET_ENV:-none}"; read -t 2 line && echo "read:$line" || echo noinput\n')
    assert "args=0" in r.output and "env=none" in r.output and "leak-me" not in r.output and "noinput" in r.output


@posix
def test_the_script_file_is_private_and_removed_afterwards(tmp_path):
    r = run_linux(tmp_path, 'p="$0"; stat -c %a "$p"; stat -c %a "$(dirname "$p")"; echo "$p"\n')
    lines = r.output.split()
    assert lines[0] == "700" and lines[1] == "700"
    assert not Path(lines[2]).exists() and list((tmp_path / "scripts").iterdir()) == []
    assert stat.S_IMODE((tmp_path / "scripts").stat().st_mode) == 0o700


@posix
def test_output_is_masked_and_only_the_end_is_kept(tmp_path):
    r = run_linux(tmp_path, 'printf "A%.0s" $(seq 1 6000); echo\necho "password=hunter2"\necho last-line\n')
    assert "hunter2" not in r.output and masking.MASK in r.output and r.output.rstrip().endswith("last-line")
    assert len(r.output) <= jobs.OUTPUT_KEEP


@posix
def test_a_script_that_prints_a_lot_cannot_fill_the_memory(tmp_path):
    r = run_linux(tmp_path, "head -c 5000000 /dev/zero | tr '\\0' 'x'\necho END\n")
    assert r.status == "succeeded" and len(r.output) <= jobs.OUTPUT_KEEP and r.output.rstrip().endswith("END")


@posix
def test_a_script_that_runs_too_long_is_stopped_with_what_it_started(tmp_path, monkeypatch):
    monkeypatch.setattr(scriptrun, "GRACE_SECONDS", 2)
    marker = tmp_path / "child-alive"
    begun = time.monotonic()
    r = run_linux(tmp_path, f"(sleep 30; touch {marker}) &\necho started\nsleep 30\n", timeout=10)
    assert time.monotonic() - begun < 25
    assert r.status == "failed" and "Stopped after 10 seconds" in r.summary and "started" in r.output and r.retryable is False
    time.sleep(0.5)
    assert not marker.exists()


@posix
def test_a_syntax_check_runs_nothing(tmp_path):
    marker = tmp_path / "ran"
    good = run_linux(tmp_path, f"touch {marker}\necho fine\n", dry_run=True)
    assert good.status == "succeeded" and "Syntax check passed" in good.summary and not marker.exists()
    bad = run_linux(tmp_path, f"touch {marker}\nif then fi (\n", dry_run=True)
    assert bad.status == "failed" and "Syntax check failed" in bad.summary and bad.output and not marker.exists()


def test_a_powershell_script_is_refused_on_linux(tmp_path):
    s = check(job(shell="powershell"), SCFG)
    r = linux_jobs.execute(s, workdir=tmp_path / "scripts")
    assert r.status == "failed" and "bash" in r.summary and "powershell" in r.summary
    assert not (tmp_path / "scripts").exists()  # refused before anything was written


def test_the_interpreter_and_flags_are_fixed():
    p = linux_jobs.SCRIPT_PLATFORM
    assert p.command(Path("/x/s.sh")) == ["/bin/bash", "--noprofile", "--norc", "/x/s.sh"]
    assert p.check(Path("/x/s.sh")) == ["/bin/bash", "--noprofile", "--norc", "-n", "/x/s.sh"]
    env = p.env()
    assert set(env) == {"PATH", "HOME", "LANG", "LC_ALL", "TERM"}


# ---------------------------------------------------------------- Windows, scripted


class Launcher:
    """Stands in for starting powershell.exe: records the command and the file it was given."""

    def __init__(self, code=0, output="", timed_out=False):
        self.code, self.output, self.timed_out, self.calls, self.text = code, output, timed_out, [], None

    def __call__(self, args, *, timeout, env, cwd, out_path):
        self.calls.append((list(args), timeout, dict(env)))
        files = [f for f in Path(cwd).iterdir() if f.suffix == ".ps1"]
        self.text = files[0].read_text(encoding="utf-8") if files else None
        out_path.write_text(self.output, encoding="utf-8")
        return (None, True) if self.timed_out else (self.code, False)


def run_windows(tmp_path, launcher, script="Get-Date\n", **over):
    s = check(job(script=script, shell="powershell", **over), SCFG)
    return windows_jobs.run_script(s, workdir=tmp_path / "scripts", launcher=launcher)


def test_windows_runs_the_file_with_fixed_flags_and_cleans_up(tmp_path):
    lc = Launcher(0, "ok\n")
    r = run_windows(tmp_path, lc)
    args, timeout, env = lc.calls[0]
    assert args[0].lower().endswith("powershell.exe") and args[1:6] == ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"]
    assert args[6].endswith("script.ps1") and timeout == 60 and "VRAS_SECRET_ENV" not in env and set(env) <= {"SystemRoot", "windir", "PATH", "ProgramData", "TEMP"}
    assert lc.text == "Get-Date\n" and r.status == "succeeded" and "Exit code 0" in r.summary and r.output == "ok\n"
    assert list((tmp_path / "scripts").iterdir()) == []


def test_windows_failure_timeout_and_masking(tmp_path):
    failed = run_windows(tmp_path, Launcher(3, "boom\nsecret=abc123\n"))
    assert failed.status == "failed" and "Exit code 3" in failed.summary and "abc123" not in failed.output
    slow = run_windows(tmp_path, Launcher(timed_out=True), timeout=30)
    assert slow.status == "failed" and "Stopped after 30 seconds" in slow.summary and slow.retryable is False


def test_the_windows_syntax_check_uses_the_parser_and_not_the_script(tmp_path):
    lc = Launcher(0, "")
    r = run_windows(tmp_path, lc, dry_run=True)
    args = lc.calls[0][0]
    assert "-Command" in args and "-File" not in args
    text = args[-1]
    assert "Parser]::ParseFile" in text and "script.ps1" in text and "Get-Date" not in text
    assert r.status == "succeeded" and "Nothing was run" in r.summary
    bad = run_windows(tmp_path, Launcher(1, "Line 1: Unexpected token"), dry_run=True)
    assert bad.status == "failed" and "Syntax check failed" in bad.summary and "Unexpected token" in bad.output


def test_a_quote_in_the_path_cannot_break_out_of_the_parser_command():
    text = windows_jobs._parse_check(Path("C:/a'b/script.ps1"))
    assert "a''b" in text


def test_a_bash_script_is_refused_on_windows(tmp_path):
    lc = Launcher()
    s = check(job(shell="bash"), SCFG)
    r = windows_jobs.run_script(s, workdir=tmp_path / "scripts", launcher=lc)
    assert r.status == "failed" and "powershell" in r.summary and lc.calls == []


# ---------------------------------------------------------------- poll, allow-jobs


def test_poll_runs_a_script_masks_the_output_and_never_asks_for_a_retry(tmp_path, monkeypatch):
    server = Server(announce(job()))

    def executor(s):
        return jobs.JobResult("failed", "Exit code 1", output="token=abc123 done", retryable=True)

    out = jobs.poll(SCFG, executor, http=server.http, now=jobs_now(), state=tmp_path / "seen.json")
    assert out.status == "failed"
    body = server.results[0][1]
    assert "abc123" not in body["output"] and "retryable" not in body and body["packages"] == []


def jobs_now():
    from agent.tests.test_jobs import NOW

    return NOW


def test_poll_refuses_a_script_when_scripts_are_not_switched_on(tmp_path):
    server = Server(announce(job()))
    ran = []
    out = jobs.poll(CFG, lambda s: ran.append(s), http=server.http, now=jobs_now(), state=tmp_path / "seen.json")
    assert out.status == "refused" and not ran
    assert "allow-scripts" in server.results[0][1]["summary"]


def test_the_claim_tells_the_server_whether_scripts_are_on(tmp_path):
    seen = {}

    def handler(request):
        import httpx

        seen.update(json.loads(request.content))
        return httpx.Response(200, json={"job": None})

    import httpx

    from agent.shared import client

    http = httpx.Client(transport=httpx.MockTransport(handler))
    client.claim_job(SCFG, http=http)
    assert seen["scripts_enabled"] is True and seen["job_level"] == JOB_LEVEL
    client.claim_job(CFG, http=http)
    assert seen["scripts_enabled"] is False


def test_allow_scripts_is_a_separate_switch_that_any_other_allow_jobs_clears(tmp_path, monkeypatch):
    import httpx

    from agent.tests.test_jobs import good, patch_server, support

    monkeypatch.setenv("VRAS_CONFIG", str(tmp_path / "agent.json"))
    config.save(AgentConfig(CFG.server_url, AGENT_ID, "tok"))
    patch_server(monkeypatch, lambda r: httpx.Response(200, json={"public_key": PUB}) if r.url.path.endswith("/jobs/key") else httpx.Response(404))
    calls: list[str] = []
    assert runner.main([good], "linux", lambda: "x", ["allow-jobs"], jobs=support(calls)) == 0
    assert config.load().allow_scripts is False
    assert runner.main([good], "linux", lambda: "x", ["allow-jobs", "--allow-scripts"], jobs=support(calls)) == 0
    cfg = config.load()
    assert cfg.allow_scripts is True and cfg.jobs_enabled
    assert runner.main([good], "linux", lambda: "x", ["allow-jobs", "--allow-reboot"], jobs=support(calls)) == 0
    assert config.load().allow_scripts is False
    runner.main([good], "linux", lambda: "x", ["allow-jobs", "--allow-scripts"], jobs=support(calls))
    assert runner.main([good], "linux", lambda: "x", ["allow-jobs", "--revoke"], jobs=support(calls)) == 0
    assert config.load().allow_scripts is False


def test_the_config_remembers_the_switch(tmp_path):
    path = tmp_path / "agent.json"
    config.save(SCFG, path)
    assert config.load(path).allow_scripts is True
    data = json.loads(path.read_text())
    data.pop("allow_scripts")
    path.write_text(json.dumps(data))
    assert config.load(path).allow_scripts is False  # an older config file


def test_the_installers_know_the_new_switch():
    root = Path(__file__).resolve().parents[1]
    sh = (root / "linux" / "install.sh").read_text()
    ps = (root / "windows" / "install.ps1").read_text()
    assert "--allow-scripts" in sh and "only works together with --allow-jobs" in sh
    assert "$AllowScripts" in ps and "--allow-scripts" in ps


def test_the_version_matches_the_job_level():
    from agent.shared.version import JOB_LEVEL, __version__

    assert __version__ == "0.12.0" and JOB_LEVEL == 5
