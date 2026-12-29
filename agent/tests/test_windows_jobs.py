"""Windows update-now: the winget table reader, the Windows Update job, the winget job, and what they refuse."""
import json

from agent.shared.jobs import Refused, JobSpec, verify  # noqa: F401
from agent.windows import jobs as wj
from agent.windows import winget

WINGET_UPGRADES = """\r   -\r   \\\rName                 Id                  Version   Available Source
-------------------------------------------------------------------
Mozilla Firefox      Mozilla.Firefox     120.0     121.0     winget
7-Zip                7zip.7zip           22.01     23.01     winget
2 upgrades available.
"""
WINGET_NONE = "No installed package found matching input criteria.\n"
WINGET_LIST = """Name            Id               Version  Source
------------------------------------------------
Mozilla Firefox Mozilla.Firefox  {v}      winget
"""


def test_parse_table_reads_rows_and_ignores_spinner_and_footer():
    rows = winget.parse_table(WINGET_UPGRADES)
    assert [(r.id, r.version, r.available) for r in rows] == [
        ("Mozilla.Firefox", "120.0", "121.0"), ("7zip.7zip", "22.01", "23.01")]
    assert rows[0].name == "Mozilla Firefox"


def test_parse_table_without_a_table_is_none_not_empty():
    assert winget.parse_table("") is None
    assert winget.parse_table("Windows Package Manager says hello") is None


def test_unknown_version_markers_are_stripped():
    text = ("Name    Id          Version Available Source\n"
            "-------------------------------------------\n"
            "Old App Vendor.Old  < 1.0   2.0       winget\n")
    rows = winget.parse_table(text)
    assert rows and (rows[0].id, rows[0].version, rows[0].available) == ("Vendor.Old", "1.0", "2.0")


def test_list_upgrades_distinguishes_nothing_to_do_from_unreadable():
    assert winget.list_upgrades("w", lambda *a, **k: (0, WINGET_NONE)) == []
    assert winget.list_upgrades("w", lambda *a, **k: (1, "boom")) is None
    assert winget.list_upgrades("w", lambda *a, **k: (None, "timeout")) is None


def test_find_winget_prefers_path_then_newest_windowsapps(monkeypatch):
    assert winget.find_winget(which=lambda t: "C:/x/winget.exe") == "C:/x/winget.exe"
    found = winget.find_winget(which=lambda t: None, globber=lambda p: ["b/1.5/winget.exe", "b/1.9/winget.exe"])
    assert found == "b/1.9/winget.exe"
    assert winget.find_winget(which=lambda t: None, globber=lambda p: []) is None


# ---- Windows Update ----


def wua_out(rows, reboot=False, dry=False):
    return "noise\n" + wj.MARKER + json.dumps({"rows": rows, "reboot": reboot, "dry": dry}) + "\n"


def run_with(out, code=0):
    calls = []

    def run(args, timeout=0, env=None):
        calls.append((list(args), env, timeout))
        return code, out

    run.calls = calls
    return run


KB = JobSpec("j1", "install_windows_updates", ("KB5037771", "KB5039999"), False)


def test_names_go_in_the_environment_never_into_the_script():
    run = run_with(wua_out([]))
    wj.install_updates(JobSpec("j", "install_windows_updates", ("KB5037771",), True), run=run)
    args, env, _ = run.calls[0]
    assert env == {"VRAS_KBS": "KB5037771", "VRAS_DRYRUN": "1"}
    assert "KB5037771" not in args[-1]


def test_install_success_reports_each_update_and_reboot():
    rows = [
        {"kb": "KB5037771", "state": "installed", "code": 2, "hresult": 0, "title": "t"},
        {"kb": "KB5039999", "state": "installed", "code": 2, "hresult": 0, "title": "t2"},
    ]
    res = wj.install_updates(KB, run=run_with(wua_out(rows, reboot=True)))
    assert res.status == "succeeded" and res.reboot_required is True
    assert [p["after"] for p in res.packages] == ["installed", "installed"]
    assert "restart" in res.summary.lower()


def test_one_failed_update_makes_the_job_failed_with_the_code():
    rows = [
        {"kb": "KB5037771", "state": "installed", "code": 2, "hresult": 0},
        {"kb": "KB5039999", "state": "installed", "code": 4, "hresult": -2145124322},
    ]
    res = wj.install_updates(KB, run=run_with(wua_out(rows)))
    assert res.status == "failed" and "KB5039999" in res.summary and "2145124322" in res.summary
    assert res.packages[1]["after"] == "failed"


def test_refused_states_are_explained():
    rows = [
        {"kb": "KB5037771", "state": "eula", "title": "x"},
        {"kb": "KB5039999", "state": "needs_input", "title": "y"},
    ]
    res = wj.install_updates(KB, run=run_with(wua_out(rows)))
    assert res.status == "failed"
    assert "licence" in res.summary and "question" in res.summary


def test_not_waiting_is_a_failure_with_a_reason():
    res = wj.install_updates(KB, run=run_with(wua_out([{"kb": "KB5037771", "state": "not_found"}])))
    assert res.status == "failed" and "not waiting" in res.summary


def test_preview_succeeds_when_something_would_be_installed():
    rows = [{"kb": "KB5037771", "state": "planned"}, {"kb": "KB5039999", "state": "not_found"}]
    spec = JobSpec("j", "install_windows_updates", ("KB5037771", "KB5039999"), True)
    res = wj.install_updates(spec, run=run_with(wua_out(rows, dry=True)))
    assert res.status == "succeeded" and "Preview only" in res.summary and "KB5037771" in res.summary
    assert res.reboot_required is None


def test_a_single_row_object_is_accepted():  # PowerShell prints a one-item list as the bare item in some versions
    spec = JobSpec("j", "install_windows_updates", ("KB5037771",), False)
    res = wj.install_updates(spec, run=run_with(wua_out([{"kb": "KB5037771", "state": "installed", "code": 2, "hresult": 0}])))
    assert res.status == "succeeded"


def test_no_marker_or_timeout_means_failed_and_nothing_claimed():
    res = wj.install_updates(KB, run=run_with("just errors", code=1))
    assert res.status == "failed" and "exited with code 1" in res.summary
    res = wj.install_updates(KB, run=run_with("", code=None))
    assert "ran out of time" in res.summary


def test_wrong_kind_or_bad_name_is_refused_before_anything_runs():
    run = run_with("")
    assert wj.install_updates(JobSpec("j", "winget_upgrade", ("KB1234",), False), run=run).status == "failed"
    assert wj.install_updates(JobSpec("j", "install_windows_updates", ("KB1; calc",), False), run=run).status == "failed"
    assert run.calls == []


# ---- winget ----


class WingetFake:
    def __init__(self, upgrades=WINGET_UPGRADES, upgrade_code=0, after="121.0"):
        self.calls, self.upgrades, self.upgrade_code, self.after = [], upgrades, upgrade_code, after

    def __call__(self, args, timeout=0, env=None):
        self.calls.append(list(args))
        if args[1] == "upgrade" and "--id" not in args:
            return 0, self.upgrades
        if args[1] == "upgrade":
            return self.upgrade_code, "Successfully installed"
        if args[1] == "list":
            return 0, WINGET_LIST.format(v=self.after)
        raise AssertionError(args)


WG = JobSpec("j", "winget_upgrade", ("Mozilla.Firefox",), False)


def test_winget_upgrade_builds_the_exact_command_and_reports_versions():
    fake = WingetFake()
    res = wj.winget_upgrade(WG, run=fake, find=lambda: "winget.exe")
    assert res.status == "succeeded", res.summary
    upgrade = [c for c in fake.calls if "--id" in c and c[1] == "upgrade"][0]
    assert upgrade == ["winget.exe", "upgrade", "--id", "Mozilla.Firefox", "--exact", "--source", "winget", "--silent",
                       "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity"]
    assert res.packages == [{"name": "Mozilla.Firefox", "before": "120.0", "after": "121.0"}]


def test_winget_preview_changes_nothing():
    fake = WingetFake()
    res = wj.winget_upgrade(JobSpec("j", "winget_upgrade", ("Mozilla.Firefox",), True), run=fake, find=lambda: "w")
    assert res.status == "succeeded" and "Preview only" in res.summary and "120.0 -> 121.0" in res.summary
    assert not [c for c in fake.calls if "--id" in c and c[1] == "upgrade"]


def test_winget_never_installs_something_it_does_not_list():
    fake = WingetFake()
    res = wj.winget_upgrade(JobSpec("j", "winget_upgrade", ("Evil.App",), False), run=fake, find=lambda: "w")
    assert res.status == "succeeded" and "Nothing to do" in res.summary
    assert not [c for c in fake.calls if "--id" in c]


def test_winget_failure_reports_the_exit_code():
    res = wj.winget_upgrade(WG, run=WingetFake(upgrade_code=-1978335189, after="120.0"), find=lambda: "w")
    assert res.status == "failed" and "0x8a15002b" in res.summary.lower()


def test_winget_missing_or_unreadable_changes_nothing():
    assert "not found" in wj.winget_upgrade(WG, run=WingetFake(), find=lambda: None).summary
    res = wj.winget_upgrade(WG, run=WingetFake(upgrades="garbage"), find=lambda: "w")
    assert res.status == "failed" and "nothing was changed" in res.summary
    assert "garbage" in res.summary and "exit code 0" in res.summary and "program: w" in res.summary  # says why


def test_unreadable_winget_output_explains_itself_without_the_spinner():
    why: list[str] = []
    assert winget.list_upgrades("w", lambda *a, **k: (1, "\r   -\r   \\\rFailed to update the source: winget\n"), diag=why) is None
    assert why == ["winget exit code 1, it printed: Failed to update the source: winget"]
    why = []
    assert winget.list_upgrades("w", lambda *a, **k: (None, ""), diag=why) is None
    assert "did not finish" in why[0]


def test_scheduled_tasks_also_run_on_battery_power():
    """Windows' default is not to start a task on battery, so a laptop would silently stop reporting and taking jobs."""
    from pathlib import Path

    assert "-AllowStartIfOnBatteries -DontStopIfGoingOnBatteries" in wj._TASK_SCRIPT
    installer = (Path(wj.__file__).parent / "install.ps1").read_text(encoding="utf-8")
    assert installer.count("-AllowStartIfOnBatteries -DontStopIfGoingOnBatteries") == 1  # the reporting task
    assert "DisallowStartIfOnBatteries = $false" in installer  # -UpdateOnly repairs tasks made by older installers


def test_execute_dispatches_and_refuses_linux_kind():
    assert "cannot run" in wj.execute(JobSpec("j", "upgrade_packages", ("curl",), False)).summary


# ---- the timer ----


def test_timer_passes_paths_by_environment_and_names_the_task():
    run = run_with("")
    assert wj.install_timer(run=run) is True
    args, env, _ = run.calls[0]
    assert env["VRAS_TASK"] == "VRAS Agent Jobs" and env["VRAS_EXE"]
    assert "-RepetitionInterval (New-TimeSpan -Minutes 5)" in args[-1] and "SYSTEM" in args[-1]
    assert wj.install_timer(run=run_with("", code=1)) is False
    wj.remove_timer(run=run)
    assert run.calls[-1][1] == {"VRAS_TASK": "VRAS Agent Jobs"}


# ---- 0.8.0: restarts and retries on Windows ----


def test_restart_schedules_a_warned_restart_that_can_be_cancelled():
    run = run_with("")
    ok, _ = wj.restart(run)
    args = run.calls[0][0]
    assert ok and args[:4] == ["shutdown.exe", "/r", "/t", "600"] and "shutdown /a" in args[-1]
    assert wj.restart(run_with("Access is denied.", code=5))[0] is False


def test_a_failed_download_alone_is_retryable():
    rows = [
        {"kb": "KB5037771", "state": "download_failed", "title": "x"},
        {"kb": "KB5039999", "state": "download_failed", "title": "y"},
    ]
    res = wj.install_updates(KB, run=run_with(wua_out(rows)))
    assert res.status == "failed" and res.retryable is True


def test_an_install_error_is_not_retryable():
    rows = [
        {"kb": "KB5037771", "state": "installed", "code": 2, "hresult": 0},
        {"kb": "KB5039999", "state": "installed", "code": 4, "hresult": -2145124322},
    ]
    assert wj.install_updates(KB, run=run_with(wua_out(rows))).retryable is False
    refused = [{"kb": "KB5037771", "state": "eula"}, {"kb": "KB5039999", "state": "needs_input"}]
    assert wj.install_updates(KB, run=run_with(wua_out(refused))).retryable is False


def test_a_winget_failure_caused_by_the_network_is_retryable_but_a_real_error_is_not():
    class NetFail(WingetFake):
        def __call__(self, args, timeout=0, env=None):
            if args[1] == "upgrade" and "--id" in args:
                self.calls.append(list(args))
                return 1, "Failed when opening source(s); Temporary failure resolving the host. Connection timed out"
            return super().__call__(args, timeout, env)

    res = wj.winget_upgrade(WG, run=NetFail(after="120.0"), find=lambda: "w")
    assert res.status == "failed" and res.retryable is True
    assert wj.winget_upgrade(WG, run=WingetFake(upgrade_code=-1978335189, after="120.0"), find=lambda: "w").retryable is False


def test_the_windows_job_checker_keeps_a_small_log_file(tmp_path, monkeypatch):
    """It runs as a hidden scheduled task, so without a file nobody could ever see why a job stopped."""
    import logging

    from agent.shared import runner

    root = logging.getLogger()
    before = list(root.handlers)
    try:
        runner._log_to_file(tmp_path / "jobs.log")
        logging.getLogger("vras.test").warning("running job abc")
        for h in root.handlers:
            h.flush()
        assert "running job abc" in (tmp_path / "jobs.log").read_text(encoding="utf-8")
        runner._log_to_file(tmp_path / "missing-folder" / "jobs.log")  # an unwritable log never raises
    finally:
        for h in list(root.handlers):
            if h not in before:
                root.removeHandler(h)
                h.close()


def test_a_windows_update_that_runs_out_of_time_says_windows_may_still_be_working():
    spec = JobSpec("j", "install_windows_updates", ("KB5071959",), False)
    res = wj.install_updates(spec, run=lambda *a, **k: (None, "[stopped: still running after 3300 seconds]"))
    assert res.status == "failed" and "ran out of time" in res.summary and "update history" in res.summary
    assert wj.WUA_TIMEOUT_SECONDS == 3300
    # a preview that runs out of time changes nothing, so it gets no such hint
    preview = wj.install_updates(JobSpec("j", "install_windows_updates", ("KB5071959",), True), run=lambda *a, **k: (None, ""))
    assert "update history" not in preview.summary
