"""Mac update-now (agent 0.12.0): the signed-job rules for Mac kinds and the Homebrew / Software Update executors.

The executors run with scripted command output (no Mac needed); the real commands need a real Mac.
"""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from agent.macos import brewctl  # noqa: E402
from agent.macos import jobs as mac_jobs  # noqa: E402
from agent.shared import jobs  # noqa: E402
from agent.shared.jobs import JobSpec  # noqa: E402
from agent.tests.test_jobs import check, make  # noqa: E402


def mac_job(kind, packages, dry_run=False):
    return JobSpec("id", kind, tuple(packages), dry_run, False, "", None)


# ---------------------------------------------------------------- the signed job

@pytest.mark.parametrize(
    "kind, names",
    [
        ("brew_upgrade", ["wget", "openssl@3", "python@3.12", "google-chrome"]),
        ("install_apple_updates", ["Safari18.2SequoiaAuto-18.2", "macOS Sequoia 15.2-24C101", "Command Line Tools for Xcode-16.2"]),
    ],
)  # fmt: skip
def test_mac_kinds_accept_their_own_names(kind, names):
    spec = check(make(kind=kind, params={"packages": names, "dry_run": False}))
    assert spec.kind == kind and list(spec.packages) == names


@pytest.mark.parametrize(
    "kind, name",
    [
        ("brew_upgrade", "wget; rm"), ("brew_upgrade", "--force"), ("brew_upgrade", "a b"), ("brew_upgrade", "../x"),
        ("install_apple_updates", "-a"), ("install_apple_updates", "Safari;reboot"), ("install_apple_updates", "$(x)"),
        ("install_apple_updates", "x" * 101),
    ],
)  # fmt: skip
def test_mac_kinds_refuse_names_that_are_not_theirs(kind, name):
    with pytest.raises(jobs.Refused):
        check(make(kind=kind, params={"packages": [name], "dry_run": False}))


def test_a_linux_name_rule_still_refuses_spaces():
    with pytest.raises(jobs.Refused):
        check(make(params={"packages": ["a b"], "dry_run": False}))


# ---------------------------------------------------------------- Homebrew

OUTDATED = json.dumps({
    "formulae": [{"name": "wget", "installed_versions": ["1.24.4"], "current_version": "1.24.5"}],
    "casks": [{"name": "iterm2", "installed_versions": ["3.5.0"], "current_version": "3.5.1"}],
})  # fmt: skip


def info(**versions):
    rows, casks = [], []
    for name, version in versions.items():
        if name == "iterm2":
            casks.append({"token": name, "installed": version, "version": version})
        else:
            rows.append({"name": name, "linked_keg": version, "installed": [{"version": version}]})
    return json.dumps({"formulae": rows, "casks": casks})


class Brew:
    """A scripted `brew`: answers by the first argument(s); records every call."""

    def __init__(self, installed_before, installed_after, outdated=OUTDATED, upgrade_code=0, upgrade_out="==> Upgrading\n", plan_code=0):
        self.calls, self.states = [], [installed_before, installed_after]
        self.outdated, self.upgrade_code, self.upgrade_out, self.plan_code = outdated, upgrade_code, upgrade_out, plan_code
        self.infos = 0

    def __call__(self, args, timeout=0, extra_env=None):
        self.calls.append((list(args), extra_env))
        if args[0] == "outdated":
            return 0, self.outdated
        if args[0] == "info":
            state = self.states[min(self.infos, 1)]
            self.infos += 1
            return 0, state
        if args[:2] == ["upgrade", "--dry-run"]:
            kind = "cask" if "--cask" in args else "formula"
            plan = "wget 1.24.4 -> 1.24.5\n" if kind == "formula" else "iterm2 3.5.0 -> 3.5.1\n"
            return self.plan_code, "==> Would upgrade\n" + plan
        if args[0] == "upgrade":
            return self.upgrade_code, self.upgrade_out
        raise AssertionError(f"unexpected brew call {args}")

    def real_upgrades(self):
        return [c for c in self.calls if c[0][0] == "upgrade" and "--dry-run" not in c[0]]


def test_the_plan_is_read_from_homebrews_dry_run():
    assert mac_jobs.read_brew_plan("==> Would upgrade 2 outdated packages:\nwget 1.24.4 -> 1.24.5\nopenssl@3 3.3.1, 3.3.2 -> 3.4.0\nnoise\n") == [
        ("wget", "1.24.4", "1.24.5"), ("openssl@3", "3.3.1", "3.4.0")]  # fmt: skip


def test_a_preview_plans_but_changes_nothing():
    brew = Brew(info(wget="1.24.4", iterm2="3.5.0"), info(wget="1.24.4", iterm2="3.5.0"))
    r = mac_jobs.brew_upgrade(mac_job("brew_upgrade", ["wget", "iterm2"], dry_run=True), brew=brew)
    assert r.status == "succeeded" and "Preview only" in r.summary and "wget 1.24.4 -> 1.24.5" in r.summary
    assert brew.real_upgrades() == []


def test_a_real_upgrade_names_each_package_and_leaves_old_versions_alone():
    brew = Brew(info(wget="1.24.4", iterm2="3.5.0"), info(wget="1.24.5", iterm2="3.5.1"))
    r = mac_jobs.brew_upgrade(mac_job("brew_upgrade", ["wget", "iterm2"]), brew=brew)
    assert r.status == "succeeded" and r.reboot_required is False
    assert [(p["name"], p["before"], p["after"]) for p in r.packages] == [("wget", "1.24.4", "1.24.5"), ("iterm2", "3.5.0", "3.5.1")]
    ups = brew.real_upgrades()
    assert [c[0] for c in ups] == [["upgrade", "--formula", "wget"], ["upgrade", "--cask", "iterm2"]]
    assert all(c[1] == {"HOMEBREW_NO_INSTALL_CLEANUP": "1"} for c in ups)  # no `brew cleanup` of anything else


def test_a_package_that_is_not_installed_is_refused_before_anything_runs():
    brew = Brew(info(wget="1.24.4"), info(wget="1.24.4"))
    r = mac_jobs.brew_upgrade(mac_job("brew_upgrade", ["wget", "left-pad"]), brew=brew)
    assert r.status == "failed" and "left-pad" in r.summary and brew.real_upgrades() == []


def test_a_package_that_is_not_outdated_is_left_alone():
    brew = Brew(info(wget="1.24.4", jq="1.7"), info(wget="1.24.5", jq="1.7"))
    r = mac_jobs.brew_upgrade(mac_job("brew_upgrade", ["wget", "jq"]), brew=brew)
    assert r.status == "succeeded" and "Not outdated, left alone: jq" in r.summary
    assert [c[0] for c in brew.real_upgrades()] == [["upgrade", "--formula", "wget"]]


def test_when_nothing_is_outdated_it_says_so():
    brew = Brew(info(jq="1.7"), info(jq="1.7"), outdated="{}")
    r = mac_jobs.brew_upgrade(mac_job("brew_upgrade", ["jq"]), brew=brew)
    assert r.status == "succeeded" and "Nothing to do" in r.summary and brew.real_upgrades() == []


def test_an_unreadable_plan_or_a_huge_plan_is_refused():
    brew = Brew(info(wget="1.24.4"), info(wget="1.24.5"))
    brew.__class__ = type("B", (Brew,), {"__call__": lambda self, a, t=0, e=None: (0, "no arrows here") if a[:2] == ["upgrade", "--dry-run"] else Brew.__call__(self, a, t, e)})
    r = mac_jobs.brew_upgrade(mac_job("brew_upgrade", ["wget"]), brew=brew)
    assert r.status == "failed" and "could not read Homebrew's plan" in r.summary and brew.real_upgrades() == []

    big = "\n".join(f"p{i} 1 -> 2" for i in range(51))
    brew2 = Brew(info(wget="1.24.4"), info(wget="1.24.5"))
    brew2.__class__ = type("B2", (Brew,), {"__call__": lambda self, a, t=0, e=None: (0, big) if a[:2] == ["upgrade", "--dry-run"] else Brew.__call__(self, a, t, e)})
    r = mac_jobs.brew_upgrade(mac_job("brew_upgrade", ["wget"]), brew=brew2)
    assert r.status == "failed" and "51 packages" in r.summary and brew2.real_upgrades() == []


def test_a_cask_that_needs_a_password_fails_with_a_clear_reason_and_no_retry():
    brew = Brew(info(iterm2="3.5.0"), info(iterm2="3.5.0"), upgrade_code=1, upgrade_out="sudo: a password is required\n")
    r = mac_jobs.brew_upgrade(mac_job("brew_upgrade", ["iterm2"]), brew=brew)
    assert r.status == "failed" and "administrator password" in r.summary and r.retryable is False


def test_a_network_failure_is_retryable_when_nothing_changed():
    brew = Brew(info(wget="1.24.4"), info(wget="1.24.4"), upgrade_code=1, upgrade_out="curl: (6) Could not resolve host\n")
    r = mac_jobs.brew_upgrade(mac_job("brew_upgrade", ["wget"]), brew=brew)
    assert r.status == "failed" and r.retryable is True


def test_homebrew_missing_is_a_failure_not_a_crash(monkeypatch):
    monkeypatch.setattr(brewctl, "command", lambda *a, **k: None)
    r = mac_jobs.brew_upgrade(mac_job("brew_upgrade", ["wget"]))
    assert r.status == "failed" and "Nothing was changed" in r.summary


def test_the_wrong_kind_is_never_run_as_a_brew_job():
    assert mac_jobs.execute(mac_job("run_script", ["x"])).status == "failed"
    assert mac_jobs.execute(mac_job("upgrade_packages", ["x"])).status == "failed"


# ---------------------------------------------------------------- Software Update

LISTING = """Software Update Tool

Finding available software
Software Update found the following new or updated software:
* Label: macOS Sequoia 15.2-24C101
\tTitle: macOS Sequoia 15.2, Version: 15.2, Size: 3450000KiB, Recommended: YES, Action: restart,
* Label: Safari18.2SequoiaAuto-18.2
\tTitle: Safari, Version: 18.2, Size: 152000KiB, Recommended: YES,
"""
AFTER_SAFARI = """Software Update Tool

Finding available software
Software Update found the following new or updated software:
* Label: macOS Sequoia 15.2-24C101
\tTitle: macOS Sequoia 15.2, Version: 15.2, Size: 3450000KiB, Recommended: YES, Action: restart,
"""
NOTHING = "Software Update Tool\n\nFinding available software\nNo new software available.\n"
SAFARI = "Safari18.2SequoiaAuto-18.2"
MACOS = "macOS Sequoia 15.2-24C101"


class Updates:
    def __init__(self, listings, installs):
        self.listings, self.installs, self.calls = list(listings), installs, []

    def __call__(self, args, timeout=0):
        self.calls.append(list(args))
        if args[1] == "-l":
            return 0, self.listings.pop(0) if len(self.listings) > 1 else self.listings[0]
        code, out = self.installs[args[2]] if not isinstance(self.installs[args[2]], list) else self.installs[args[2]].pop(0)
        return code, out

    def installed(self):
        return [c for c in self.calls if c[1] == "-i"]


def test_a_preview_lists_the_updates_and_warns_about_a_system_update_on_apple_silicon():
    run = Updates([LISTING], {})
    r = mac_jobs.install_apple_updates(mac_job("install_apple_updates", [SAFARI, MACOS], dry_run=True), run=run, machine=lambda: "arm64")
    assert r.status == "succeeded" and "Preview only" in r.summary and "Safari 18.2" in r.summary and "needs a restart" in r.summary
    assert "administrator's password" in r.summary and r.reboot_required is True and run.installed() == []
    r = mac_jobs.install_apple_updates(mac_job("install_apple_updates", [SAFARI], dry_run=True), run=run, machine=lambda: "arm64")
    assert "password" not in r.summary and r.reboot_required is False


def test_a_no_restart_update_installs_one_label_at_a_time_without_restart_flags():
    run = Updates([LISTING, AFTER_SAFARI], {SAFARI: (0, "Done with Safari\n")})
    r = mac_jobs.install_apple_updates(mac_job("install_apple_updates", [SAFARI]), run=run, machine=lambda: "x86_64")
    assert r.status == "succeeded" and r.reboot_required is False and r.packages[0]["after"] == "installed"
    assert run.installed() == [[mac_jobs.SOFTWAREUPDATE, "-i", SAFARI, "--agree-to-license"]]
    assert not any(a in ("-R", "-a", "--restart", "--all") for c in run.calls for a in c)


def test_an_update_that_stages_and_needs_a_restart_says_so():
    run = Updates([LISTING, LISTING], {MACOS: (0, "Downloaded macOS\n")})
    r = mac_jobs.install_apple_updates(mac_job("install_apple_updates", [MACOS]), run=run, machine=lambda: "x86_64")
    assert r.status == "succeeded" and r.reboot_required is True and "restart is needed" in r.summary
    assert r.packages[0]["after"] == "downloaded, restart needed to finish"


def test_a_macos_update_that_wants_a_password_fails_with_the_system_settings_hint():
    run = Updates([LISTING, LISTING], {MACOS: (1, "softwareupdate: authentication required, use --user and --stdin\n")})
    r = mac_jobs.install_apple_updates(mac_job("install_apple_updates", [MACOS]), run=run, machine=lambda: "arm64")
    assert r.status == "failed" and "System Settings" in r.summary and r.reboot_required is False and r.retryable is False


def test_an_older_macos_without_agree_to_license_gets_a_second_try_without_it():
    run = Updates([LISTING, AFTER_SAFARI], {SAFARI: [(64, "softwareupdate: unknown option --agree-to-license\nusage: x\n"), (0, "ok\n")]})
    r = mac_jobs.install_apple_updates(mac_job("install_apple_updates", [SAFARI]), run=run)
    assert r.status == "succeeded"
    assert run.installed() == [[mac_jobs.SOFTWAREUPDATE, "-i", SAFARI, "--agree-to-license"], [mac_jobs.SOFTWAREUPDATE, "-i", SAFARI]]


def test_a_label_that_is_no_longer_listed_is_not_installed():
    run = Updates([NOTHING], {})
    r = mac_jobs.install_apple_updates(mac_job("install_apple_updates", [SAFARI]), run=run)
    assert r.status == "succeeded" and "Nothing to do" in r.summary and run.installed() == []


def test_a_partial_label_never_matches():
    run = Updates([LISTING], {})
    r = mac_jobs.install_apple_updates(mac_job("install_apple_updates", ["Safari"]), run=run)
    assert "Nothing to do" in r.summary and run.installed() == []


def test_a_listing_that_cannot_be_read_changes_nothing_and_may_be_retried():
    run = Updates(["softwareupdate: can't connect to the update server"], {})
    r = mac_jobs.install_apple_updates(mac_job("install_apple_updates", [SAFARI]), run=run)
    assert r.status == "failed" and r.retryable is True and run.installed() == []


# ---------------------------------------------------------------- restart and timer

def test_restart_schedules_a_shutdown_in_ten_minutes_with_a_message():
    seen = []
    ok, _ = mac_jobs.restart(lambda args, timeout=0: seen.append(args) or (0, ""))
    assert ok and seen[0][:3] == ["/sbin/shutdown", "-r", "+10"] and "VRAS" in seen[0][3]
    assert mac_jobs.restart(lambda args, timeout=0: (1, "nope"))[0] is False


def test_the_job_poller_is_a_launchd_daemon_that_runs_jobs_every_five_minutes(tmp_path):
    calls = []
    assert mac_jobs.install_timer(tmp_path, lambda *a: calls.append(a) or True, exe="/usr/local/bin/vras-agent") is True
    text = (tmp_path / "com.vras.agent.jobs.plist").read_text()
    assert "<string>/usr/local/bin/vras-agent</string>" in text and "<string>jobs</string>" in text
    assert "<integer>300</integer>" in text and "com.vras.agent.jobs" in text
    assert calls[0] == ("bootout", "system/com.vras.agent.jobs") and calls[-1][0] == "bootstrap"
    mac_jobs.remove_timer(tmp_path, lambda *a: calls.append(a) or True)
    assert not (tmp_path / "com.vras.agent.jobs.plist").exists() and calls[-1] == ("bootout", "system/com.vras.agent.jobs")


def test_no_timer_without_launchd_folders(tmp_path):
    assert mac_jobs.install_timer(tmp_path / "missing", lambda *a: True) is False


def test_brew_runs_as_the_owner_with_the_extra_environment():
    argv, env = brewctl.command(["upgrade", "wget"], extra_env={"HOMEBREW_NO_INSTALL_CLEANUP": "1"}, brew="/opt/homebrew/bin/brew", euid=0, owner_fn=lambda p: "nadia")
    assert argv[:6] == ["/usr/bin/sudo", "-n", "-u", "nadia", "-H", "/usr/bin/env"] and "HOMEBREW_NO_INSTALL_CLEANUP=1" in argv and env == {}
    assert argv[-2:] == ["upgrade", "wget"]
