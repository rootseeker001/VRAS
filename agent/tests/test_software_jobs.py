"""Installing and removing catalog software (item 17): what each platform asks for, and what makes it stop."""
from pathlib import Path

import pytest

from agent.linux import jobs as lj
from agent.shared.jobs import NAME_RULES, JobSpec, Refused
from agent.windows import jobs as wj

INSTALL = JobSpec("j1", "install_software", ("firefox",), False)
REMOVE = JobSpec("j2", "remove_software", ("firefox",), False)


# ---------------------------------------------------------------- Linux scripted machine

APT_NEW = """Reading package lists...
Inst libgtk-3-0 (3.24.33 Ubuntu:22.04/jammy [amd64])
Inst firefox (120.0 Ubuntu:22.04/jammy-updates [amd64])
Conf firefox (120.0 Ubuntu:22.04/jammy-updates [amd64])
"""
APT_REMOVE = "Remv firefox [120.0]\n"
APT_REMOVE_MORE = "Remv firefox [120.0]\nRemv firefox-locale-en [120.0]\n"
APT_REMOVE_WITH_UPGRADE = "Remv firefox [120.0]\nInst libx [1.0] (1.1 Ubuntu:22.04/jammy [amd64])\n"
APT_REMOVE_CASCADE = "Remv firefox:amd64 [120.0]\nRemv some-app [2]\n"

DNF_INSTALL = """Dependencies resolved.
Transaction Summary
================================================
Install  3 Packages
Upgrade  1 Package
"""
DNF_REMOVE = "Transaction Summary\n====\nRemove  1 Package\n"
DNF_REMOVE_DEPENDENT = "Removing dependent packages:\n some-app\nTransaction Summary\nRemove  2 Packages\n"
DNF_NOTHING = "Nothing to do.\n"
DNF_NO_MATCH = "No match for argument: firefoxx\nError: Unable to find a match: firefoxx\n"


class Box:
    """A scripted Linux machine. The simulation answers with `plan`; a real run changes what is installed."""

    def __init__(self, manager="apt", plan="", installed=None, run_code=0, sim_code=0, effect=True, flag=None):
        self.manager, self.plan, self.run_code, self.sim_code, self.effect = manager, plan, run_code, sim_code, effect
        self.versions = dict(installed or {})
        self.calls = []

    def which(self, tool):
        have = {"apt": {"apt-get", "dpkg-query"}, "dnf": {"dnf", "rpm"}}[self.manager]
        return f"/usr/bin/{tool}" if tool in have else None

    def __call__(self, args, timeout=0, env=None):
        self.calls.append(list(args))
        tool = args[0]
        if tool == "dpkg-query":
            v = self.versions.get(args[-1])
            return (0, f"{v}\tii \n") if v else (1, "no packages found")
        if tool == "rpm":
            v = self.versions.get(args[-1])
            return (0, v + "\n") if v else (1, "not installed")
        if "-s" in args or "--assumeno" in args:
            return self.sim_code, self.plan
        # a real run
        if self.effect and self.run_code == 0:
            names = args[args.index("--") + 1 :] if "--" in args else [a for a in args[2:] if not a.startswith("-")]
            if "remove" in args:
                for n in names:
                    self.versions.pop(n, None)
            else:
                for n in names:
                    self.versions[n] = "120.0"
        return self.run_code, "done"

    def real(self):
        return [c for c in self.calls if c[0] in ("apt-get", "dnf", "yum") and "-s" not in c and "--assumeno" not in c]


def go(box, spec, flag=None):
    return lj.execute(spec, run=box, which=box.which, reboot_flag=flag or Path("/nonexistent/reboot-required"))


def test_apt_install_is_simulated_then_run_without_upgrading_or_removing():
    box = Box(plan=APT_NEW)
    r = go(box, INSTALL)
    assert r.status == "succeeded" and "Installed 1 of 1" in r.summary
    assert r.packages == [{"name": "firefox", "before": None, "after": "120.0"}]
    sim = [c for c in box.calls if c[0] == "apt-get" and "-s" in c][0]
    assert sim == ["apt-get", "-s", "install", "--no-remove", "--no-upgrade", "-y", "--", "firefox"]
    assert box.real() == [["apt-get", "install", "--no-remove", "--no-upgrade", "-y", "-o", "Dpkg::Options::=--force-confold",
                           "-o", "Dpkg::Options::=--force-confdef", "--", "firefox"]]  # fmt: skip


def test_an_installed_program_is_left_alone_not_upgraded():
    box = Box(plan=APT_NEW, installed={"firefox": "119.0"})
    r = go(box, INSTALL)
    assert r.status == "succeeded" and "Nothing to do" in r.summary and "already installed" in r.summary
    assert box.real() == [] and not [c for c in box.calls if "-s" in c]


def test_install_that_would_remove_something_changes_nothing():
    r = go(Box(plan=APT_NEW + "Remv old-thing [1]\n"), INSTALL)
    assert r.status == "failed" and "would remove old-thing" in r.summary and "Nothing was changed" in r.summary


def test_install_with_too_many_packages_is_refused():
    plan = "".join(f"Inst lib{i} (1.0 Ubuntu [amd64])\n" for i in range(lj.MAX_INSTALL_PACKAGES + 1))
    box = Box(plan=plan)
    r = go(box, INSTALL)
    assert r.status == "failed" and "limit" in r.summary and box.real() == []


def test_a_package_the_repositories_do_not_have_is_named():
    box = Box(plan="E: Unable to locate package firefoxx", sim_code=100)
    r = go(box, JobSpec("j", "install_software", ("firefoxx",), False))
    assert r.status == "failed" and "firefoxx is not available" in r.summary and box.real() == []


def test_a_preview_reports_the_plan_and_changes_nothing():
    box = Box(plan=APT_NEW)
    r = go(box, JobSpec("j", "install_software", ("firefox",), True))
    assert r.status == "succeeded" and "Preview only" in r.summary and "2 package(s)" in r.summary
    assert box.real() == []


def test_apt_remove_takes_only_the_named_package_and_never_purges():
    box = Box(plan=APT_REMOVE, installed={"firefox": "120.0"})
    r = go(box, REMOVE)
    assert r.status == "succeeded" and "Removed 1 of 1" in r.summary
    assert r.packages == [{"name": "firefox", "before": "120.0", "after": None}]
    assert box.real() == [["apt-get", "remove", "-y", "--", "firefox"]]
    assert not any("purge" in " ".join(c) or "autoremove" in " ".join(c) for c in box.calls)


@pytest.mark.parametrize("plan", [APT_REMOVE_MORE, APT_REMOVE_CASCADE, APT_REMOVE_WITH_UPGRADE])
def test_apt_remove_stops_when_anything_else_would_go(plan):
    box = Box(plan=plan, installed={"firefox": "120.0"})
    r = go(box, REMOVE)
    assert r.status == "failed" and "Nothing was changed" in r.summary and box.real() == []


def test_removing_something_not_installed_is_nothing_to_do():
    box = Box(plan=APT_REMOVE)
    r = go(box, REMOVE)
    assert r.status == "succeeded" and "not installed" in r.summary and box.real() == []


def test_a_real_failure_is_reported_with_before_and_after():
    box = Box(plan=APT_NEW, run_code=100, effect=False)
    r = go(box, INSTALL)
    assert r.status == "failed" and "exited with code 100" in r.summary and r.retryable is False
    assert r.packages == [{"name": "firefox", "before": None, "after": None}]


def test_a_busy_package_manager_is_retryable_when_nothing_happened(monkeypatch):
    class Busy(Box):
        def __call__(self, args, timeout=0, env=None):
            if args[0] == "apt-get" and "-s" not in args:
                self.calls.append(list(args))
                return 100, "E: Could not get lock /var/lib/dpkg/lock-frontend"
            return super().__call__(args, timeout, env)

    r = go(Busy(plan=APT_NEW), INSTALL)
    assert r.status == "failed" and r.retryable is True


def test_a_restart_flag_is_reported_for_a_software_job(tmp_path):
    flag = tmp_path / "reboot-required"
    flag.write_text("x")
    assert go(Box(plan=APT_NEW), INSTALL, flag).reboot_required is True


def test_dnf_install_counts_new_and_upgraded_packages_and_runs_dnf_install():
    box = Box(manager="dnf", plan=DNF_INSTALL)
    r = go(box, INSTALL)
    assert r.status == "succeeded"
    assert box.real() == [["dnf", "install", "-y", "firefox"]]
    assert [c for c in box.calls if "--assumeno" in c] == [["dnf", "install", "--assumeno", "firefox"]]


def test_dnf_install_refuses_removals_downgrades_and_unknown_packages():
    r = go(Box(manager="dnf", plan="Install 1 Package\nRemove  1 Package\n"), INSTALL)
    assert r.status == "failed" and "remove packages" in r.summary
    r = go(Box(manager="dnf", plan="Install 1 Package\nDowngrade 1 Package\n"), INSTALL)
    assert r.status == "failed" and "downgrade" in r.summary
    box = Box(manager="dnf", plan=DNF_NO_MATCH, sim_code=1)
    r = go(box, INSTALL)
    assert r.status == "failed" and "not available" in r.summary and box.real() == []
    r = go(Box(manager="dnf", plan="garbage"), INSTALL)
    assert r.status == "failed" and "could not read" in r.summary


def test_dnf_remove_keeps_unused_dependencies_and_refuses_dependents():
    box = Box(manager="dnf", plan=DNF_REMOVE, installed={"firefox": "120.0"})
    r = go(box, REMOVE)
    assert r.status == "succeeded"
    assert box.real() == [["dnf", "remove", "-y", "--setopt=clean_requirements_on_remove=False", "firefox"]]
    box = Box(manager="dnf", plan=DNF_REMOVE_DEPENDENT, installed={"firefox": "120.0"})
    r = go(box, REMOVE)
    assert r.status == "failed" and "depend" in r.summary and box.real() == []


def test_an_upgrade_job_still_goes_to_the_upgrade_path_and_software_kinds_refuse_upgrade():
    r = lj.upgrade(INSTALL, run=Box(), which=Box().which)
    assert r.status == "failed" and "cannot run" in r.summary


# ---------------------------------------------------------------- the shape check

def test_the_agent_accepts_the_new_kinds_only_with_plain_names():
    assert NAME_RULES["install_software"].match("Mozilla.Firefox") and NAME_RULES["remove_software"].match("firefox-esr")
    for bad in ("--force", "a b", "x;y", "-y", "../x"):
        assert not NAME_RULES["install_software"].match(bad)


def test_verify_knows_the_new_kinds_and_still_refuses_others():
    from agent.tests.test_jobs import check, make

    for kind in ("install_software", "remove_software"):
        spec = check(make(kind=kind, params={"packages": ["firefox"], "dry_run": False}))
        assert spec.kind == kind and spec.packages == ("firefox",)
    with pytest.raises(Refused):
        check(make(kind="delete_everything", params={"packages": ["firefox"], "dry_run": False}))
    with pytest.raises(Refused):  # a name that is not plain is refused for the new kinds too
        check(make(kind="install_software", params={"packages": ["--force"], "dry_run": False}))


# ---------------------------------------------------------------- Windows

LISTED = "Name            Id               Version  Source\n-------------------------------------------------\nMozilla Firefox Mozilla.Firefox  {v}      winget\n"
NOT_LISTED = "No installed package found matching input criteria.\n"
WI = JobSpec("w1", "install_software", ("Mozilla.Firefox",), False)
WR = JobSpec("w2", "remove_software", ("Mozilla.Firefox",), False)


class Win:
    def __init__(self, installed=None, code=0, effect=True, show_code=0):
        self.version, self.code, self.effect, self.show_code, self.calls = installed, code, effect, show_code, []

    def __call__(self, args, timeout=0, env=None):
        self.calls.append(list(args))
        verb = args[1]
        if verb == "list":
            return (0, LISTED.format(v=self.version)) if self.version else (1, NOT_LISTED)
        if verb == "show":
            return self.show_code, "Found Mozilla Firefox [Mozilla.Firefox]\nVersion: 121.0"
        if verb == "install":
            if self.effect:
                self.version = "121.0"
            return self.code, "Successfully installed"
        if verb == "uninstall":
            if self.effect:
                self.version = None
            return self.code, "Successfully uninstalled"
        raise AssertionError(args)

    def real(self):
        return [c for c in self.calls if c[1] in ("install", "uninstall")]


def wgo(box, spec):
    return wj.winget_software(spec, run=box, find=lambda: "winget.exe")


def test_winget_install_builds_the_exact_command_and_checks_afterwards():
    box = Win()
    r = wgo(box, WI)
    assert r.status == "succeeded" and "Installed 1 of 1" in r.summary
    assert box.real() == [["winget.exe", "install", "--id", "Mozilla.Firefox", "--exact", "--source", "winget", "--silent",
                           "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity"]]  # fmt: skip
    assert r.packages == [{"name": "Mozilla.Firefox", "before": None, "after": "121.0"}]


def test_winget_uninstall_builds_the_exact_command():
    box = Win(installed="120.0")
    r = wgo(box, WR)
    assert r.status == "succeeded" and "Removed 1 of 1" in r.summary
    assert box.real() == [["winget.exe", "uninstall", "--id", "Mozilla.Firefox", "--exact", "--silent",
                           "--accept-source-agreements", "--disable-interactivity"]]  # fmt: skip


def test_winget_leaves_alone_what_is_already_in_the_wanted_state():
    box = Win(installed="120.0")
    assert "already installed" in wgo(box, WI).summary and box.real() == []
    box = Win()
    assert "not installed" in wgo(box, WR).summary and box.real() == []


def test_winget_preview_changes_nothing_and_checks_that_winget_knows_the_app():
    box = Win()
    r = wgo(box, JobSpec("w", "install_software", ("Mozilla.Firefox",), True))
    assert r.status == "succeeded" and "Preview only" in r.summary and box.real() == []
    assert any(c[1] == "show" for c in box.calls)
    r = wgo(Win(show_code=1), JobSpec("w", "install_software", ("Mozilla.Firefox",), True))
    assert r.status == "failed" and "does not know" in r.summary
    r = wgo(Win(installed="120.0"), JobSpec("w", "remove_software", ("Mozilla.Firefox",), True))
    assert r.status == "succeeded" and "would remove" in r.summary


def test_winget_result_is_judged_by_what_is_installed_not_the_exit_code():
    assert wgo(Win(code=1), WI).status == "succeeded"  # exit 1 but the app is there
    r = wgo(Win(code=1, effect=False), WI)
    assert r.status == "failed" and "did not work for: Mozilla.Firefox" in r.summary and "exit 0x1" in r.output


def test_winget_restart_codes_are_reported_as_a_needed_restart():
    r = wgo(Win(code=0x8A150109), WI)
    assert r.status == "succeeded" and r.reboot_required is True and "restart is needed" in r.summary


def test_winget_busy_or_offline_is_retryable_only_when_nothing_changed():
    class Offline(Win):
        def __call__(self, args, timeout=0, env=None):
            if args[1] == "install":
                self.calls.append(list(args))
                return 1, "The source could not be reached: could not resolve host"
            return super().__call__(args, timeout, env)

    assert wgo(Offline(), WI).retryable is True


def test_windows_refuses_odd_names_and_a_missing_winget():
    bad = JobSpec("w", "install_software", ("--source=evil",), False)
    box = Win()
    assert wgo(box, bad).status == "failed" and box.calls == []
    r = wj.winget_software(WI, run=Win(), find=lambda: None)
    assert r.status == "failed" and "winget was not found" in r.summary


def test_the_windows_executor_routes_the_software_kinds(monkeypatch):
    seen = []
    monkeypatch.setattr(wj, "winget_software", lambda spec, **kw: seen.append(spec.kind) or wj.JobResult("succeeded", "ok"))
    wj.execute(WI)
    wj.execute(WR)
    assert seen == ["install_software", "remove_software"]
