"""The Linux executor: what it asks the package manager to do, and what makes it stop."""
import dataclasses
import sys

import pytest

from agent.linux import jobs as lj
from agent.shared.jobs import JobSpec
from agent.shared.proc import run_capture

SPEC = JobSpec("j1", "upgrade_packages", ("openssl", "curl"), False)
PREVIEW = JobSpec("j2", "upgrade_packages", ("openssl", "curl"), True)

APT_PLAN = """Reading package lists...
Building dependency tree...
The following packages will be upgraded:
  curl libcurl4 openssl
Inst libssl3 [3.0.2-0ubuntu1.12] (3.0.2-0ubuntu1.19 Ubuntu:22.04/jammy-updates [amd64])
Inst openssl [3.0.2-0ubuntu1.12] (3.0.2-0ubuntu1.19 Ubuntu:22.04/jammy-updates [amd64])
Inst curl [7.81.0-1ubuntu1.15] (7.81.0-1ubuntu1.18 Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security [amd64])
Conf openssl (3.0.2-0ubuntu1.19 Ubuntu:22.04/jammy-updates [amd64])
"""
APT_KERNEL = APT_PLAN + "Inst linux-image-5.15.0-100-generic (5.15.0-100.110 Ubuntu:22.04/jammy-updates [amd64])\n"
APT_REMOVE = APT_PLAN + "Remv libold [1.0]\n"


class Fake:
    """A scripted machine: records every command, answers version queries from a table that a real run changes."""

    def __init__(self, plan=APT_PLAN, run_code=0, installed=None, manager="apt", rpm_plan=""):
        self.calls, self.plan, self.run_code, self.manager, self.rpm_plan = [], plan, run_code, manager, rpm_plan
        self.versions = installed if installed is not None else {"openssl": "3.0.2-0ubuntu1.12", "curl": "7.81.0-1ubuntu1.15"}
        self.upgraded = {"openssl": "3.0.2-0ubuntu1.19", "curl": "7.81.0-1ubuntu1.18"}

    def which(self, tool):
        have = {"apt": {"apt-get", "dpkg-query"}, "dnf": {"dnf", "rpm"}, "yum": {"yum", "rpm"}, "none": set()}[self.manager]
        return f"/usr/bin/{tool}" if tool in have else None

    def __call__(self, args, timeout=0, env=None):
        self.calls.append((list(args), env))
        tool = args[0]
        if tool == "dpkg-query":
            v = self.versions.get(args[-1])
            return (0, f"{v}\tii \n") if v else (1, "dpkg-query: no packages found")
        if tool == "rpm":
            v = self.versions.get(args[-1])
            return (0, v + "\n") if v else (1, f"package {args[-1]} is not installed")
        if "-s" in args or "--assumeno" in args:
            return (0 if tool == "apt-get" else 1), (self.plan if tool == "apt-get" else self.rpm_plan)
        if self.run_code in (0, 100):
            self.versions.update({n: self.upgraded[n] for n in args if n in self.upgraded})
        return self.run_code, "Setting up openssl ...\nDone"

    def real_commands(self):
        return [c for c, _ in self.calls if c[0] in ("apt-get", "dnf", "yum") and "-s" not in c and "--assumeno" not in c]


def go(fake, spec=SPEC, reboot=None, tmp=None):
    from pathlib import Path

    return lj.upgrade(spec, run=fake, which=fake.which, reboot_flag=reboot or Path("/nonexistent/reboot-required"))


# ---------------------------------------------------------------- apt


def test_apt_upgrade_is_simulated_first_then_run_with_safe_options():
    fake = Fake()
    r = go(fake)
    assert r.status == "succeeded" and "Upgraded 2 of 2" in r.summary and "1 other package" in r.summary
    assert r.packages == [{"name": "openssl", "before": "3.0.2-0ubuntu1.12", "after": "3.0.2-0ubuntu1.19"},
                          {"name": "curl", "before": "7.81.0-1ubuntu1.15", "after": "7.81.0-1ubuntu1.18"}]  # fmt: skip
    sim, real = [c for c, _ in fake.calls if c[0] == "apt-get"]
    assert "-s" in sim and sim.index("-s") < sim.index("--")
    assert real == ["apt-get", "install", "--only-upgrade", "--no-remove", "-y", "-o", "Dpkg::Options::=--force-confold",
                    "-o", "Dpkg::Options::=--force-confdef", "--", "openssl", "curl"]  # fmt: skip
    env = [e for c, e in fake.calls if c == real][0]
    assert env["DEBIAN_FRONTEND"] == "noninteractive" and env["LC_ALL"] == "C"
    assert r.reboot_required is False


def test_a_restart_flag_is_reported(tmp_path):
    flag = tmp_path / "reboot-required"
    flag.write_text("*** System restart required ***")
    assert go(Fake(), reboot=flag).reboot_required is True


def test_a_plan_that_installs_a_new_kernel_changes_nothing():
    fake = Fake(plan=APT_KERNEL)
    r = go(fake)
    assert r.status == "failed" and "new packages" in r.summary and "linux-image" in r.summary and "Nothing was changed" in r.summary
    assert fake.real_commands() == []


APT_NEW_LIB = APT_PLAN + "Inst libaccountsservice1 (26.27.3-2 kali-rolling [amd64])\n"


def test_a_new_library_that_an_upgrade_needs_is_allowed_and_reported():
    fake = Fake(plan=APT_NEW_LIB)
    r = go(fake)
    assert r.status == "succeeded", r.summary
    assert "new librar" in r.summary and "libaccountsservice1" in r.summary
    assert fake.real_commands() != []
    preview = go(Fake(plan=APT_NEW_LIB), spec=dataclasses.replace(SPEC, dry_run=True))
    assert preview.status == "succeeded" and "plus 1 new library: libaccountsservice1" in preview.summary


def test_a_new_library_does_not_excuse_a_new_kernel_or_a_flood_of_libraries():
    both = Fake(plan=APT_NEW_LIB + "Inst linux-image-6.1.0-1-amd64 (6.1.5-1 kali-rolling [amd64])\n")
    r = go(both)
    assert r.status == "failed" and "linux-image" in r.summary and "libaccountsservice1" not in r.summary
    assert both.real_commands() == []
    flood = Fake(plan=APT_PLAN + "".join(f"Inst libnew{i} (1.0 kali-rolling [amd64])\n" for i in range(16)))
    r = go(flood)
    assert r.status == "failed" and "new packages" in r.summary and flood.real_commands() == []


def test_a_plan_that_removes_anything_changes_nothing():
    fake = Fake(plan=APT_REMOVE)
    r = go(fake)
    assert r.status == "failed" and "remove libold" in r.summary and fake.real_commands() == []


def test_a_package_that_is_not_installed_is_refused_before_any_planning():
    fake = Fake(installed={"openssl": "3.0.2-0ubuntu1.12"})
    r = go(fake)
    assert r.status == "failed" and "not installed" in r.summary and "curl" in r.summary
    assert not any(c[0] == "apt-get" for c, _ in fake.calls)


def test_a_preview_only_plans():
    fake = Fake()
    r = go(fake, PREVIEW)
    assert r.status == "succeeded" and r.summary.startswith("Preview only") and "libssl3" in r.summary
    assert fake.real_commands() == [] and fake.versions["openssl"] == "3.0.2-0ubuntu1.12"
    assert all(p["after"] is None for p in r.packages)


def test_nothing_to_do_is_reported_as_such():
    fake = Fake(plan="Reading package lists...\n0 upgraded, 0 newly installed\n")
    r = go(fake)
    assert r.status == "succeeded" and "Nothing to do" in r.summary and fake.real_commands() == []


def test_a_huge_plan_is_refused():
    plan = "".join(f"Inst lib{i} [1.0] (2.0 x [amd64])\n" for i in range(lj.MAX_UPGRADES + 1))
    fake = Fake(plan=plan)
    r = go(fake)
    assert r.status == "failed" and f"limit is {lj.MAX_UPGRADES}" in r.summary and fake.real_commands() == []


def test_a_failed_run_is_reported_with_what_did_change():
    fake = Fake(run_code=100)
    r = go(fake)
    assert r.status == "failed" and "exited with code 100" in r.summary and r.output


def test_a_timeout_is_reported(monkeypatch):
    fake = Fake()
    orig = fake.__call__

    def timing_out(args, timeout=0, env=None):
        if args[0] == "apt-get" and "-s" not in args:
            return None, "stopped"
        return orig(args, timeout, env)

    r = lj.upgrade(SPEC, run=timing_out, which=fake.which)
    assert r.status == "failed" and "timed out" in r.summary


def test_a_plan_the_package_manager_cannot_make_is_an_error_not_a_guess():
    class Broken(Fake):
        def __call__(self, args, timeout=0, env=None):
            if args[0] == "apt-get":
                return 100, "E: Unable to correct problems, you have held broken packages."
            return super().__call__(args, timeout, env)

    r = go(Broken())
    assert r.status == "failed" and "held broken" in r.summary


def test_a_machine_without_a_package_manager():
    assert go(Fake(manager="none")).status == "failed"


# ---------------------------------------------------------------- dnf


DNF4_UPGRADE = """Dependencies resolved.
Package   Arch   Version    Repository  Size
Upgrading:
 openssl  x86_64 3.0.7-25   baseos      1 M
 curl     x86_64 7.76.1-26  baseos      1 M
Transaction Summary
Upgrade  2 Packages
Operation aborted.
"""
DNF5_UPGRADE = """Transaction Summary:
 Upgrading:         3 packages
 Replacing:         3 packages
"""
DNF_INSTALL = """Transaction Summary
Install  1 Package
Upgrade  2 Packages
"""
DNF_REMOVE = "Transaction Summary\nUpgrade  2 Packages\nRemove  1 Package\n"
RPM_VERSIONS = {"openssl": "3.0.7-24.el9", "curl": "7.76.1-23.el9"}


@pytest.mark.parametrize("text, n", [(DNF4_UPGRADE, 2), (DNF5_UPGRADE, 3), ("Nothing to do.\nComplete!\n", 0)])
def test_dnf_plans_are_counted(text, n):
    assert lj.read_rpm_plan(text) == n


@pytest.mark.parametrize("text, word", [(DNF_INSTALL, "install new packages"), (DNF_REMOVE, "remove packages"),
                                        ("Transaction Summary\nDowngrade  1 Package\n", "downgrade")])  # fmt: skip
def test_dnf_plans_that_do_more_than_upgrade_are_refused(text, word):
    with pytest.raises(lj.Abort, match=word):
        lj.read_rpm_plan(text)


def test_an_unreadable_dnf_plan_is_refused():
    with pytest.raises(lj.Abort, match="could not read"):
        lj.read_rpm_plan("Error: Failed to download metadata for repo 'appstream'")


def test_dnf_upgrade_end_to_end():
    fake = Fake(manager="dnf", installed=dict(RPM_VERSIONS), rpm_plan=DNF4_UPGRADE)
    fake.upgraded = {"openssl": "3.0.7-25.el9", "curl": "7.76.1-26.el9"}
    r = go(fake)
    assert r.status == "succeeded" and "Upgraded 2 of 2" in r.summary and r.reboot_required is None
    assert fake.real_commands() == [["dnf", "upgrade", "-y", "openssl", "curl"]]
    assert ["dnf", "upgrade", "--assumeno", "openssl", "curl"] in [c for c, _ in fake.calls]


def test_dnf_that_would_install_a_kernel_changes_nothing():
    fake = Fake(manager="dnf", installed=dict(RPM_VERSIONS), rpm_plan=DNF_INSTALL)
    r = go(fake)
    assert r.status == "failed" and fake.real_commands() == []


def test_yum_is_used_when_there_is_no_dnf():
    fake = Fake(manager="yum", installed=dict(RPM_VERSIONS), rpm_plan=DNF4_UPGRADE)
    go(fake)
    assert fake.real_commands()[0][0] == "yum"


# ---------------------------------------------------------------- timer and process helper


def test_the_polling_timer_is_written_and_removed(tmp_path):
    calls = []

    def systemctl(*args):
        calls.append(args)
        return True

    assert lj.install_timer(tmp_path, systemctl) is True
    assert "ExecStart=/usr/local/bin/vras-agent jobs" in (tmp_path / lj.SERVICE).read_text()
    assert "OnUnitActiveSec=5min" in (tmp_path / lj.TIMER).read_text()
    assert ("enable", "--now", lj.TIMER) in calls
    lj.remove_timer(tmp_path, systemctl)
    assert not (tmp_path / lj.SERVICE).exists() and not (tmp_path / lj.TIMER).exists()
    assert ("disable", "--now", lj.TIMER) in calls


def test_no_systemd_means_no_timer(tmp_path):
    assert lj.install_timer(tmp_path / "missing", lambda *a: True) is False


def test_run_capture_returns_exit_code_and_both_streams():
    code, out = run_capture([sys.executable, "-c", "import sys; print('out'); print('err', file=sys.stderr); sys.exit(3)"], 30)
    assert code == 3 and "out" in out and "err" in out


def test_run_capture_survives_a_missing_command_and_a_timeout():
    assert run_capture(["definitely-not-a-command-xyz"], 5)[0] is None
    code, out = run_capture([sys.executable, "-c", "import time; time.sleep(30)"], 1)
    assert code is None and "still running after 1 seconds" in out


# ---- 0.8.0: restarts and retries on Linux ----


def test_restart_schedules_a_warned_shutdown_not_an_immediate_one():
    calls = []
    ok, _ = lj.restart(lambda args, timeout=0, env=None: (calls.append(list(args)), (0, ""))[1])
    assert ok and calls[0][:3] == ["shutdown", "-r", "+10"] and "shutdown -c" in calls[0][3]
    assert lj.restart(lambda *a, **k: (1, "Failed to connect to bus"))[0] is False


LOCKED = "E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 99 (unattended-upgr)"


class Busy(Fake):
    """The package manager is busy: planning fails, or (when plan_ok) the real run fails with a lock and changes nothing."""

    def __init__(self, plan_ok=False, **kw):
        super().__init__(**kw)
        self.plan_ok = plan_ok

    def __call__(self, args, timeout=0, env=None):
        if args[0] == "apt-get" and "-s" in args and not self.plan_ok:
            self.calls.append((list(args), env))
            return 100, LOCKED
        if args[0] == "apt-get" and "-s" not in args:
            self.calls.append((list(args), env))
            return 100, LOCKED
        return super().__call__(args, timeout, env)


def test_a_busy_package_manager_while_planning_is_a_retryable_failure():
    r = go(Busy())
    assert r.status == "failed" and r.retryable is True and "Nothing was changed" in r.summary


def test_a_busy_package_manager_during_the_run_is_retryable_only_if_nothing_changed():
    r = go(Busy(plan_ok=True))
    assert r.status == "failed" and r.retryable is True


def test_a_refusal_is_never_retryable():
    for fake in (Fake(plan=APT_KERNEL), Fake(plan=APT_REMOVE), Fake(installed={"openssl": "1"})):
        r = go(fake)
        assert r.status == "failed" and r.retryable is False


def test_a_real_error_is_not_retryable():
    fake = Fake(run_code=1)
    r = go(fake)
    assert r.status == "failed" and r.retryable is False


WOULD_REMOVE = """Reading package lists...
The following packages will be REMOVED:
  pyqt6-dev-tools python3-pyqt6 python3-pyqt6.sip
The following NEW packages will be installed:
  freerdp3-x11 layer-shell-qt libfalcosecurity0.23
The following packages will be upgraded:
  wireshark wireshark-common
E: Packages need to be removed but remove is disabled.
"""


def test_a_plan_that_needs_removals_is_explained_in_one_sentence_and_changes_nothing():
    class Refuses(Fake):
        def __call__(self, args, timeout=0, env=None):
            if args[0] == "apt-get" and "-s" in args:
                self.calls.append((list(args), env))
                return 100, WOULD_REMOVE
            return super().__call__(args, timeout, env)

    fake = Refuses()
    r = go(fake)
    assert r.status == "failed" and r.retryable is False and fake.real_commands() == []
    assert "would also remove 3 package(s) (pyqt6-dev-tools, python3-pyqt6, python3-pyqt6.sip)" in r.summary
    assert "install 3 new one(s) (freerdp3-x11, layer-shell-qt, libfalcosecurity0.23)" in r.summary
    assert "Nothing" not in r.summary.split("(")[0] and "changed nothing" in r.summary


@pytest.mark.skipif(sys.platform == "win32", reason="relies on POSIX process groups; the Windows path uses taskkill and is not timed here")
def test_a_timeout_does_not_wait_for_a_child_that_keeps_the_output_open(monkeypatch):
    """The command's own child (an installer) used to keep the output pipe open for as long as it lived, so the agent
    seemed to run far past its limit (found on Windows: 77 minutes for a 30-minute limit)."""
    import time

    from agent.shared import proc as proc_module

    monkeypatch.setattr(proc_module, "PIPE_GRACE_SECONDS", 1)
    code_text = (
        "import subprocess, sys, time\n"
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"  # inherits our output pipe
        "print('started', flush=True)\n"
        "time.sleep(60)\n"
    )
    t0 = time.monotonic()
    code, out = run_capture([sys.executable, "-c", code_text], 2)
    assert code is None and "stopped: still running after 2 seconds" in out and "started" in out
    assert time.monotonic() - t0 < 20


def test_a_libc_upgrade_without_the_restart_marker_gets_a_plain_recommendation():
    plan = APT_PLAN + "Inst libc6 [2.43-4] (2.43-8 Kali:kali-rolling [amd64])\nInst libsystemd0 [261.2-1] (262.2-1 Kali:kali-rolling [amd64])\n"
    fake = Fake(plan=plan)
    r = go(fake)
    assert r.status == "succeeded" and r.reboot_required is False  # the system itself did not ask
    assert "A restart is still advisable: libc6, libssl3, libsystemd0 were upgraded" in r.summary
    # an ordinary upgrade gets no such sentence, and neither does a run where the system already asks for a restart
    plain = "".join(line + "\n" for line in APT_PLAN.splitlines() if "libssl3" not in line)
    assert "advisable" not in go(Fake(plan=plain)).summary


def test_the_recommendation_is_left_out_when_the_system_already_asks_for_a_restart(tmp_path):
    flag = tmp_path / "reboot-required"
    flag.write_text("")
    plan = APT_PLAN + "Inst libc6 [2.43-4] (2.43-8 Kali:kali-rolling [amd64])\n"
    r = go(Fake(plan=plan), reboot=flag)
    assert r.reboot_required is True and "advisable" not in r.summary


def test_restart_advice_only_names_packages_every_program_uses():
    assert lj.restart_advice(["curl", "openssl"]) == ""
    assert "dbus" in lj.restart_advice(["dbus", "curl"]) and "curl" not in lj.restart_advice(["dbus", "curl"])
