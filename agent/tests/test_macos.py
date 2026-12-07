"""The macOS collectors, tested against captured sample output (no Mac needed)."""
from __future__ import annotations

import json
import plistlib
import time
from pathlib import Path

from agent.macos import brewctl
from agent.macos.collectors import apps, brew, hardware, updates
from agent.shared.models import Package, clean
from agent.shared.sysinfo import SystemInfo
from agent.shared.sysinfo import clean as clean_info

# ------------------------------------------------------------------ Homebrew

BREW_INFO = json.dumps({
    "formulae": [
        {"name": "wget", "linked_keg": "1.24.5_1", "installed": [{"version": "1.24.4"}, {"version": "1.24.5_1"}]},
        {"name": "openssl@3", "linked_keg": None, "installed": [{"version": "3.3.1"}]},
        {"name": "not-installed", "installed": []},
        {"name": "head-only", "installed": [{"version": "HEAD-abc123"}]},
    ],
    "casks": [
        {"token": "firefox", "installed": "128.0", "artifacts": [{"app": ["Firefox.app"]}, {"zap": []}]},
        {"token": "slack", "installed": "4.38.1,123456", "artifacts": [{"app": [{"target": "Slack.app"}]}]},
        {"token": "some-font", "installed": "latest", "artifacts": [{"font": ["x.ttf"]}]},
        {"token": "gone", "installed": None, "artifacts": []},
    ],
})  # fmt: skip


def test_brew_formulae_and_casks_are_read():
    packages, apps_found = brew.parse(BREW_INFO)
    got = {(p.name, p.version, p.install_source) for p in packages}
    assert got == {
        ("wget", "1.24.5_1", "brew"),  # the linked keg wins over an older one
        ("openssl@3", "3.3.1", "brew"),
        ("firefox", "128.0", "brew"),
        ("slack", "4.38.1", "brew"),  # the build number after the comma is dropped
    }
    assert apps_found == {"firefox.app", "slack.app"}


def test_brew_output_that_is_not_json_gives_nothing():
    assert brew.parse("Error: nope") == ([], set())
    assert brew.parse("") == ([], set())
    assert brew.parse("[]") == ([], set())


def test_brew_packages_pass_the_agents_own_validation():
    packages, _ = brew.parse(BREW_INFO)
    assert len(clean(packages)) == len(packages)  # 'brew' is an accepted install source


def test_collect_remembers_the_apps_casks_installed(monkeypatch):
    monkeypatch.setattr(brewctl, "run", lambda args, timeout=300: BREW_INFO)
    brew.CASK_APPS.add("stale.app")
    brew.collect()
    assert brew.CASK_APPS == {"firefox.app", "slack.app"}


def test_collect_without_homebrew_is_empty(monkeypatch):
    monkeypatch.setattr(brewctl, "run", lambda args, timeout=300: None)
    assert brew.collect() == []
    assert brew.CASK_APPS == set()


# ------------------------------------------------------------------ running Homebrew as the right account


def test_brew_runs_directly_when_the_agent_is_an_ordinary_user():
    argv, env = brewctl.command(["outdated"], brew="/opt/homebrew/bin/brew", euid=501)
    assert argv == ["/opt/homebrew/bin/brew", "outdated"]
    assert env["HOMEBREW_NO_AUTO_UPDATE"] == "1" and env["HOMEBREW_NO_ANALYTICS"] == "1"


def test_brew_as_root_goes_through_sudo_as_the_owner_without_a_shell():
    argv, env = brewctl.command(["info", "--json=v2", "--installed"], brew="/opt/homebrew/bin/brew", euid=0,
                                owner_fn=lambda path: "nadia")  # fmt: skip
    assert argv[:6] == ["/usr/bin/sudo", "-n", "-u", "nadia", "-H", "/usr/bin/env"]
    assert "HOMEBREW_NO_AUTO_UPDATE=1" in argv and argv[-4:] == ["/opt/homebrew/bin/brew", "info", "--json=v2", "--installed"]
    assert env == {}


def test_brew_owned_by_root_or_unknown_is_never_run():
    assert brewctl.command(["list"], brew="/usr/local/bin/brew", euid=0, owner_fn=lambda p: "root") is None
    assert brewctl.command(["list"], brew="/usr/local/bin/brew", euid=0, owner_fn=lambda p: None) is None


def test_no_homebrew_installed(monkeypatch):
    monkeypatch.setattr(brewctl, "find_brew", lambda paths=brewctl.BREW_PATHS: None)
    assert brewctl.command(["list"]) is None
    assert brewctl.run(["list"]) is None


# ------------------------------------------------------------------ apps


def make_app(root: Path, folder: str, info: dict | None, binary: bool = False) -> None:
    contents = root / folder / "Contents"
    contents.mkdir(parents=True)
    if info is not None:
        with open(contents / "Info.plist", "wb") as f:
            plistlib.dump(info, f, fmt=plistlib.FMT_BINARY if binary else plistlib.FMT_XML)


def test_apps_are_read_from_their_info_plists(tmp_path):
    make_app(tmp_path, "Google Chrome.app", {"CFBundleName": "Google Chrome", "CFBundleIdentifier": "com.google.Chrome",
                                             "CFBundleShortVersionString": "126.0.6478.127"}, binary=True)  # fmt: skip
    make_app(tmp_path, "Zoom.app", {"CFBundleIdentifier": "us.zoom.xos", "CFBundleShortVersionString": "6.1.0",
                                    "CFBundleDisplayName": "zoom.us"})  # fmt: skip
    got = {(p.name, p.version, p.install_source, p.vendor) for p in apps.collect([tmp_path], cask_apps=set())}
    assert got == {("Google Chrome", "126.0.6478.127", "app", "google"), ("zoom.us", "6.1.0", "app", "zoom")}


def test_apple_apps_cask_apps_and_unreadable_apps_are_skipped(tmp_path):
    make_app(tmp_path, "Pages.app", {"CFBundleIdentifier": "com.apple.iWork.Pages", "CFBundleShortVersionString": "14.0"})
    make_app(tmp_path, "Firefox.app", {"CFBundleIdentifier": "org.mozilla.firefox", "CFBundleShortVersionString": "128.0"})
    make_app(tmp_path, "Broken.app", None)  # no Info.plist
    make_app(tmp_path, "NoVersion.app", {"CFBundleIdentifier": "com.x.y", "CFBundleShortVersionString": "beta"})
    make_app(tmp_path, "Keep.app", {"CFBundleIdentifier": "com.keep.me", "CFBundleVersion": "7"})
    got = apps.collect([tmp_path], cask_apps={"firefox.app"})
    assert [(p.name, p.version) for p in got] == [("Keep", "7")]


def test_apps_in_a_plain_subfolder_are_found(tmp_path):
    make_app(tmp_path / "Microsoft Office", "Word.app", {"CFBundleIdentifier": "com.microsoft.Word",
                                                         "CFBundleShortVersionString": "16.89"})  # fmt: skip
    got = apps.collect([tmp_path], cask_apps=set())
    assert [(p.name, p.vendor) for p in got] == [("Word", "microsoft")]


def test_vendor_guess():
    assert apps.vendor_from_bundle_id("com.google.Chrome") == "google"
    assert apps.vendor_from_bundle_id("org.mozilla.firefox") == "mozilla"
    assert apps.vendor_from_bundle_id("firefox") is None
    assert apps.vendor_from_bundle_id(None) is None


def test_the_apps_collector_uses_the_cask_apps_brew_just_found(tmp_path):
    make_app(tmp_path, "Slack.app", {"CFBundleIdentifier": "com.tinyspeck.slackmacgap", "CFBundleShortVersionString": "4.38"})
    brew.CASK_APPS.clear()
    assert len(apps.collect([tmp_path])) == 1
    brew.CASK_APPS.add("slack.app")
    try:
        assert apps.collect([tmp_path]) == []
    finally:
        brew.CASK_APPS.clear()


# ------------------------------------------------------------------ hardware

PROFILER = json.dumps({"SPHardwareDataType": [{
    "_name": "hardware_overview", "chip_type": "Apple M1 Pro", "machine_model": "MacBookPro18,3",
    "machine_name": "MacBook Pro", "number_processors": "proc 10:8:2", "physical_memory": "16 GB",
    "serial_number": "C02XYZ123ABC",
}]})  # fmt: skip
PROFILER_INTEL = json.dumps({"SPHardwareDataType": [{
    "cpu_type": "Quad-Core Intel Core i7", "machine_model": "MacBookPro16,1", "machine_name": "MacBook Pro",
    "number_processors": 4, "physical_memory": "32 GB", "serial_number": "C02INTEL000",
}]})  # fmt: skip


def test_apple_silicon_hardware_is_read():
    got = hardware.parse_hardware(PROFILER)
    assert got == {"manufacturer": "Apple Inc.", "model": "MacBook Pro (MacBookPro18,3)", "serial_number": "C02XYZ123ABC",
                   "cpu_model": "Apple M1 Pro", "cpu_cores": "10", "ram_mb": 16384}  # fmt: skip


def test_intel_hardware_is_read():
    got = hardware.parse_hardware(PROFILER_INTEL)
    assert got["cpu_model"] == "Quad-Core Intel Core i7" and got["cpu_cores"] == 4 and got["ram_mb"] == 32768


def test_hardware_output_that_is_not_understood_gives_nothing():
    assert hardware.parse_hardware("") == {}
    assert hardware.parse_hardware("{}") == {}
    assert hardware.parse_hardware('{"SPHardwareDataType": []}') == {}


def test_memory_sizes():
    assert hardware.parse_memory("8 GB") == 8192
    assert hardware.parse_memory("512 MB") == 512
    assert hardware.parse_memory("1 TB") == 1024 * 1024
    assert hardware.parse_memory("lots") is None


def test_uptime_from_the_boot_time():
    out = "{ sec = 1733000000, usec = 123456 } Sun Dec  1 00:53:20 2024\n"
    assert hardware.parse_boot_seconds(out, 1733003600) == 3600
    assert hardware.parse_boot_seconds(out, 1700000000) == 0  # a clock set back never goes negative
    assert hardware.parse_boot_seconds("nonsense", 1) is None


def test_hardware_mac_addresses_skip_ports_without_one():
    out = ("Hardware Port: Wi-Fi\nDevice: en0\nEthernet Address: a4:83:e7:12:34:56\n\n"
           "Hardware Port: Thunderbolt Bridge\nDevice: bridge0\nEthernet Address: N/A\n\n"
           "Hardware Port: USB 10/100/1000 LAN\nDevice: en5\nEthernet Address: 00:e0:4c:68:00:01\n")  # fmt: skip
    assert hardware.parse_macs(out) == ["a4:83:e7:12:34:56", "00:e0:4c:68:00:01"]


def test_disk_comes_from_the_data_volume():
    class St:
        f_blocks, f_bavail, f_frsize = 250 * 1024**3 // 4096, 100 * 1024**3 // 4096, 4096

    seen = []

    def fake(path):
        seen.append(path)
        return St

    got = hardware.disks(fake)
    assert seen == [hardware.DATA_VOLUME]
    assert got == [{"name": "/", "total_gb": 250.0, "free_gb": 100.0}]


def test_system_details_survive_the_agents_own_cleaning():
    info = SystemInfo(os_name="macOS 15.1", os_build="24B83", **{k: v for k, v in hardware.parse_hardware(PROFILER).items()})
    cleaned = clean_info(info)
    assert cleaned.cpu_cores == 10 and cleaned.ram_mb == 16384 and cleaned.manufacturer == "Apple Inc."


# ------------------------------------------------------------------ updates

SOFTWAREUPDATE = """Software Update Tool

Finding available software
Software Update found the following new or updated software:
* Label: macOS Sequoia 15.2-24C101
\tTitle: macOS Sequoia 15.2, Version: 15.2, Size: 3450000KiB, Recommended: YES, Action: restart,
* Label: Safari18.2SequoiaAuto-18.2
\tTitle: Safari, Version: 18.2, Size: 152000KiB, Recommended: YES,
"""


def test_software_update_list_is_parsed():
    items = updates.parse_softwareupdate(SOFTWAREUPDATE, "15.1")
    assert [(u.name, u.available_version, u.installed_version, u.reboot, u.repo) for u in items] == [
        ("macOS Sequoia 15.2-24C101", "15.2", "15.1", True, "softwareupdate"),
        ("Safari18.2SequoiaAuto-18.2", "18.2", None, False, "softwareupdate"),
    ]
    assert items[0].title == "macOS Sequoia 15.2" and all(u.security is False for u in items)


def test_nothing_waiting_is_an_answer_but_nonsense_is_not():
    assert updates.parse_softwareupdate("Software Update Tool\n\nNo new software available.\n") == []
    assert updates.parse_softwareupdate("") is None
    assert updates.parse_softwareupdate("softwareupdate: can't connect to the update server") is None


def test_brew_outdated_formulae_and_casks():
    out = json.dumps({
        "formulae": [{"name": "wget", "installed_versions": ["1.24.4"], "current_version": "1.24.5"},
                     {"name": "bad"}],
        "casks": [{"name": "slack", "installed_versions": "4.38.1,1", "current_version": "4.39.0,2"}],
    })  # fmt: skip
    items = updates.parse_brew_outdated(out)
    assert [(u.name, u.installed_version, u.available_version, u.repo) for u in items] == [
        ("wget", "1.24.4", "1.24.5", "brew"),
        ("slack", "4.38.1", "4.39.0", "brew"),
    ]
    assert updates.parse_brew_outdated("nope") == [] and updates.parse_brew_outdated("[]") == []


def patch_updates(monkeypatch, tmp_path, su_output=SOFTWAREUPDATE, code=0, brew_json="{}"):
    monkeypatch.setenv("VRAS_CONFIG", str(tmp_path / "agent.json"))
    monkeypatch.setattr(updates, "run_capture", lambda args, timeout=0: (code, su_output))
    monkeypatch.setattr(updates.brewctl, "run", lambda args, timeout=300: brew_json)
    monkeypatch.setattr(updates.system, "product_version", lambda: "15.1")


def test_updates_are_one_list_with_homebrew_added(monkeypatch, tmp_path):
    brew_json = json.dumps({"formulae": [{"name": "wget", "installed_versions": ["1"], "current_version": "2"}]})
    patch_updates(monkeypatch, tmp_path, brew_json=brew_json)
    info = updates.collect()
    assert info.manager == "softwareupdate" and info.security_known is False
    assert {u.repo for u in info.items} == {"softwareupdate", "brew"}
    assert info.to_dict()["security_known"] is False


def test_apple_is_asked_at_most_every_six_hours_unless_forced(monkeypatch, tmp_path):
    patch_updates(monkeypatch, tmp_path)
    assert updates.collect() is not None
    assert updates.collect() is None  # asked a moment ago
    assert updates.collect(force=True) is not None
    (tmp_path / "last_update_check").write_text(str(int(time.time()) - 7 * 3600))
    assert updates.collect() is not None


def test_a_failed_check_is_not_recorded_and_is_not_a_false_all_clear(monkeypatch, tmp_path):
    patch_updates(monkeypatch, tmp_path, su_output="softwareupdate: cannot reach server", code=1)
    assert updates.collect() is None
    assert not (tmp_path / "last_update_check").exists()  # so the next hour tries again


def test_an_empty_list_from_apple_still_carries_homebrew(monkeypatch, tmp_path):
    brew_json = json.dumps({"formulae": [{"name": "wget", "installed_versions": ["1"], "current_version": "2"}]})
    patch_updates(monkeypatch, tmp_path, su_output="No new software available.", brew_json=brew_json)
    info = updates.collect()
    assert [u.name for u in info.items] == ["wget"]


# ------------------------------------------------------------------ the entry point


def test_the_mac_agent_reports_as_macos_and_has_update_now():
    from agent.macos import agent as mac_agent

    assert mac_agent.JOBS is not None and mac_agent.JOBS.restart is not None
    assert Package("x", "1", "app") in clean([Package("x", "1", "app")])
    assert mac_agent.COLLECTORS[0] is brew.collect and mac_agent.COLLECTORS[1] is apps.collect


# ------------------------------------------------------------------ Python packages


def test_python_is_found_without_waking_apples_stub(monkeypatch, tmp_path):
    from agent.macos.collectors import pip as mac_pip

    brew_python = tmp_path / "python3"
    brew_python.write_text("#!/bin/sh\n")
    brew_python.chmod(0o755)
    assert mac_pip.find_python((str(brew_python),), tools_installed=False) == str(brew_python)
    assert mac_pip.find_python((str(tmp_path / "missing"),), tools_installed=False) is None  # no tools: never run the stub


def test_pip_list_output_is_reused_from_linux():
    from agent.macos.collectors import pip as mac_pip

    assert [(p.name, p.install_source) for p in mac_pip.linux_pip.parse('[{"name": "requests", "version": "2.32.0"}]')] == [
        ("requests", "pip")
    ]
