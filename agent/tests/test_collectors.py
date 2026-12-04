import json

from agent.linux.collectors import dpkg, pip, rpm
from agent.linux.collectors import system as linux_system
from agent.shared.models import Package
from agent.windows.collectors import registry
from agent.windows.collectors import system as windows_system


def test_dpkg_parse_skips_removed_packages():
    out = (
        "openssl\t3.0.2-0ubuntu1.12\tinstall ok installed\topenssl\n"
        "oldpkg\t1.0\tdeinstall ok config-files\toldpkg\n"
        "garbage line without tabs\n"
    )
    assert dpkg.parse(out) == [Package("openssl", "3.0.2-0ubuntu1.12", "dpkg")]


def test_dpkg_parse_records_source_package_only_when_it_differs():
    out = (
        "libssl3t64\t3.0.13-0ubuntu3.4\tinstall ok installed\topenssl\n"
        "openssl\t3.0.13-0ubuntu3.4\tinstall ok installed\topenssl\n"
    )
    assert dpkg.parse(out) == [
        Package("libssl3t64", "3.0.13-0ubuntu3.4", "dpkg", None, "openssl"),
        Package("openssl", "3.0.13-0ubuntu3.4", "dpkg", None, None),
    ]


def test_dpkg_parse_records_the_source_version_only_when_it_differs():
    out = (
        "python3-samba\t2:1.4.15+samba4.25.1+dfsg-1\tinstall ok installed\tsamba\t2:4.25.1+dfsg-1\n"
        "samba\t2:4.25.1+dfsg-1\tinstall ok installed\tsamba\t2:4.25.1+dfsg-1\n"
        "openssl\t3.0.2-0ubuntu1.12\tinstall ok installed\topenssl\t3.0.2-0ubuntu1.12\n"
    )
    assert dpkg.parse(out) == [
        Package("python3-samba", "2:1.4.15+samba4.25.1+dfsg-1", "dpkg", None, "samba", "2:4.25.1+dfsg-1"),
        Package("samba", "2:4.25.1+dfsg-1", "dpkg", None, None, None),
        Package("openssl", "3.0.2-0ubuntu1.12", "dpkg", None, None, None),
    ]


def test_dpkg_parse_still_reads_the_older_four_column_format():
    out = "libssl3t64\t3.0.13-0ubuntu3.4\tinstall ok installed\topenssl\n"
    assert dpkg.parse(out) == [Package("libssl3t64", "3.0.13-0ubuntu3.4", "dpkg", None, "openssl")]


def test_the_source_version_is_sent_to_the_server_when_present():
    p = Package("python3-samba", "2:1.4.15+samba4.25.1", "dpkg", None, "samba", "2:4.25.1")
    assert p.to_dict()["source_version"] == "2:4.25.1"
    assert "source_version" not in Package("samba", "1", "dpkg").to_dict()


def test_rpm_parse_handles_vendor_and_gpg_keys():
    out = (
        "openssl\t3.0.7-24.el9\tRed Hat, Inc.\topenssl-3.0.7-24.el9.src.rpm\n"
        "gpg-pubkey\t5a6340b3-6229229e\t(none)\t(none)\n"
        "bash\t5.1.8-6.el9\t(none)\tbash-5.1.8-6.el9.src.rpm\n"
    )
    pkgs = rpm.parse(out)
    assert pkgs == [
        Package("openssl", "3.0.7-24.el9", "rpm", "Red Hat, Inc."),
        Package("bash", "5.1.8-6.el9", "rpm", None),
    ]


def test_rpm_source_name_extraction():
    assert rpm.source_name("openssl-3.0.7-24.el9.src.rpm") == "openssl"
    # dashes inside the source name must survive (only version and release are stripped)
    assert rpm.source_name("python-dateutil-2.8.1-6.el9.src.rpm") == "python-dateutil"
    assert rpm.source_name("(none)") is None
    assert rpm.source_name("") is None
    assert rpm.source_name("weird-name") is None


def test_rpm_parse_records_differing_source_package():
    out = "openssl-libs\t3.0.7-24.el9\tRed Hat, Inc.\topenssl-3.0.7-24.el9.src.rpm\n"
    assert rpm.parse(out) == [
        Package("openssl-libs", "3.0.7-24.el9", "rpm", "Red Hat, Inc.", "openssl")
    ]


def test_pip_parse():
    out = json.dumps([{"name": "requests", "version": "2.31.0"}, {"name": "bad"}])
    assert pip.parse(out) == [Package("requests", "2.31.0", "pip")]


def test_pip_parse_survives_garbage():
    assert pip.parse("not json") == []
    assert pip.parse('{"not": "a list"}') == []


def test_collectors_return_empty_when_tool_missing(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda _: None)
    assert dpkg.collect() == []
    assert rpm.collect() == []
    assert pip.collect() == []


def test_collectors_return_empty_when_command_fails(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda _: "/usr/bin/fake")
    monkeypatch.setattr(dpkg, "run_command", lambda *a, **k: None)
    assert dpkg.collect() == []


def test_linux_kernel_collector():
    pkgs = linux_system.collect()
    assert len(pkgs) == 1 and pkgs[0].name == "linux_kernel" and pkgs[0].install_source == "manual"


def test_windows_registry_parse_filters_noise():
    entries = [
        {"DisplayName": "7-Zip 23.01", "DisplayVersion": "23.01", "Publisher": "Igor Pavlov"},
        {"DisplayName": "Hidden Component", "DisplayVersion": "1.0", "SystemComponent": 1},
        {"DisplayName": "KB5031356", "DisplayVersion": "1.0", "ParentKeyName": "OperatingSystem"},
        {"DisplayName": "Security Update for X", "DisplayVersion": "1", "ReleaseType": "Security Update"},
        {"DisplayName": "No Version App"},
        {"DisplayVersion": "9.9"},  # no name
    ]
    assert registry.parse_entries(entries) == [
        Package("7-Zip 23.01", "23.01", "registry", "Igor Pavlov")
    ]


def test_windows_registry_collect_is_safe_off_windows():
    # winreg doesn't exist on Linux: collect() must return [] rather than crash
    assert isinstance(registry.collect(), list)


def test_windows_os_collector():
    pkgs = windows_system.collect()
    assert pkgs and pkgs[0].name == "microsoft-windows"
