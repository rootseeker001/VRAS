"""System and hardware details: what the collectors read, how it is cleaned, and that it can never block an upload."""
import json
from datetime import datetime, timezone
from types import SimpleNamespace

import httpx

from agent.linux.collectors import hardware as linux_hw
from agent.shared import client, config, runner
from agent.shared.models import Package
from agent.shared.sysinfo import SystemInfo, clean, normalize_mac
from agent.windows.collectors import hardware as win_hw

CFG = config.AgentConfig(server_url="https://vras.example.com/api/v1", agent_id="a1", agent_token="tok")
PKGS = [Package("openssl", "3.0.2", "dpkg")]


def write(root, rel, text):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


# ---------- SystemInfo / clean ----------

def test_to_dict_only_has_what_was_read():
    assert SystemInfo().to_dict() == {}
    d = SystemInfo(model="Latitude", cpu_cores=8, reboot_required=False, disks=[], mac_addresses=[]).to_dict()
    assert d == {"model": "Latitude", "cpu_cores": 8, "reboot_required": False}  # False is a real answer, kept


def test_placeholder_firmware_text_is_dropped():
    info = clean(SystemInfo(manufacturer="To Be Filled By O.E.M.", model="System Product Name", serial_number="Default string"))
    assert info.to_dict() == {}
    ok = clean(SystemInfo(manufacturer=" Dell Inc. ", model="Latitude 7420", serial_number="ABC123"))
    assert (ok.manufacturer, ok.model, ok.serial_number) == ("Dell Inc.", "Latitude 7420", "ABC123")


def test_mac_addresses_are_normalised_and_junk_removed():
    assert normalize_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    assert normalize_mac("aabbccddeeff") == "aa:bb:cc:dd:ee:ff"
    assert normalize_mac("00:00:00:00:00:00") is None
    assert normalize_mac("not a mac") is None
    info = clean(SystemInfo(mac_addresses=["AA:BB:CC:DD:EE:FF", "aa:bb:cc:dd:ee:ff", "00:00:00:00:00:00", "zz"]))
    assert info.mac_addresses == ["aa:bb:cc:dd:ee:ff"]


def test_bad_numbers_and_disks_are_dropped_not_sent():
    info = clean(SystemInfo(
        cpu_cores=0, ram_mb=-5, uptime_seconds=-1, reboot_required="yes",  # type: ignore[arg-type]
        disks=[{"name": "/", "total_gb": 100, "free_gb": 150}, {"name": "/ok", "total_gb": 100.456, "free_gb": 40},
               {"name": "/bad"}, {"name": "", "total_gb": 1, "free_gb": 1}],
    ))
    assert info.cpu_cores is None and info.ram_mb is None and info.uptime_seconds is None
    assert info.reboot_required is None
    assert info.disks == [{"name": "/ok", "total_gb": 100.46, "free_gb": 40.0}]


def test_text_is_bounded_and_printable():
    info = clean(SystemInfo(os_name="Ubuntu\x00 22.04" + "x" * 500, cpu_model="Intel   Core\n i7"))
    assert len(info.os_name) <= 120 and "\x00" not in info.os_name
    assert info.cpu_model == "Intel Core i7"


# ---------- Linux ----------

def test_linux_dmi(tmp_path):
    base = "class/dmi/id/"
    write(tmp_path, base + "sys_vendor", "Dell Inc.\n")
    write(tmp_path, base + "product_name", "Latitude 7420\n")
    write(tmp_path, base + "product_serial", "ABC123\n")
    assert linux_hw.dmi(tmp_path) == {"manufacturer": "Dell Inc.", "model": "Latitude 7420", "serial_number": "ABC123"}


def test_linux_dmi_lenovo_uses_the_friendly_name(tmp_path):
    base = "class/dmi/id/"
    write(tmp_path, base + "sys_vendor", "LENOVO")
    write(tmp_path, base + "product_name", "20XW0055GE")
    write(tmp_path, base + "product_version", "ThinkPad X1 Carbon Gen 9")
    assert linux_hw.dmi(tmp_path)["model"] == "ThinkPad X1 Carbon Gen 9"


def test_linux_dmi_missing_files_give_none(tmp_path):
    assert linux_hw.dmi(tmp_path) == {"manufacturer": None, "model": None, "serial_number": None}


def test_linux_cpu_ram_uptime(tmp_path):
    write(tmp_path, "cpuinfo", "processor\t: 0\nmodel name\t: Intel(R) Xeon(R) CPU E5-2680 v4\nprocessor\t: 1\n")
    write(tmp_path, "meminfo", "MemTotal:       16384000 kB\nMemFree: 1 kB\n")
    write(tmp_path, "uptime", "12345.67 54321.00\n")
    assert linux_hw.cpu(tmp_path)[0] == "Intel(R) Xeon(R) CPU E5-2680 v4"
    assert linux_hw.ram_mb(tmp_path) == 16000
    assert linux_hw.uptime(tmp_path) == 12345


def test_linux_arm_cpu_name_falls_back_to_hardware_line(tmp_path):
    write(tmp_path, "cpuinfo", "processor : 0\nHardware : BCM2835\n")
    assert linux_hw.cpu(tmp_path)[0] == "BCM2835"


def test_linux_readers_survive_missing_or_garbage_files(tmp_path):
    assert linux_hw.cpu(tmp_path)[0] is None
    assert linux_hw.ram_mb(tmp_path) is None
    assert linux_hw.uptime(tmp_path) is None
    write(tmp_path, "uptime", "garbage")
    write(tmp_path, "meminfo", "MemTotal: lots kB\n")
    assert linux_hw.uptime(tmp_path) is None and linux_hw.ram_mb(tmp_path) is None


def test_linux_disks_keep_real_filesystems_only(tmp_path):
    write(tmp_path, "mounts", "\n".join([
        "/dev/sda2 / ext4 rw 0 0",
        "tmpfs /run tmpfs rw 0 0",
        "/dev/sda1 /boot/efi vfat rw 0 0",
        "/dev/sdb1 /data xfs rw 0 0",
        "/dev/sdb1 /data/again xfs rw 0 0",           # same device mounted twice
        "/dev/loop3 /snap/core/1 squashfs ro 0 0",
        "overlay /var/lib/docker/overlay2/x overlay rw 0 0",
        "/dev/sdc1 /media/My\\040Disk ext4 rw 0 0",
        "/dev/sdd1 /gone ext4 rw 0 0",
    ]))
    gib = 1024**3

    def fake_statvfs(path):
        if path == "/gone":
            raise OSError("stale mount")
        return SimpleNamespace(f_blocks=100 * gib // 4096, f_frsize=4096, f_bavail=40 * gib // 4096)

    found = linux_hw.disks(tmp_path, fake_statvfs)
    assert [d["name"] for d in found] == ["/", "/data", "/media/My Disk"]
    assert found[0]["total_gb"] == 100 and found[0]["free_gb"] == 40


def test_linux_macs_only_from_real_network_cards(tmp_path):
    for name, address, physical in [
        ("lo", "00:00:00:00:00:00", False), ("eth0", "AA:BB:CC:00:00:01", True), ("docker0", "02:42:ac:11:00:01", False),
        ("wlan0", "AA:BB:CC:00:00:02", True), ("veth1", "aa:aa:aa:aa:aa:aa", False),
    ]:
        write(tmp_path, f"class/net/{name}/address", address + "\n")
        if physical:
            (tmp_path / f"class/net/{name}/device").mkdir()
    assert linux_hw.macs(tmp_path) == ["AA:BB:CC:00:00:01", "AA:BB:CC:00:00:02"]
    assert linux_hw.macs(tmp_path / "nowhere") == []


def test_linux_reboot_flag(tmp_path):
    assert linux_hw.reboot_required(tmp_path) is None            # Red Hat family: no marker file, cannot tell
    (tmp_path / "var/lib/dpkg").mkdir(parents=True)
    assert linux_hw.reboot_required(tmp_path) is False           # Debian family with no marker: no reboot needed
    write(tmp_path, "var/run/reboot-required", "")
    assert linux_hw.reboot_required(tmp_path) is True
    other = tmp_path / "other"
    write(other, "run/reboot-required", "")
    assert linux_hw.reboot_required(other) is True


def test_linux_collect_returns_cleaned_info():
    info = linux_hw.collect()
    assert isinstance(info, SystemInfo)
    assert info.cpu_cores is None or info.cpu_cores >= 1


# ---------- Windows ----------

SAMPLE = {
    "os_name": "Microsoft Windows 11 Pro", "os_build": "10.0.22631", "boot": "2026-12-01T08:00:00.0000000Z",
    "maker": "LENOVO", "model": "ThinkPad T14", "serial": "PF3ABCDE",
    "cpu": "Intel(R) Core(TM) i7-1185G7", "cores": 8, "ram_bytes": 17081614336,
    "disks": {"name": "C:", "size": 511 * 1024**3, "free": 200 * 1024**3},   # one item arrives as a plain object
    "macs": "A4:B1:C2:D3:E4:F5",                                              # ...and one item as a plain string
}


def test_windows_parse_handles_single_items_as_plain_values():
    now = datetime(2026, 12, 2, 8, 0, tzinfo=timezone.utc)
    info = clean(win_hw.parse_cim(json.dumps(SAMPLE), now))
    assert info.os_name == "Microsoft Windows 11 Pro" and info.os_build == "10.0.22631"
    assert (info.manufacturer, info.model, info.serial_number) == ("LENOVO", "ThinkPad T14", "PF3ABCDE")
    assert info.cpu_model == "Intel(R) Core(TM) i7-1185G7" and info.cpu_cores == 8
    assert info.ram_mb == 16290
    assert info.disks == [{"name": "C:", "total_gb": 511.0, "free_gb": 200.0}]
    assert info.mac_addresses == ["a4:b1:c2:d3:e4:f5"]
    assert info.uptime_seconds == 86400


def test_windows_parse_handles_lists_and_two_sockets():
    data = dict(SAMPLE, cpu=["Xeon Gold 6130", "Xeon Gold 6130"],
                disks=[{"name": "C:", "size": 100 * 1024**3, "free": 10 * 1024**3},
                       {"name": "D:", "size": 200 * 1024**3, "free": 50 * 1024**3}],
                macs=["A4-B1-C2-D3-E4-F5", None, "00:00:00:00:00:00"])
    info = clean(win_hw.parse_cim(json.dumps(data)))
    assert info.cpu_model == "Xeon Gold 6130 (x2)"
    assert [d["name"] for d in info.disks] == ["C:", "D:"]
    assert info.mac_addresses == ["a4:b1:c2:d3:e4:f5"]


def test_windows_parse_tolerates_empty_garbage_and_null_fields():
    assert win_hw.parse_cim(None).to_dict() == {}
    assert win_hw.parse_cim("").to_dict() == {}
    assert win_hw.parse_cim("Get-CimInstance : Access denied").to_dict() == {}
    assert win_hw.parse_cim("[1, 2]").to_dict() == {}
    sparse = win_hw.parse_cim(json.dumps({"os_name": "Windows 10", "disks": [{"name": "C:", "size": None, "free": None}]}))
    assert clean(sparse).to_dict() == {"os_name": "Windows 10"}


def test_windows_collect_adds_registry_facts(monkeypatch):
    monkeypatch.setattr(win_hw, "run_command", lambda args, timeout=None: json.dumps(SAMPLE))
    monkeypatch.setattr(win_hw, "_registry", lambda: {"EditionID": "Professional", "UBR": 4460, "reboot_required": True})
    info = win_hw.collect()
    assert info.os_edition == "Professional"
    assert info.os_build == "10.0.22631.4460"
    assert info.reboot_required is True


def test_windows_collect_still_reports_when_powershell_fails(monkeypatch):
    monkeypatch.setattr(win_hw, "run_command", lambda args, timeout=None: None)
    monkeypatch.setattr(win_hw, "_registry", lambda: {"EditionID": "Enterprise", "reboot_required": False})
    info = win_hw.collect()
    assert info.os_edition == "Enterprise" and info.reboot_required is False
    assert info.manufacturer is None


def test_windows_registry_reader_is_harmless_off_windows():
    import sys

    result = win_hw._registry()
    if sys.platform == "win32":
        assert isinstance(result, dict)  # winreg exists: real values, never a crash
    else:
        assert result == {}  # no winreg module here: returns nothing instead of crashing


# ---------- runner and client ----------

def fake_hardware():
    return SystemInfo(model="Latitude", cpu_cores=4, reboot_required=False)


def boom():
    raise RuntimeError("wmi exploded")


def test_dry_run_includes_system_details(capsys):
    code = runner.main([lambda: PKGS], "linux", lambda: "x", ["run", "--dry-run"], hardware=fake_hardware)
    out = json.loads(capsys.readouterr().out)
    assert code == 0 and out["system"] == {"model": "Latitude", "cpu_cores": 4, "reboot_required": False}
    assert out["packages"]


def test_dry_run_without_a_hardware_collector_has_no_system_key(capsys):
    runner.main([lambda: PKGS], "linux", lambda: "x", ["run", "--dry-run"])
    assert "system" not in json.loads(capsys.readouterr().out)


def test_a_crashing_hardware_collector_never_blocks_the_package_upload(capsys):
    code = runner.main([lambda: PKGS], "linux", lambda: "x", ["run", "--dry-run"], hardware=boom)
    out = json.loads(capsys.readouterr().out)
    assert code == 0 and out["packages"] and "system" not in out


def test_an_empty_hardware_result_is_not_sent(capsys):
    runner.main([lambda: PKGS], "linux", lambda: "x", ["run", "--dry-run"], hardware=lambda: SystemInfo())
    assert "system" not in json.loads(capsys.readouterr().out)


def make_http(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_submit_sends_system_when_given_and_omits_it_otherwise():
    bodies = []

    def handler(request):
        bodies.append(json.loads(request.content))
        return httpx.Response(202, json={"snapshot_id": "s"})

    client.submit_inventory(CFG, PKGS, {"model": "Latitude"}, http=make_http(handler))
    client.submit_inventory(CFG, PKGS, http=make_http(handler))
    client.submit_inventory(CFG, PKGS, {}, http=make_http(handler))
    assert bodies[0]["system"] == {"model": "Latitude"}
    assert "system" not in bodies[1] and "system" not in bodies[2]


def test_run_uploads_system_details_end_to_end(tmp_path, monkeypatch):
    monkeypatch.setenv("VRAS_CONFIG", str(tmp_path / "agent.json"))
    config.save(CFG)
    seen = {}

    def handler(request):
        seen.update(json.loads(request.content))
        return httpx.Response(202, json={"snapshot_id": "s"})

    transport = httpx.MockTransport(handler)
    real_client = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: real_client(transport=transport))
    assert runner.main([lambda: PKGS], "linux", lambda: "x", ["run"], hardware=fake_hardware) == 0
    assert seen["system"]["model"] == "Latitude" and seen["packages"]


def test_the_disk_readers_load_and_run_where_os_statvfs_does_not_exist(monkeypatch):
    """Windows has no os.statvfs. A default argument of `os.statvfs` broke importing these modules there, so the
    release build (which runs the agent tests on Windows too) failed before building anything (0.14.0)."""
    import inspect
    import os

    from agent.macos.collectors import hardware as mac_hw

    assert inspect.signature(linux_hw.disks).parameters["statvfs"].default is None
    assert inspect.signature(mac_hw.disks).parameters["statvfs"].default is None
    monkeypatch.delattr(os, "statvfs", raising=False)
    assert linux_hw.disks() == [] and mac_hw.disks() == []


def test_windows_11_is_named_as_such_even_though_python_says_release_10():
    from agent.windows.agent import os_label

    assert os_label("Windows", "10", "10.0.26100") == "Windows 11 (10.0.26100)"
    assert os_label("Windows", "10", "10.0.22000") == "Windows 11 (10.0.22000)"
    assert os_label("Windows", "10", "10.0.19045") == "Windows 10 (10.0.19045)"
    assert os_label("Windows", "2022Server", "10.0.20348") == "Windows 2022Server (10.0.20348)"
    assert os_label("Windows", "10", "weird") == "Windows 10 (weird)"
    assert os_label("Windows", "11", "10.0.26100") == "Windows 11 (10.0.26100)"
