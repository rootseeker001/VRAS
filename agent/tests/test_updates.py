"""Waiting updates: parsing the package managers' listings, never blocking the upload, and what is sent."""
import json
import sys

import httpx

from agent.linux.collectors import updates as lu
from agent.shared import client, config, proc, runner
from agent.shared.models import Package
from agent.shared.pending import MAX_ITEMS, PendingUpdate, UpdatesInfo

CFG = config.AgentConfig(server_url="https://vras.example.com/api/v1", agent_id="a1", agent_token="tok")
PKGS = [Package("openssl", "3.0.2", "dpkg")]

APT = """Listing...
openssl/jammy-updates,jammy-security 3.0.2-0ubuntu1.19 amd64 [upgradable from: 3.0.2-0ubuntu1.12]
vim/jammy-updates 2:8.2.3995-1ubuntu2.20 amd64 [upgradable from: 2:8.2.3995-1ubuntu2.1]
libc6/jammy-updates 2.35-0ubuntu3.9 i386 [upgradable from: 2.35-0ubuntu3.8]
libc6/jammy-updates 2.35-0ubuntu3.9 amd64 [upgradable from: 2.35-0ubuntu3.8]
linux-image-generic/bookworm-security 6.1.123-1 amd64 [upgradable from: 6.1.115-1]
brandnew/jammy-updates 1.0 all
WARNING: apt does not have a stable CLI interface. Use with caution in scripts.
"""

RPM = """
kernel.x86_64                          5.14.0-362.8.1.el9_3          baseos
openssl.x86_64                         1:3.0.7-27.el9_3              baseos
python3-setuptools-wheel.noarch        53.0.0-12.el9_3.1             baseos
some-extremely-long-package-name-that-wraps-the-column.x86_64
                                       2.4-1.el9                     appstream

Obsoleting Packages
newthing.x86_64                        1.0-1.el9                     appstream
    oldthing.x86_64                    0.9-1.el9                     @baseos
"""


# ---------- parsing ----------

def test_apt_listing_is_parsed_and_security_detected():
    items = {(u.name, u.arch): u for u in lu.parse_apt(APT)}
    ssl = items[("openssl", "amd64")]
    assert ssl.available_version == "3.0.2-0ubuntu1.19" and ssl.installed_version == "3.0.2-0ubuntu1.12"
    assert ssl.security is True and ssl.repo == "jammy-updates"
    assert items[("vim", "amd64")].security is False
    assert items[("linux-image-generic", "amd64")].security is True  # Debian's "-security" suite
    assert ("libc6", "i386") in items and ("libc6", "amd64") in items  # one package, two architectures
    assert items[("brandnew", "all")].installed_version is None
    assert len(items) == 6  # six real updates; the header and the warning are not


def test_apt_listing_ignores_garbage():
    assert lu.parse_apt("") == []
    assert lu.parse_apt("Listing... Done\nE: Could not open lock\n") == []


def test_rpm_listing_is_parsed_with_wrapped_names_and_obsoletes_ignored():
    items = {(u.name, u.arch): u for u in lu.parse_rpm(RPM)}
    assert items[("kernel", "x86_64")].available_version == "5.14.0-362.8.1.el9_3"
    assert items[("kernel", "x86_64")].repo == "baseos"
    assert ("python3-setuptools-wheel", "noarch") in items
    long = items[("some-extremely-long-package-name-that-wraps-the-column", "x86_64")]
    assert long.available_version == "2.4-1.el9" and long.repo == "appstream"
    assert ("newthing", "x86_64") not in items and ("oldthing", "x86_64") not in items
    assert len(items) == 4


def test_rpm_listing_ignores_noise():
    assert lu.parse_rpm("Last metadata expiration check: 0:10:00 ago\nSecurity: kernel is an installed security package\n") == []


# ---------- collectors with the commands faked ----------

def fake_commands(monkeypatch, outputs):
    calls = []

    def fake(args, timeout=120, *, ok_codes=(0,), env=None):
        calls.append(list(args))
        assert env and env["LC_ALL"] == "C"  # we parse English text
        for key, value in outputs.items():
            if key in " ".join(args):
                return value
        return None

    monkeypatch.setattr(lu, "run_command", fake)
    return calls


def test_apt_collect(monkeypatch):
    calls = fake_commands(monkeypatch, {"apt list": APT})
    monkeypatch.setattr(lu.shutil, "which", lambda name: f"/usr/bin/{name}" if name in ("apt", "dpkg") else None)
    info = lu.collect()
    assert info.manager == "apt" and len(info.items) == 6 and calls == [["apt", "list", "--upgradable"]]


def test_apt_nothing_pending_is_an_answer_not_a_failure(monkeypatch):
    fake_commands(monkeypatch, {"apt list": "Listing...\n"})
    monkeypatch.setattr(lu.shutil, "which", lambda name: f"/usr/bin/{name}" if name in ("apt", "dpkg") else None)
    info = lu.collect()
    assert info is not None and info.items == [] and info.to_dict()["items"] == []


def test_apt_failure_means_unknown(monkeypatch):
    fake_commands(monkeypatch, {})
    monkeypatch.setattr(lu.shutil, "which", lambda name: f"/usr/bin/{name}" if name in ("apt", "dpkg") else None)
    assert lu.collect() is None


def test_dnf_collect_marks_security_updates(monkeypatch):
    sec = "kernel.x86_64   5.14.0-362.8.1.el9_3   baseos\n"
    calls = fake_commands(monkeypatch, {"--security": sec, "check-update": RPM})
    monkeypatch.setattr(lu.shutil, "which", lambda name: "/usr/bin/dnf" if name == "dnf" else None)
    info = lu.collect()
    assert info.manager == "dnf" and info.security_known is True
    flagged = {u.name for u in info.items if u.security}
    assert flagged == {"kernel"}
    assert calls[0][:3] == ["dnf", "-q", "--cacheonly"]  # cache first: no network when the cache is there


def test_dnf_falls_back_to_a_normal_run_when_there_is_no_cache(monkeypatch):
    calls = []

    def fake(args, timeout=120, *, ok_codes=(0,), env=None):
        calls.append(list(args))
        return None if "--cacheonly" in args else "vim.x86_64  2.0-1  baseos\n"

    monkeypatch.setattr(lu, "run_command", fake)
    monkeypatch.setattr(lu.shutil, "which", lambda name: "/usr/bin/yum" if name == "yum" else None)
    info = lu.collect()
    assert info.manager == "yum" and [u.name for u in info.items] == ["vim"]
    assert ["yum", "-q", "check-update"] in calls


def test_security_data_missing_is_reported_as_unknown_not_zero(monkeypatch):
    def fake(args, timeout=120, *, ok_codes=(0,), env=None):
        return None if "--security" in args else "vim.x86_64  2.0-1  baseos\n"

    monkeypatch.setattr(lu, "run_command", fake)
    monkeypatch.setattr(lu.shutil, "which", lambda name: "/usr/bin/dnf" if name == "dnf" else None)
    info = lu.collect()
    assert info.security_known is False and info.to_dict()["security_known"] is False


def test_no_package_manager_means_unknown(monkeypatch):
    monkeypatch.setattr(lu.shutil, "which", lambda name: None)
    assert lu.collect() is None


def test_a_crash_inside_the_collector_is_contained(monkeypatch):
    monkeypatch.setattr(lu.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(lu, "apt", lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    assert lu.collect() is None


# ---------- run_command: exit codes and environment ----------

def test_run_command_accepts_listed_exit_codes_only():
    code = [sys.executable, "-c", "import sys; print('x'); sys.exit(100)"]
    assert proc.run_command(code) is None
    assert proc.run_command(code, ok_codes=(0, 100)).strip() == "x"
    assert proc.run_command([sys.executable, "-c", "import sys; sys.exit(1)"], ok_codes=(0, 100)) is None


def test_run_command_can_set_the_environment():
    out = proc.run_command([sys.executable, "-c", "import os; print(os.environ['VRAS_T'])"], env={"VRAS_T": "yes"})
    assert out.strip() == "yes"


# ---------- what is sent ----------

def test_to_dict_puts_security_first_and_keeps_only_real_fields():
    info = UpdatesInfo("apt", [PendingUpdate("zed", "2"), PendingUpdate("abc", "1", "0", "amd64", True, "jammy-security")])
    d = info.to_dict()
    assert [u["name"] for u in d["items"]] == ["abc", "zed"]
    assert d["items"][1] == {"name": "zed", "available_version": "2", "security": False}
    assert "total" not in d


def test_a_huge_list_is_cut_keeping_security_updates_and_the_true_totals():
    items = [PendingUpdate(f"p{i:05d}", "2", security=(i % 100 == 0)) for i in range(MAX_ITEMS + 500)]
    d = UpdatesInfo("apt", items).to_dict()
    assert len(d["items"]) == MAX_ITEMS and d["total"] == MAX_ITEMS + 500
    assert d["security_total"] == sum(1 for u in items if u.security)
    assert all(u["security"] for u in d["items"][: d["security_total"]])


def collector(info):
    return lambda: info


def test_dry_run_includes_updates(capsys):
    info = UpdatesInfo("apt", [PendingUpdate("vim", "2", "1")])
    code = runner.main([lambda: PKGS], "linux", lambda: "x", ["run", "--dry-run"], updates=collector(info))
    out = json.loads(capsys.readouterr().out)
    assert code == 0 and out["updates"]["manager"] == "apt" and out["updates"]["items"][0]["name"] == "vim"


def test_dry_run_keeps_an_empty_answer_but_omits_an_unknown_one(capsys):
    runner.main([lambda: PKGS], "linux", lambda: "x", ["run", "--dry-run"], updates=collector(UpdatesInfo("apt")))
    assert json.loads(capsys.readouterr().out)["updates"]["items"] == []
    runner.main([lambda: PKGS], "linux", lambda: "x", ["run", "--dry-run"], updates=collector(None))
    assert "updates" not in json.loads(capsys.readouterr().out)
    runner.main([lambda: PKGS], "linux", lambda: "x", ["run", "--dry-run"])
    assert "updates" not in json.loads(capsys.readouterr().out)


def test_a_crashing_update_collector_never_blocks_the_package_upload(capsys):
    def boom():
        raise RuntimeError("apt exploded")

    code = runner.main([lambda: PKGS], "linux", lambda: "x", ["run", "--dry-run"], updates=boom)
    out = json.loads(capsys.readouterr().out)
    assert code == 0 and out["packages"] and "updates" not in out


def make_http(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_submit_sends_updates_including_an_empty_list():
    bodies = []

    def handler(request):
        bodies.append(json.loads(request.content))
        return httpx.Response(202, json={"snapshot_id": "s"})

    client.submit_inventory(CFG, PKGS, updates={"manager": "apt", "items": []}, http=make_http(handler))
    client.submit_inventory(CFG, PKGS, http=make_http(handler))
    assert bodies[0]["updates"] == {"manager": "apt", "items": []}
    assert "updates" not in bodies[1]


def test_run_uploads_updates_end_to_end(tmp_path, monkeypatch):
    monkeypatch.setenv("VRAS_CONFIG", str(tmp_path / "agent.json"))
    config.save(CFG)
    seen = {}

    def handler(request):
        seen.update(json.loads(request.content))
        return httpx.Response(202, json={"snapshot_id": "s"})

    transport = httpx.MockTransport(handler)
    real_client = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: real_client(transport=transport))
    info = UpdatesInfo("dnf", [PendingUpdate("kernel", "5.14", None, "x86_64", True, "baseos")])
    assert runner.main([lambda: PKGS], "linux", lambda: "x", ["run"], updates=collector(info)) == 0
    assert seen["updates"]["items"][0]["security"] is True and seen["packages"]
