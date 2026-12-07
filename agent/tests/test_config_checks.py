"""Configuration checks (read-only): the verdict logic per platform, the safety of the framework, and the upload."""
import json
import re
from pathlib import Path

import pytest

from agent.linux.collectors import config as lin
from agent.macos.collectors import config as mac
from agent.shared import client, config as agent_config, hardening, runner
from agent.shared.hardening import FAIL, NA, PASS, UNKNOWN, Env
from agent.shared.models import Package
from agent.windows.collectors import config as win

CFG = agent_config.AgentConfig(server_url="https://vras.example.com/api/v1", agent_id="a1", agent_token="tok")


def write(root: Path, rel: str, text: str) -> None:
    p = root / rel.lstrip("/")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def env(root: Path, commands: dict | None = None) -> Env:
    """Commands are matched on their first words; anything not scripted behaves like a missing program (None)."""
    commands = commands or {}

    def run(args, timeout=20, ok_codes=(0,)):
        line = " ".join(args)
        for prefix, out in commands.items():
            if line.startswith(prefix):
                return out
        return None

    return Env(root, run)


def verdict(results, cid):
    return next(r for r in results if r["id"] == cid)


# ------------------------------------------------------------------ framework


def test_every_check_id_is_well_formed_and_unique():
    ids = [cid for cid, _ in lin.CHECKS] + [cid for cid, _ in win.FACT_CHECKS] + [cid for cid, _ in mac.CHECKS]
    assert len(ids) == len(set(ids)) >= 25
    assert all(re.fullmatch(r"(lin|win|mac)\.[a-z0-9_]{2,40}", i) for i in ids)
    assert all(i.startswith("lin.") for i, _ in lin.CHECKS) and all(i.startswith("win.") for i, _ in win.FACT_CHECKS)
    assert all(i.startswith("mac.") for i, _ in mac.CHECKS)


def test_a_crashing_check_is_unknown_and_does_not_stop_the_others(tmp_path):
    def boom(_env):
        raise RuntimeError("secret path /root/x")

    out = hardening.run_checks([("lin.boom", boom), ("lin.fine", lambda e: hardening.ok("fine\nline\x00"))], env(tmp_path))
    assert out[0] == {"id": "lin.boom", "status": UNKNOWN, "detail": "The check could not be completed."}  # the error text is not leaked
    assert out[1] == {"id": "lin.fine", "status": PASS, "detail": "fineline"}  # control characters removed


def test_bad_ids_verdicts_and_long_details_are_cleaned(tmp_path):
    out = hardening.run_checks(
        [("bad id", lambda e: hardening.ok()), ("lin.x1", lambda e: hardening.Result("maybe", "x")), ("lin.long", lambda e: hardening.ok("a" * 500))],
        env(tmp_path),
    )
    assert [r["id"] for r in out] == ["lin.x1", "lin.long"] and out[0]["status"] == UNKNOWN and len(out[1]["detail"]) == hardening.MAX_DETAIL


# ------------------------------------------------------------------ Linux


SSHD_T = "port 22\npermitrootlogin yes\npasswordauthentication yes\npermitemptypasswords no\n"


def test_ssh_checks_from_the_live_configuration(tmp_path):
    out = lin.collect(env(tmp_path, {"sshd -T": SSHD_T}))
    assert verdict(out, "lin.ssh_root_login")["status"] == FAIL and "yes" in verdict(out, "lin.ssh_root_login")["detail"]
    assert verdict(out, "lin.ssh_password_auth")["status"] == FAIL
    assert verdict(out, "lin.ssh_empty_passwords")["status"] == PASS


def test_ssh_checks_from_files_first_value_wins_includes_and_match(tmp_path):
    write(tmp_path, "/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n# PasswordAuthentication yes\nMatch User bob\n  PasswordAuthentication yes\n")
    write(tmp_path, "/etc/ssh/sshd_config.d/10-hardening.conf", "PermitRootLogin no\nPasswordAuthentication no\n")
    out = lin.collect(env(tmp_path))
    assert verdict(out, "lin.ssh_root_login")["status"] == PASS  # the included file came first, so it wins
    assert verdict(out, "lin.ssh_password_auth")["status"] == PASS  # the Match block is not the global value
    write(tmp_path, "/etc/ssh/sshd_config", "PermitRootLogin=yes\n")
    assert verdict(lin.collect(env(tmp_path)), "lin.ssh_root_login")["status"] == FAIL  # 'key=value' form


def test_ssh_defaults_and_no_ssh_server(tmp_path):
    write(tmp_path, "/etc/ssh/sshd_config", "# nothing set\n")
    out = lin.collect(env(tmp_path))
    assert verdict(out, "lin.ssh_root_login")["status"] == PASS  # OpenSSH default is prohibit-password
    assert verdict(out, "lin.ssh_password_auth")["status"] == FAIL  # default is yes
    assert verdict(lin.collect(env(tmp_path / "empty")), "lin.ssh_root_login")["status"] == NA


def test_firewall_detection(tmp_path):
    assert verdict(lin.collect(env(tmp_path / "a", {})), "lin.firewall")["status"] == UNKNOWN  # nothing could be read
    write(tmp_path / "b", "/etc/ufw/ufw.conf", "ENABLED=yes\n")
    assert verdict(lin.collect(env(tmp_path / "b")), "lin.firewall")["status"] == PASS
    assert verdict(lin.collect(env(tmp_path / "c", {"systemctl is-active firewalld": "active\n"})), "lin.firewall")["status"] == PASS
    nft = "table inet filter {\n chain input {\n  type filter hook input priority 0; policy drop;\n }\n}\n"
    assert verdict(lin.collect(env(tmp_path / "d", {"nft list": nft})), "lin.firewall")["status"] == PASS
    ipt = "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n"
    assert verdict(lin.collect(env(tmp_path / "e", {"iptables -S": ipt, "systemctl is-active": "inactive\n"})), "lin.firewall")["status"] == FAIL
    assert verdict(lin.collect(env(tmp_path / "f", {"iptables -S": "-P INPUT DROP\n"})), "lin.firewall")["status"] == PASS
    write(tmp_path / "g", "/etc/ufw/ufw.conf", "ENABLED=no\n")
    assert verdict(lin.collect(env(tmp_path / "g")), "lin.firewall")["status"] == FAIL


LSBLK_ENC = json.dumps({"blockdevices": [{"name": "sda", "type": "disk", "mountpoint": None, "children": [
    {"name": "sda1", "type": "part", "mountpoint": "/boot"},
    {"name": "sda2", "type": "part", "mountpoint": None, "children": [
        {"name": "cryptroot", "type": "crypt", "mountpoint": None, "children": [{"name": "vg-root", "type": "lvm", "mountpoint": "/"}]}]}]}]})
LSBLK_PLAIN = json.dumps({"blockdevices": [{"name": "sda", "type": "disk", "children": [{"name": "sda1", "type": "part", "mountpoints": ["/"]}]}]})


def test_disk_encryption_follows_the_chain_to_the_root_filesystem(tmp_path):
    assert verdict(lin.collect(env(tmp_path, {"lsblk": LSBLK_ENC})), "lin.disk_encryption")["status"] == PASS
    assert verdict(lin.collect(env(tmp_path, {"lsblk": LSBLK_PLAIN})), "lin.disk_encryption")["status"] == FAIL
    assert verdict(lin.collect(env(tmp_path, {"lsblk": "not json"})), "lin.disk_encryption")["status"] == UNKNOWN
    assert verdict(lin.collect(env(tmp_path, {"lsblk": json.dumps({"blockdevices": []})})), "lin.disk_encryption")["status"] == UNKNOWN
    assert verdict(lin.collect(env(tmp_path)), "lin.disk_encryption")["status"] == UNKNOWN


def test_automatic_updates_on_debian_and_red_hat(tmp_path):
    write(tmp_path / "d", "/usr/bin/apt-get", "")
    assert verdict(lin.collect(env(tmp_path / "d")), "lin.auto_updates")["status"] == FAIL
    write(tmp_path / "d", "/etc/apt/apt.conf.d/20auto-upgrades", 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n')
    assert verdict(lin.collect(env(tmp_path / "d")), "lin.auto_updates")["status"] == FAIL  # configured but the program is missing
    write(tmp_path / "d", "/usr/bin/unattended-upgrade", "")
    assert verdict(lin.collect(env(tmp_path / "d")), "lin.auto_updates")["status"] == PASS
    write(tmp_path / "r", "/usr/bin/dnf", "")
    on = {"systemctl is-enabled dnf-automatic-install.timer": "enabled\n"}
    assert verdict(lin.collect(env(tmp_path / "r", on)), "lin.auto_updates")["status"] == PASS
    download_only = {"systemctl is-enabled dnf-automatic.timer": "enabled\n"}
    write(tmp_path / "r", "/etc/dnf/automatic.conf", "[commands]\napply_updates = no\n")
    assert verdict(lin.collect(env(tmp_path / "r", download_only)), "lin.auto_updates")["status"] == FAIL
    assert verdict(lin.collect(env(tmp_path / "r2")), "lin.auto_updates")["status"] == UNKNOWN


def test_accounts_services_and_small_settings(tmp_path):
    write(tmp_path, "/etc/passwd", "root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/root:/bin/sh\nbob:x:1000:1000::/home/bob:/bin/bash\n")
    write(tmp_path, "/etc/shadow", "root:!:1::::::\nbob::1::::::\n")
    write(tmp_path, "/sys/fs/selinux/enforce", "0\n")
    write(tmp_path, "/proc/sys/kernel/randomize_va_space", "0\n")
    units = "ssh.service loaded active running OpenBSD\ntelnet.socket loaded active listening Telnet\n"
    out = lin.collect(env(tmp_path, {"systemctl list-units": units, "timedatectl": "no\n"}))
    assert verdict(out, "lin.uid0")["status"] == FAIL and "toor" in verdict(out, "lin.uid0")["detail"]
    assert verdict(out, "lin.empty_passwords")["status"] == FAIL and "bob" in verdict(out, "lin.empty_passwords")["detail"]
    assert verdict(out, "lin.mandatory_access")["status"] == FAIL
    assert verdict(out, "lin.aslr")["status"] == FAIL
    assert verdict(out, "lin.insecure_services")["status"] == FAIL and "telnet.socket" in verdict(out, "lin.insecure_services")["detail"]
    assert verdict(out, "lin.time_sync")["status"] == FAIL
    # the healthy versions
    write(tmp_path, "/etc/passwd", "root:x:0:0::/root:/bin/bash\n")
    write(tmp_path, "/etc/shadow", "root:!:1::::::\n")
    write(tmp_path, "/sys/module/apparmor/parameters/enabled", "Y\n")
    write(tmp_path, "/proc/sys/kernel/randomize_va_space", "2\n")
    good = lin.collect(env(tmp_path, {"systemctl list-units": "ssh.service loaded active running x\n", "timedatectl": "yes\n"}))
    for cid in ("lin.uid0", "lin.empty_passwords", "lin.mandatory_access", "lin.aslr", "lin.insecure_services", "lin.time_sync"):
        assert verdict(good, cid)["status"] == PASS, cid


def test_things_that_need_root_are_unknown_not_guessed(tmp_path):
    out = lin.collect(env(tmp_path))  # an empty machine: no files, no programs
    for cid in ("lin.empty_passwords", "lin.uid0", "lin.time_sync", "lin.aslr", "lin.insecure_services", "lin.mandatory_access"):
        assert verdict(out, cid)["status"] == UNKNOWN, cid
    assert len(out) == len(lin.CHECKS)


# ------------------------------------------------------------------ Windows

WIN_FACTS = {
    "firewall": [{"name": "Domain", "enabled": "True"}, {"name": "Private", "enabled": "True"}, {"name": "Public", "enabled": "False"}],
    "defender": {"service": True, "realtime": True, "sig_age": 2},
    "bitlocker": "On", "smb1": False, "secure_boot": True, "guest": False,
    "uac": 1, "rdp_deny": 0, "rdp_nla": 0, "autologon": None, "no_auto_upd": None,
}


def win_run(facts, tmp_path):
    return win.collect(env(tmp_path, {"powershell.exe": json.dumps(facts) if facts is not None else None}))


def test_windows_verdicts_from_captured_facts(tmp_path):
    out = win_run(WIN_FACTS, tmp_path)
    assert verdict(out, "win.firewall")["status"] == FAIL and "Public" in verdict(out, "win.firewall")["detail"]
    assert verdict(out, "win.rdp_nla")["status"] == FAIL
    for cid in ("win.defender_realtime", "win.defender_signatures", "win.bitlocker", "win.smb1", "win.uac", "win.autologon", "win.secure_boot", "win.guest_account", "win.auto_update_policy"):
        assert verdict(out, cid)["status"] == PASS, cid
    assert len(out) == len(win.FACT_CHECKS)


def test_windows_bad_settings_are_failed(tmp_path):
    facts = {**WIN_FACTS, "defender": {"service": True, "realtime": False, "sig_age": 30}, "bitlocker": "Off", "smb1": True, "uac": 0,
             "autologon": "1", "secure_boot": False, "guest": True, "no_auto_upd": 1, "rdp_deny": 1}
    out = win_run(facts, tmp_path)
    for cid in ("win.defender_realtime", "win.defender_signatures", "win.bitlocker", "win.smb1", "win.uac", "win.autologon", "win.secure_boot", "win.guest_account", "win.auto_update_policy"):
        assert verdict(out, cid)["status"] == FAIL, cid
    assert verdict(out, "win.rdp_nla")["status"] == PASS and "off" in verdict(out, "win.rdp_nla")["detail"]  # Remote Desktop off is fine


def test_windows_unreadable_values_are_unknown(tmp_path):
    facts = {"firewall": [], "defender": None, "bitlocker": None, "smb1": None, "secure_boot": None, "guest": None, "uac": None, "rdp_deny": None}
    out = win_run(facts, tmp_path)
    for cid in ("win.firewall", "win.defender_realtime", "win.defender_signatures", "win.bitlocker", "win.smb1", "win.uac", "win.rdp_nla", "win.secure_boot", "win.guest_account"):
        assert verdict(out, cid)["status"] == UNKNOWN, cid
    garbage = win_run(None, tmp_path)
    assert {r["status"] for r in garbage if r["id"] not in ("win.autologon", "win.auto_update_policy")} == {UNKNOWN}
    assert len(garbage) == len(win.FACT_CHECKS)


def test_the_windows_script_only_reads():
    s = win.SCRIPT.lower()
    for word in ("set-", "remove-", "new-", "enable-", "disable-", "start-", "stop-", "invoke-", "add-", "out-file"):
        assert word not in s, word
    assert "get-" in s


# ------------------------------------------------------------------ Mac


def test_mac_verdicts_from_sample_output(tmp_path):
    good = env(tmp_path, {
        "/usr/bin/fdesetup": "FileVault is On.\n", "/usr/libexec/ApplicationFirewall/socketfilterfw": "Firewall is enabled. (State = 1)\n",
        "/usr/sbin/spctl": "assessments enabled\n", "/usr/bin/csrutil": "System Integrity Protection status: enabled.\n",
        "/usr/sbin/systemsetup": "Remote Login: Off\n",
        "/usr/bin/defaults read /Library/Preferences/com.apple.SoftwareUpdate": "1\n",
        "/usr/bin/defaults read /Library/Preferences/com.apple.loginwindow": "0\n",
    })
    for r in mac.collect(good):
        assert r["status"] == PASS, r
    bad = env(tmp_path, {
        "/usr/bin/fdesetup": "FileVault is Off.\n", "/usr/libexec/ApplicationFirewall/socketfilterfw": "Firewall is disabled. (State = 0)\n",
        "/usr/sbin/spctl": "assessments disabled\n", "/usr/bin/csrutil": "System Integrity Protection status: disabled.\n",
        "/usr/sbin/systemsetup": "Remote Login: On\n",
        "/usr/bin/defaults read /Library/Preferences/com.apple.SoftwareUpdate": "0\n",
        "/usr/bin/defaults read /Library/Preferences/com.apple.loginwindow": "1\n",
    })
    for r in mac.collect(bad):
        assert r["status"] == FAIL, r
    for r in mac.collect(env(tmp_path)):  # nothing readable
        assert r["status"] == UNKNOWN, r
    odd = env(tmp_path, {"/usr/sbin/systemsetup": "You need administrator access to run this tool... exiting!\n", "/usr/bin/fdesetup": "weird\n"})
    got = {r["id"]: r["status"] for r in mac.collect(odd)}
    assert got["mac.remote_login"] == UNKNOWN and got["mac.filevault"] == UNKNOWN


# ------------------------------------------------------------------ the upload


def test_dry_run_prints_the_config_block(capsys):
    pkg = lambda: [Package("openssl", "3.0.2", "dpkg")]  # noqa: E731
    cfg = lambda: [{"id": "lin.aslr", "status": "pass", "detail": "ok"}]  # noqa: E731
    assert runner.main([pkg], "linux", lambda: "x", ["run", "--dry-run"], config_checks=cfg) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["config"] == {"checks": [{"id": "lin.aslr", "status": "pass", "detail": "ok"}]}


def test_a_crashing_or_empty_config_collector_never_stops_the_upload(capsys):
    pkg = lambda: [Package("openssl", "3.0.2", "dpkg")]  # noqa: E731

    def boom():
        raise RuntimeError("x")

    assert runner.main([pkg], "linux", lambda: "x", ["run", "--dry-run"], config_checks=boom) == 0
    assert "config" not in json.loads(capsys.readouterr().out)
    assert runner.run_config(lambda: []) is None and runner.run_config(None) is None


def test_the_upload_carries_config_only_when_there_is_some(monkeypatch):
    sent = []

    def post(http, url, body, **kw):
        sent.append(body)

        class R:
            def json(self):
                return {"snapshot_id": "s"}

        return R()

    monkeypatch.setattr(client, "_post", post)
    monkeypatch.setattr(client, "_client", lambda: type("H", (), {"close": lambda self: None})())
    pk = [Package("openssl", "3.0.2", "dpkg")]
    client.submit_inventory(CFG, pk, config={"checks": [{"id": "lin.aslr", "status": "pass", "detail": ""}]})
    client.submit_inventory(CFG, pk)
    assert sent[0]["config"]["checks"][0]["id"] == "lin.aslr" and "config" not in sent[1]


@pytest.mark.parametrize("platform", ["linux", "windows", "macos"])
def test_every_entry_point_passes_the_config_collector(platform):
    """0.5.0 shipped a Windows program without its update collector because the entry file forgot it: never again."""
    import importlib

    entry = importlib.import_module(f"agent.entry_{platform}")
    assert "config_checks=config.collect" in open(entry.__file__, encoding="utf-8").read()
    agent = importlib.import_module(f"agent.{platform}.agent")
    assert "config_checks=config.collect" in open(agent.__file__, encoding="utf-8").read()
