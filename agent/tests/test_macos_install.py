"""install-macos.sh, run for real with stand-ins for the Mac-only commands (launchctl, sysctl, codesign...)."""
from __future__ import annotations

import hashlib
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "macos" / "install-macos.sh"

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or not shutil.which("bash") or not shutil.which("curl") or not shutil.which("sha256sum"),
    reason="needs bash, curl and sha256sum",
)

AGENT = """#!/bin/sh
case "$1" in
  --version) echo "vras-agent 0.11.0" ;;
  register) echo "register $*" >> "$FAKE_LOG"; echo "token-seen=${VRAS_ORG_TOKEN:-none}" >> "$FAKE_LOG" ;;
  allow-jobs) echo "allow-jobs $*" >> "$FAKE_LOG"; [ -z "${FAKE_JOBS_FAIL:-}" ] ;;
esac
"""


def stub(folder: Path, name: str, body: str) -> None:
    path = folder / name
    path.write_text("#!/bin/sh\n" + body + "\n")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


@pytest.fixture
def mac(tmp_path):
    bins = tmp_path / "fakebin"
    bins.mkdir()
    stub(bins, "uname", 'echo Darwin')
    stub(bins, "id", 'echo 0')
    stub(bins, "sysctl", 'echo "${FAKE_ARM:-1}"')
    stub(bins, "launchctl", 'echo "launchctl $*" >> "$FAKE_LOG"')
    stub(bins, "xattr", 'echo "xattr $*" >> "$FAKE_LOG"')
    stub(bins, "codesign", 'exit 0')
    stub(bins, "chown", 'exit 0')
    stub(bins, "shasum", 'shift 2; exec sha256sum "$@"')
    release = tmp_path / "release" / "latest" / "download"
    release.mkdir(parents=True)
    root = tmp_path / "root"
    root.mkdir()
    log = tmp_path / "fake.log"
    log.write_text("")
    return {"bins": bins, "release": release, "root": root, "log": log, "tmp": tmp_path}


def publish(mac, assets=("vras-agent-macos-arm64", "vras-agent-macos-x86_64"), lie=False):
    lines = []
    for name in assets:
        data = AGENT + f"# {name}\n"
        (mac["release"] / name).write_text(data)
        digest = hashlib.sha256(data.encode()).hexdigest()
        lines.append(f"{'0' * 64 if lie else digest}  {name}")
    (mac["release"] / "SHA256SUMS").write_text("\n".join(lines) + "\n")


def run(mac, *args, env=None, token=True):
    full = {
        "PATH": f"{mac['bins']}:{os.environ['PATH']}",
        "HOME": str(mac["tmp"]),
        "VRAS_ROOT": str(mac["root"]),
        "VRAS_RELEASE_BASE": f"file://{mac['tmp'] / 'release'}",
        "FAKE_LOG": str(mac["log"]),
        "VRAS_SERVER": "https://api.example.com/api/v1",
        **({"VRAS_ORG_TOKEN": "vras_org_secret"} if token else {}),
        **(env or {}),
    }
    return subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, text=True, env=full, timeout=60)


def installed(mac) -> Path:
    return mac["root"] / "usr" / "local" / "bin" / "vras-agent"


def test_install_on_apple_silicon(mac):
    publish(mac)
    r = run(mac)
    assert r.returncode == 0, r.stderr + r.stdout
    assert "macos-arm64" in installed(mac).read_text() and os.access(installed(mac), os.X_OK)
    log = mac["log"].read_text()
    assert "register register --server https://api.example.com/api/v1" in log
    assert "token-seen=vras_org_secret" in log  # the token reached the agent through the environment...
    assert "vras_org_secret" not in log.replace("token-seen=vras_org_secret", "")  # ...and never on a command line
    assert "launchctl bootstrap system" in log and "xattr -d com.apple.quarantine" in log
    plist = (mac["root"] / "Library" / "LaunchDaemons" / "com.vras.agent.plist").read_text()
    assert "<string>/usr/local/bin/vras-agent</string>" in plist and "<integer>3600</integer>" in plist
    assert "<string>run</string>" in plist and "/opt/homebrew/bin" in plist


def test_an_intel_mac_gets_the_intel_program(mac):
    publish(mac)
    r = run(mac, env={"FAKE_ARM": "0"})
    assert r.returncode == 0, r.stderr
    assert "macos-x86_64" in installed(mac).read_text()


def test_a_download_that_does_not_match_its_checksum_is_refused(mac):
    publish(mac, lie=True)
    r = run(mac)
    assert r.returncode != 0 and "does not match" in r.stderr
    assert not installed(mac).exists()
    assert "register" not in mac["log"].read_text()


def test_a_release_with_no_checksum_for_this_program_is_refused(mac):
    publish(mac, assets=("vras-agent-macos-x86_64",))
    (mac["release"] / "vras-agent-macos-arm64").write_text(AGENT)  # present, but not listed in SHA256SUMS
    r = run(mac)
    assert r.returncode != 0 and "no entry" in r.stderr
    assert not installed(mac).exists()


def test_install_needs_the_server_and_token(mac):
    publish(mac)
    assert run(mac, token=False).returncode != 0
    assert run(mac, env={"VRAS_SERVER": ""}).returncode != 0
    assert not installed(mac).exists()


def test_update_only_keeps_the_registration(mac):
    publish(mac)
    r = run(mac, "--update-only", token=False, env={"VRAS_SERVER": ""})
    assert r.returncode == 0, r.stderr
    assert installed(mac).exists() and "register" not in mac["log"].read_text()


def test_binary_option_installs_a_local_file_without_downloading(mac):
    local = mac["tmp"] / "mine"
    local.write_text(AGENT)
    r = run(mac, "--binary", str(local), env={"VRAS_RELEASE_BASE": "file:///nowhere"})
    assert r.returncode == 0, r.stderr
    assert installed(mac).exists()


def test_uninstall_removes_everything(mac):
    publish(mac)
    assert run(mac).returncode == 0
    (mac["root"] / "etc" / "vras").mkdir(parents=True)
    (mac["root"] / "etc" / "vras" / "agent.json").write_text("{}")
    r = run(mac, "--uninstall", token=False)
    assert r.returncode == 0, r.stderr
    assert not installed(mac).exists() and not (mac["root"] / "etc" / "vras").exists()
    assert not (mac["root"] / "Library" / "LaunchDaemons" / "com.vras.agent.plist").exists()
    assert "launchctl bootout system/com.vras.agent" in mac["log"].read_text()
    assert "launchctl bootout system/com.vras.agent.jobs" in mac["log"].read_text()


def test_scripts_are_not_there_yet_and_unknown_options_are_refused(mac):
    publish(mac)
    r = run(mac, "--allow-scripts")
    assert r.returncode != 0 and "not available on macOS yet" in r.stderr
    assert run(mac, "--nonsense").returncode != 0
    assert not installed(mac).exists()


def test_allow_jobs_switches_update_now_on_after_installing(mac):
    publish(mac)
    r = run(mac, "--allow-jobs")
    assert r.returncode == 0, r.stderr
    log = mac["log"].read_text()
    assert "allow-jobs allow-jobs" in log and "--allow-reboot" not in log
    assert log.index("register register") < log.index("allow-jobs allow-jobs")


def test_allow_reboot_is_passed_on_and_needs_allow_jobs(mac):
    publish(mac)
    assert run(mac, "--allow-reboot").returncode != 0 and not installed(mac).exists()
    r = run(mac, "--allow-jobs", "--allow-reboot")
    assert r.returncode == 0, r.stderr
    assert "allow-jobs allow-jobs --allow-reboot" in mac["log"].read_text()


def test_a_failed_allow_jobs_is_reported_not_hidden(mac):
    publish(mac)
    r = run(mac, "--allow-jobs", env={"FAKE_JOBS_FAIL": "1"})
    assert r.returncode != 0 and "switching on update-now failed" in r.stderr


def test_without_the_option_update_now_stays_off(mac):
    publish(mac)
    assert run(mac).returncode == 0
    assert "allow-jobs" not in mac["log"].read_text()


def test_a_specific_version_is_fetched_from_its_own_release(mac):
    (mac["tmp"] / "release" / "download" / "agent-v0.11.0").mkdir(parents=True)
    mac["release"] = mac["tmp"] / "release" / "download" / "agent-v0.11.0"
    publish(mac)
    r = run(mac, "--version", "0.11.0")
    assert r.returncode == 0, r.stderr
