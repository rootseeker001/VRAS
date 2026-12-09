"""Mac system and hardware details (read-only): system_profiler, sysctl, networksetup, sw_vers and statvfs.

Needs a real Mac to prove end to end: the parsing is unit-tested with captured sample output.
"""
from __future__ import annotations

import json
import logging
import os
import re
import time

from agent.macos.collectors import system
from agent.shared.proc import run_command
from agent.shared.sysinfo import SystemInfo, clean

log = logging.getLogger(__name__)

DATA_VOLUME = "/System/Volumes/Data"  # "/" is the sealed, read-only system snapshot; the user's data lives here


def parse_hardware(output: str | None) -> dict:
    """Fields from `system_profiler SPHardwareDataType -json`. Empty when the output is not understood."""
    try:
        data = json.loads(output or "")
        item = data["SPHardwareDataType"][0]
    except (ValueError, KeyError, IndexError, TypeError):
        return {}
    if not isinstance(item, dict):
        return {}
    name, model_id = item.get("machine_name"), item.get("machine_model")
    model = f"{name} ({model_id})" if name and model_id else name or model_id
    cores = item.get("number_processors")
    if isinstance(cores, str):
        m = re.match(r"proc\s+(\d+)", cores.strip())  # Apple silicon: "proc 10:8:2" = total:performance:efficiency
        cores = m[1] if m else cores
    return {
        "manufacturer": "Apple Inc.",
        "model": model,
        "serial_number": item.get("serial_number"),
        "cpu_model": item.get("chip_type") or item.get("cpu_type"),
        "cpu_cores": cores,
        "ram_mb": parse_memory(item.get("physical_memory")),
    }


def parse_memory(text) -> int | None:
    m = re.match(r"\s*(\d+(?:\.\d+)?)\s*(GB|MB|TB)\b", str(text or ""), re.IGNORECASE)
    if not m:
        return None
    return int(float(m[1]) * {"MB": 1, "GB": 1024, "TB": 1024 * 1024}[m[2].upper()])


def parse_boot_seconds(output: str | None, now: float) -> int | None:
    """`sysctl -n kern.boottime` prints '{ sec = 1733000000, usec = 123 } Mon Dec  1 ...'."""
    m = re.search(r"sec\s*=\s*(\d+)", output or "")
    return max(0, int(now - int(m[1]))) if m else None


def parse_macs(output: str | None) -> list[str]:
    """Hardware ports only (Wi-Fi, Ethernet, Thunderbolt Bridge...): `networksetup -listallhardwareports`."""
    return re.findall(r"Ethernet Address:\s*([0-9a-fA-F:]{17})", output or "")


def disks(statvfs=None) -> list[dict]:
    # os.statvfs does not exist on Windows: look it up when called so the module still imports there.
    statvfs = statvfs or getattr(os, "statvfs", None)
    if statvfs is None:
        return []
    try:
        st = statvfs(DATA_VOLUME)
    except OSError:
        try:
            st = statvfs("/")
        except OSError:
            return []
    total = st.f_blocks * st.f_frsize / 1024**3
    if total <= 0:
        return []
    return [{"name": "/", "total_gb": total, "free_gb": st.f_bavail * st.f_frsize / 1024**3}]


def _sw_vers(flag: str) -> str | None:
    out = run_command(["/usr/bin/sw_vers", flag], timeout=20, env={"SYSTEM_VERSION_COMPAT": "0"})
    return (out or "").strip() or None


def collect() -> SystemInfo:
    info = SystemInfo()
    version = system.product_version()
    info.os_name = f"macOS {version}" if version else None
    info.os_build = _sw_vers("-buildVersion")
    fields = parse_hardware(run_command(["/usr/sbin/system_profiler", "SPHardwareDataType", "-json"], timeout=60))
    for key, value in fields.items():
        setattr(info, key, value)
    if info.ram_mb is None:
        mem = (run_command(["/usr/sbin/sysctl", "-n", "hw.memsize"], timeout=10) or "").strip()
        info.ram_mb = int(mem) // 1024**2 if mem.isdigit() else None
    if info.cpu_model is None:
        info.cpu_model = (run_command(["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"], timeout=10) or "").strip() or None
    if info.cpu_cores is None:
        info.cpu_cores = os.cpu_count()
    info.uptime_seconds = parse_boot_seconds(run_command(["/usr/sbin/sysctl", "-n", "kern.boottime"], timeout=10), time.time())
    info.disks = disks()
    info.mac_addresses = parse_macs(run_command(["/usr/sbin/networksetup", "-listallhardwareports"], timeout=20))
    return clean(info)
