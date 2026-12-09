"""Linux system and hardware details, read from /proc and /sys (no extra programs needed).

Everything here is read-only. Serial numbers are usually readable by root only, which is how the agent
runs; as an ordinary user that one field is simply missing.
"""
from __future__ import annotations

import logging
import os
import platform
from pathlib import Path

from agent.shared.sysinfo import SystemInfo, clean

log = logging.getLogger(__name__)

REAL_FILESYSTEMS = frozenset({
    "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "jfs", "reiserfs", "vfat", "exfat", "ntfs", "ntfs3", "fuseblk",
})
SKIP_MOUNT_PREFIXES = ("/snap", "/var/lib/docker", "/var/lib/containers", "/var/lib/kubelet", "/boot/efi", "/run")


def _read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None


def dmi(sys_root: Path = Path("/sys")) -> dict[str, str | None]:
    base = sys_root / "class" / "dmi" / "id"
    maker = _read(base / "sys_vendor") or _read(base / "board_vendor")
    model = _read(base / "product_name") or _read(base / "board_name")
    # Many laptops put the useful name in product_version ("ThinkPad X1 Carbon") and a code in product_name.
    version = _read(base / "product_version")
    if version and maker and "lenovo" in maker.lower():
        model = version
    serial = _read(base / "product_serial") or _read(base / "board_serial")
    return {"manufacturer": maker, "model": model, "serial_number": serial}


def cpu(proc_root: Path = Path("/proc")) -> tuple[str | None, int | None]:
    text = _read(proc_root / "cpuinfo") or ""
    model = None
    for line in text.splitlines():
        key, _, value = line.partition(":")
        if key.strip().lower() in ("model name", "hardware", "model") and value.strip():
            model = value.strip()
            break
    return model, os.cpu_count()


def ram_mb(proc_root: Path = Path("/proc")) -> int | None:
    for line in (_read(proc_root / "meminfo") or "").splitlines():
        if line.startswith("MemTotal:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return int(parts[1]) // 1024
    return None


def uptime(proc_root: Path = Path("/proc")) -> int | None:
    first = (_read(proc_root / "uptime") or "").split()
    try:
        return int(float(first[0]))
    except (IndexError, ValueError):
        return None


def disks(proc_root: Path = Path("/proc"), statvfs=None) -> list[dict]:
    # os.statvfs does not exist on Windows: look it up when called (not as a default value) so the module still imports there.
    statvfs = statvfs or getattr(os, "statvfs", None)
    if statvfs is None:
        return []
    found: dict[str, dict] = {}
    for line in (_read(proc_root / "mounts") or "").splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        device, mount, fstype = parts[0], parts[1].replace("\\040", " "), parts[2]
        if fstype not in REAL_FILESYSTEMS or device in found:
            continue
        if any(mount == p or mount.startswith(p + "/") for p in SKIP_MOUNT_PREFIXES):
            continue
        try:
            st = statvfs(mount)
        except OSError:
            continue
        total = st.f_blocks * st.f_frsize / 1024**3
        if total <= 0:
            continue
        found[device] = {"name": mount, "total_gb": total, "free_gb": st.f_bavail * st.f_frsize / 1024**3}
    return list(found.values())


def macs(sys_root: Path = Path("/sys")) -> list[str]:
    """Hardware network cards only: virtual interfaces (docker, bridges, tunnels) have no 'device' entry."""
    base = sys_root / "class" / "net"
    out = []
    try:
        names = sorted(p.name for p in base.iterdir())
    except OSError:
        return []
    for name in names:
        if name == "lo" or not (base / name / "device").exists():
            continue
        address = _read(base / name / "address")
        if address:
            out.append(address)
    return out


def reboot_required(root: Path = Path("/")) -> bool | None:
    """Debian and Ubuntu write a marker file when an update needs a restart. Red Hat family systems have no
    such marker, so we say 'unknown' rather than guess."""
    if (root / "var/run/reboot-required").exists() or (root / "run/reboot-required").exists():
        return True
    if (root / "var/lib/dpkg").exists():
        return False
    return None


def collect() -> SystemInfo:
    info = SystemInfo(os_build=platform.release() or None, **dmi())
    info.cpu_model, info.cpu_cores = cpu()
    info.ram_mb = ram_mb()
    info.uptime_seconds = uptime()
    info.disks = disks()
    info.mac_addresses = macs()
    info.reboot_required = reboot_required()
    return clean(info)
