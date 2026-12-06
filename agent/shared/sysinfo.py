"""System and hardware details reported next to the package list.

Every field is optional: a collector fills in what it can read and leaves the rest as None, and the
server keeps the last known value for anything missing. Nothing here is ever required for an upload.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
_NO_MAC = {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}
MAX_DISKS = 32
MAX_MACS = 16

# What firmware puts in the DMI fields when the maker never filled them in.
_PLACEHOLDERS = {
    "", "none", "n/a", "na", "unknown", "not specified", "not applicable", "default string", "to be filled by o.e.m.",
    "to be filled by oem", "system manufacturer", "system product name", "system version", "system serial number",
    "type1productconfigid", "0", "o.e.m.", "oem", "123456789", "0123456789", "chassis serial number",
    "base board serial number", "default", "empty",
}


@dataclass
class SystemInfo:
    os_name: str | None = None          # "Ubuntu 22.04.5 LTS", "Microsoft Windows 11 Pro"
    os_build: str | None = None         # kernel release on Linux, "10.0.22631.4460" on Windows
    os_edition: str | None = None       # Windows EditionID ("Professional", "EnterpriseS")
    manufacturer: str | None = None
    model: str | None = None
    serial_number: str | None = None
    cpu_model: str | None = None
    cpu_cores: int | None = None
    ram_mb: int | None = None
    disks: list[dict] = field(default_factory=list)   # [{"name", "total_gb", "free_gb"}]
    mac_addresses: list[str] = field(default_factory=list)
    uptime_seconds: int | None = None
    reboot_required: bool | None = None  # None = cannot tell on this system

    def to_dict(self) -> dict:
        """Only what was actually read, so a missing field never overwrites a known value on the server."""
        out: dict = {}
        for name, value in self.__dict__.items():
            if value is None or value == []:
                continue
            out[name] = value
        return out


def _text(value, limit: int) -> str | None:
    if value is None:
        return None
    s = "".join(ch for ch in str(value) if ch.isprintable()).strip()[:limit].strip()
    return s or None


def _maker_text(value, limit: int) -> str | None:
    s = _text(value, limit)
    return None if s is None or s.lower() in _PLACEHOLDERS else s


def _int(value, low: int, high: int) -> int | None:
    try:
        n = int(value)
    except (TypeError, ValueError):
        return None
    return n if low <= n <= high else None


def normalize_mac(raw) -> str | None:
    mac = str(raw or "").strip().lower().replace("-", ":")
    if re.fullmatch(r"[0-9a-f]{12}", mac):
        mac = ":".join(mac[i:i + 2] for i in range(0, 12, 2))
    return mac if _MAC.match(mac) and mac not in _NO_MAC else None


def clean(info: SystemInfo) -> SystemInfo:
    """Trim, bound and de-duplicate collector output so the server never rejects the upload over it."""
    disks = []
    for d in info.disks or []:
        try:
            total, free = float(d["total_gb"]), float(d["free_gb"])
        except (KeyError, TypeError, ValueError):
            continue
        name = _text(d.get("name"), 80)
        if name and 0 <= free <= total <= 100_000_000:
            disks.append({"name": name, "total_gb": round(total, 2), "free_gb": round(free, 2)})
    macs = list(dict.fromkeys(m for m in (normalize_mac(x) for x in info.mac_addresses or []) if m))
    return SystemInfo(
        os_name=_text(info.os_name, 120),
        os_build=_text(info.os_build, 60),
        os_edition=_text(info.os_edition, 60),
        manufacturer=_maker_text(info.manufacturer, 120),
        model=_maker_text(info.model, 120),
        serial_number=_maker_text(info.serial_number, 80),
        cpu_model=_text(" ".join(str(info.cpu_model or "").split()), 160),
        cpu_cores=_int(info.cpu_cores, 1, 4096),
        ram_mb=_int(info.ram_mb, 1, 16_000_000),
        disks=disks[:MAX_DISKS],
        mac_addresses=macs[:MAX_MACS],
        uptime_seconds=_int(info.uptime_seconds, 0, 315_360_000),
        reboot_required=info.reboot_required if isinstance(info.reboot_required, bool) else None,
    )
