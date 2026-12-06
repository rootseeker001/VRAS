"""Windows system and hardware details, from the built-in CIM classes (PowerShell) and the registry.

Read-only. One PowerShell call gathers everything; if it fails or prints something unexpected we report
what the registry alone could tell us. Needs a real Windows machine to prove end to end: the parsing is
unit-tested with captured output.
"""
from __future__ import annotations

import json
import logging
import platform
from datetime import datetime, timezone

from agent.shared.proc import run_command
from agent.shared.sysinfo import SystemInfo, clean

log = logging.getLogger(__name__)

_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$os   = Get-CimInstance Win32_OperatingSystem
$cs   = Get-CimInstance Win32_ComputerSystem
$bios = Get-CimInstance Win32_BIOS
$cpu  = @(Get-CimInstance Win32_Processor)
$disk = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3")
$nic  = @(Get-CimInstance Win32_NetworkAdapter -Filter "PhysicalAdapter=TRUE")
[pscustomobject]@{
  os_name   = $os.Caption
  os_build  = $os.Version
  boot      = if ($os.LastBootUpTime) { $os.LastBootUpTime.ToUniversalTime().ToString('o') } else { $null }
  maker     = $cs.Manufacturer
  model     = $cs.Model
  serial    = $bios.SerialNumber
  cpu       = @($cpu | ForEach-Object { $_.Name })
  cores     = ($cpu | Measure-Object -Property NumberOfLogicalProcessors -Sum).Sum
  ram_bytes = $cs.TotalPhysicalMemory
  disks     = @($disk | ForEach-Object { [pscustomobject]@{ name = $_.DeviceID; size = $_.Size; free = $_.FreeSpace } })
  macs      = @($nic | ForEach-Object { $_.MACAddress })
} | ConvertTo-Json -Compress -Depth 4
"""

_REBOOT_KEYS = (
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
)


def _as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]  # PowerShell turns one-item lists into plain values


def parse_cim(output: str | None, now: datetime | None = None) -> SystemInfo:
    """Turn the PowerShell JSON into a SystemInfo (pure function, unit-tested)."""
    info = SystemInfo()
    if not output:
        return info
    try:
        data = json.loads(output)
    except ValueError:
        log.warning("PowerShell hardware query printed something that is not JSON")
        return info
    if not isinstance(data, dict):
        return info
    info.os_name = data.get("os_name")
    info.os_build = data.get("os_build")
    info.manufacturer = data.get("maker")
    info.model = data.get("model")
    info.serial_number = data.get("serial")
    cpus = [str(c).strip() for c in _as_list(data.get("cpu")) if c]
    if cpus:
        info.cpu_model = cpus[0] + (f" (x{len(cpus)})" if len(cpus) > 1 else "")
    info.cpu_cores = data.get("cores")
    ram = data.get("ram_bytes")
    if isinstance(ram, (int, float)) and ram > 0:
        info.ram_mb = int(ram // (1024 * 1024))
    for d in _as_list(data.get("disks")):
        try:
            size, free = float(d["size"]), float(d["free"])
        except (KeyError, TypeError, ValueError):
            continue
        if size > 0:
            info.disks.append({"name": d.get("name"), "total_gb": size / 1024**3, "free_gb": free / 1024**3})
    info.mac_addresses = [m for m in _as_list(data.get("macs")) if m]
    boot = data.get("boot")
    if boot:
        try:
            started = datetime.fromisoformat(str(boot).replace("Z", "+00:00"))
            info.uptime_seconds = max(0, int(((now or datetime.now(timezone.utc)) - started).total_seconds()))
        except ValueError:
            pass
    return info


def _registry() -> dict:
    """Edition, build revision and 'restart pending' markers, straight from the registry."""
    out: dict = {}
    try:
        import winreg
    except ImportError:  # not Windows (unit tests, or running from source elsewhere)
        return out
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as key:
            for name in ("EditionID", "UBR", "CurrentBuildNumber"):
                try:
                    out[name] = winreg.QueryValueEx(key, name)[0]
                except OSError:
                    pass
    except OSError:
        pass
    pending = False
    for path in _REBOOT_KEYS:
        try:
            winreg.CloseKey(winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path))
            pending = True
        except OSError:
            pass
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager") as key:
            value = winreg.QueryValueEx(key, "PendingFileRenameOperations")[0]
            pending = pending or bool(value)
    except OSError:
        pass
    out["reboot_required"] = pending
    return out


def collect() -> SystemInfo:
    output = run_command(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", _SCRIPT], timeout=60
    )
    info = parse_cim(output)
    reg = _registry()
    info.os_edition = reg.get("EditionID")
    if reg.get("UBR") is not None and info.os_build and info.os_build.count(".") == 2:
        info.os_build = f"{info.os_build}.{reg['UBR']}"
    if info.os_build is None:
        info.os_build = platform.version() or None
    info.reboot_required = reg.get("reboot_required")
    return clean(info)
