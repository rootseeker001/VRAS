"""RHEL/CentOS/Fedora/SUSE packages via rpm."""
from __future__ import annotations

import shutil

from agent.shared.models import Package
from agent.shared.proc import run_command

_FORMAT = "%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\t%{SOURCERPM}\n"


def source_name(sourcerpm: str) -> str | None:
    """'openssl-3.0.7-24.el9.src.rpm' -> 'openssl' (None if unknown)."""
    sourcerpm = sourcerpm.strip()
    if sourcerpm in ("", "(none)") or not sourcerpm.endswith(".src.rpm"):
        return None
    stem = sourcerpm[: -len(".src.rpm")]
    parts = stem.rsplit("-", 2)  # name-version-release
    return parts[0] if len(parts) == 3 and parts[0] else None


def parse(output: str) -> list[Package]:
    packages = []
    for line in output.splitlines():
        parts = line.split("\t")
        if len(parts) != 4:
            continue
        name, version, vendor, sourcerpm = parts
        if name == "gpg-pubkey":  # pseudo-packages for imported GPG keys
            continue
        vendor = None if vendor.strip() in ("", "(none)") else vendor.strip()
        source = source_name(sourcerpm)
        packages.append(Package(name, version, "rpm", vendor, source if source != name else None))
    return packages


def collect() -> list[Package]:
    if not shutil.which("rpm"):
        return []
    out = run_command(["rpm", "-qa", "--queryformat", _FORMAT])
    return parse(out) if out else []
