"""Group machines by operating system for the dashboard's OS filter.

One place decides which families a machine belongs to, so the Risks filter (server side) and the
Machines list / filter options (which the dashboard reads from /machines) can never disagree.
A machine can be in several families: Kali is "kali", "debian_based" and "linux".
"""

from __future__ import annotations

FAMILIES = ("windows", "linux", "macos", "debian_based", "ubuntu", "kali", "debian", "redhat")

_DEBIAN_BASED = ("debian", "ubuntu", "kali", "raspbian", "raspberry pi os", "linux mint", "pop!_os", "devuan")
_REDHAT = ("red hat", "rhel", "centos", "rocky", "almalinux", "alma linux", "fedora", "oracle linux")


def families(os_type: str | None, os_version: str | None) -> list[str]:
    """Every family a machine belongs to, in FAMILIES order."""
    kind = (os_type or "").lower()
    name = (os_version or "").lower()
    found: set[str] = set()
    if kind in ("windows", "linux", "macos"):
        found.add(kind)
    if kind == "linux":
        if any(d in name for d in _DEBIAN_BASED):
            found.add("debian_based")
        if "ubuntu" in name:
            found.add("ubuntu")
        if "kali" in name:
            found.add("kali")
        if name.startswith("debian"):
            found.add("debian")
        if any(d in name for d in _REDHAT):
            found.add("redhat")
    return [f for f in FAMILIES if f in found]
