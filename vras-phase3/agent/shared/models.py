"""Data shapes shared by the Linux and Windows agents.

Plain dataclasses (not Pydantic) on purpose: the agent ships as a single
executable, and fewer dependencies means a smaller binary and a smaller
supply-chain surface on every machine we install on.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

# Must match the CHECK constraint on installed_packages.install_source in schema.sql
VALID_SOURCES = frozenset({"dpkg", "rpm", "pip", "npm", "wmi", "registry", "manual"})

# Must match maxItems in api.yaml for POST /inventory
MAX_PACKAGES = 10_000

_MAX_FIELD_LEN = 255


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    install_source: str
    vendor: str | None = None
    # Upstream/source package name, only when it differs from `name`
    # (e.g. dpkg binary "libssl3t64" is built from source package "openssl").
    source_package: str | None = None

    def to_dict(self) -> dict:
        out = {
            "name": self.name,
            "version": self.version,
            "install_source": self.install_source,
        }
        if self.vendor:
            out["vendor"] = self.vendor
        if self.source_package:
            out["source_package"] = self.source_package
        return out


def clean(packages: Iterable[Package]) -> list[Package]:
    """Trim, validate, and de-duplicate collector output.

    Drops entries with an empty name/version or an unknown install_source
    (the server would reject the whole upload over a single bad row).
    """
    seen: set[tuple[str, str, str]] = set()
    result: list[Package] = []
    for pkg in packages:
        name = (pkg.name or "").strip()[:_MAX_FIELD_LEN]
        version = (pkg.version or "").strip()[:_MAX_FIELD_LEN]
        if not name or not version:
            continue
        if pkg.install_source not in VALID_SOURCES:
            continue
        key = (name.lower(), version, pkg.install_source)
        if key in seen:
            continue
        seen.add(key)
        vendor = (pkg.vendor or "").strip()[:_MAX_FIELD_LEN] or None
        source = (pkg.source_package or "").strip()[:_MAX_FIELD_LEN] or None
        if source and source.lower() == name.lower():
            source = None  # redundant: only send it when it adds information
        result.append(Package(name, version, pkg.install_source, vendor, source))
    return result
