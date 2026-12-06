"""Updates a package manager says are waiting, reported next to the package list (read-only).

A collector returns None when it could not find out (no supported package manager, or the command failed):
the server then keeps what it knew. An UpdatesInfo with no items is a real answer: "checked, nothing pending".
"""
from __future__ import annotations

from dataclasses import dataclass, field

MAX_ITEMS = 1000  # what the server accepts per machine; the true totals are sent as well when we cut


@dataclass
class PendingUpdate:
    name: str
    available_version: str
    installed_version: str | None = None
    arch: str | None = None
    security: bool = False
    repo: str | None = None
    # Windows Update only: the update's title, Microsoft's severity label, the CVEs Microsoft says it fixes,
    # and whether installing it needs a restart.
    title: str | None = None
    severity: str | None = None
    cve_ids: list[str] = field(default_factory=list)
    reboot: bool | None = None

    def to_dict(self) -> dict:
        out = {"name": self.name, "available_version": self.available_version, "security": self.security}
        for key in ("installed_version", "arch", "repo", "title", "severity"):
            value = getattr(self, key)
            if value:
                out[key] = value
        if self.cve_ids:
            out["cve_ids"] = list(self.cve_ids)
        if self.reboot is not None:
            out["reboot"] = self.reboot
        return out


@dataclass
class UpdatesInfo:
    manager: str  # apt | dnf | yum | wua (Windows Update Agent)
    items: list[PendingUpdate] = field(default_factory=list)
    security_known: bool = True  # False: the package manager could not say which updates are security fixes

    def to_dict(self) -> dict:
        # Security fixes first, so a cut list keeps the ones that matter most.
        ordered = sorted(self.items, key=lambda u: (not u.security, u.name, u.arch or ""))
        out: dict = {
            "manager": self.manager,
            "items": [u.to_dict() for u in ordered[:MAX_ITEMS]],
            "security_known": self.security_known,
        }
        if len(ordered) > MAX_ITEMS:
            out["total"] = len(ordered)
            out["security_total"] = sum(1 for u in ordered if u.security)
        return out
