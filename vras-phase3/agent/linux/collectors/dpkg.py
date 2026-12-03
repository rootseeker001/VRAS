"""Debian/Ubuntu packages via dpkg-query."""
from __future__ import annotations

import shutil

from agent.shared.models import Package
from agent.shared.proc import run_command

# ${source:Package} is the name of the source package this binary was built from
# (equal to ${Package} when the two match).
_FORMAT = "${Package}\t${Version}\t${Status}\t${source:Package}\n"


def parse(output: str) -> list[Package]:
    packages = []
    for line in output.splitlines():
        parts = line.split("\t")
        if len(parts) != 4:
            continue
        name, version, status, source = parts
        # Skip removed-but-configured packages ("deinstall ok config-files", etc.)
        if status.strip() != "install ok installed":
            continue
        source = source.strip()
        packages.append(Package(name, version, "dpkg", None, source if source != name else None))
    return packages


def collect() -> list[Package]:
    if not shutil.which("dpkg-query"):
        return []
    out = run_command(["dpkg-query", "-W", f"-f={_FORMAT}"])
    return parse(out) if out else []
