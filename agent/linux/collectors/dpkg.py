"""Debian/Ubuntu packages via dpkg-query."""
from __future__ import annotations

import shutil

from agent.shared.models import Package
from agent.shared.proc import run_command

# ${source:Package} is the name of the source package this binary was built from
# (equal to ${Package} when the two match).
# ${source:Version} is that source package's version (equal to ${Version} for most packages).
_FORMAT = "${Package}\t${Version}\t${Status}\t${source:Package}\t${source:Version}\n"


def parse(output: str) -> list[Package]:
    packages = []
    for line in output.splitlines():
        parts = line.split("\t")
        if len(parts) == 4:  # output of an older format string
            parts.append("")
        if len(parts) != 5:
            continue
        name, version, status, source, source_version = parts
        # Skip removed-but-configured packages ("deinstall ok config-files", etc.)
        if status.strip() != "install ok installed":
            continue
        source = source.strip()
        source_version = source_version.strip()
        packages.append(
            Package(
                name,
                version,
                "dpkg",
                None,
                source if source != name else None,
                source_version if source_version and source_version != version else None,
            )
        )
    return packages


def collect() -> list[Package]:
    if not shutil.which("dpkg-query"):
        return []
    out = run_command(["dpkg-query", "-W", f"-f={_FORMAT}"])
    return parse(out) if out else []
