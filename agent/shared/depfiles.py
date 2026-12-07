"""Dependency files of the owner's own projects (agent 0.13.0, opt-in).

Off unless the owner names folders ('vras-agent scan-paths add /srv/app'). Then, once an hour, the agent looks in those
folders and nowhere else for a few well-known files, reads them and sends the package names and versions in them.

Rules, all read-only:
  * only files with these exact names: requirements*.txt, Pipfile.lock, poetry.lock, package-lock.json, go.sum, pom.xml,
    Cargo.lock; nothing else is opened;
  * only inside the opted-in folders, at most MAX_DEPTH levels down; symbolic links are never followed; folders that hold
    other people's code (node_modules, .git, virtual environments, build output) are skipped;
  * a file bigger than MAX_FILE_BYTES is skipped; at most MAX_FILES files and MAX_ITEMS entries are sent (the rest is
    dropped and `truncated` says so);
  * nothing is run: no pip, npm, go or mvn, no package is downloaded, versions are read as written. Only exact, pinned
    versions count (requirements.txt needs `==`; a range such as `>=2` is not a version, so it is left out).
"""
from __future__ import annotations

import json
import logging
import os
import re
import tomllib
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

log = logging.getLogger("vras.depfiles")

MAX_DEPTH = 6
MAX_FILE_BYTES = 5_000_000
MAX_FILES = 100
MAX_ITEMS = 3000
MAX_PATHS = 20

SKIP_DIRS = frozenset({
    "node_modules", ".git", ".hg", ".svn", "venv", ".venv", "env", ".env", "site-packages", "__pycache__",
    "target", "vendor", "dist", "build", ".tox", ".cache", ".idea", ".gradle", ".next",
})

# ecosystem names as OSV.dev spells them
PYPI, NPM, GO, MAVEN, CRATES = "PyPI", "npm", "Go", "Maven", "crates.io"

_NAME = re.compile(r"^@?[A-Za-z0-9][A-Za-z0-9._@/:+~-]{0,213}$")
_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+!~-]{0,127}$")
_REQ_LINE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9][A-Za-z0-9._+!-]*)\s*$")
_REQ_FILE = re.compile(r"^requirements[A-Za-z0-9._-]*\.txt$", re.IGNORECASE)

Dep = tuple[str, str, str]  # (ecosystem, name, version)


def _ok(eco: str, name: object, version: object) -> Dep | None:
    if not isinstance(name, str) or not isinstance(version, str):
        return None
    name, version = name.strip(), version.strip()
    if not _NAME.match(name) or not _VERSION.match(version):
        return None
    return eco, name, version


# ------------------------------------------------------------------ parsers (text in, dependencies out)


def parse_requirements(text: str) -> list[Dep]:
    out = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].split(";", 1)[0]
        line = re.split(r"\s+--", line, maxsplit=1)[0].strip().rstrip("\\").strip()
        if not line or line.startswith("-"):
            continue
        m = _REQ_LINE.match(line)
        if m and "*" not in m.group(2):
            dep = _ok(PYPI, m.group(1), m.group(2))
            if dep:
                out.append(dep)
    return out


def parse_pipfile_lock(text: str) -> list[Dep]:
    data = json.loads(text)
    out = []
    for section in ("default", "develop"):
        for name, info in (data.get(section) or {}).items():
            version = info.get("version", "") if isinstance(info, dict) else ""
            if isinstance(version, str) and version.startswith("=="):
                dep = _ok(PYPI, name, version[2:])
                if dep:
                    out.append(dep)
    return out


def _toml_packages(text: str, eco: str, *, registry_only: bool = False) -> list[Dep]:
    out = []
    for pkg in tomllib.loads(text).get("package", []):
        if not isinstance(pkg, dict) or (registry_only and not pkg.get("source")):
            continue
        dep = _ok(eco, pkg.get("name"), pkg.get("version"))
        if dep:
            out.append(dep)
    return out


def parse_poetry_lock(text: str) -> list[Dep]:
    return _toml_packages(text, PYPI)


def parse_cargo_lock(text: str) -> list[Dep]:
    return _toml_packages(text, CRATES, registry_only=True)  # the project's own crates have no source


def parse_package_lock(text: str) -> list[Dep]:
    data = json.loads(text)
    out = []
    packages = data.get("packages")
    if isinstance(packages, dict):  # lockfile version 2 and 3
        for path, info in packages.items():
            if not path or not isinstance(info, dict) or info.get("link") or "node_modules/" not in path:
                continue
            name = path.rsplit("node_modules/", 1)[1]
            dep = _ok(NPM, info.get("name") or name, info.get("version"))
            if dep:
                out.append(dep)
        return out

    def walk(deps: object, depth: int = 0) -> None:  # lockfile version 1
        if not isinstance(deps, dict) or depth > 30:
            return
        for name, info in deps.items():
            if isinstance(info, dict):
                dep = _ok(NPM, name, info.get("version"))
                if dep:
                    out.append(dep)
                walk(info.get("dependencies"), depth + 1)

    walk(data.get("dependencies"))
    return out


def parse_go_sum(text: str) -> list[Dep]:
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) != 3 or parts[1].endswith("/go.mod"):
            continue
        version = parts[1][1:] if parts[1].startswith("v") else parts[1]
        dep = _ok(GO, parts[0], version.removesuffix("+incompatible"))
        if dep:
            out.append(dep)
    return out


def parse_pom(text: str) -> list[Dep]:
    if re.search(r"<!(DOCTYPE|ENTITY)", text, re.IGNORECASE):
        return []  # entity tricks (billion laughs, external entities) have no place in a build file we only read
    root = ET.fromstring(text)

    def local(tag: str) -> str:
        return tag.rsplit("}", 1)[-1]

    def child(el: ET.Element, name: str) -> str:
        for c in el:
            if local(c.tag) == name:
                return (c.text or "").strip()
        return ""

    props: dict[str, str] = {}
    for el in root:
        if local(el.tag) == "properties":
            for p in el:
                props[local(p.tag)] = (p.text or "").strip()
    parent_version = ""
    for el in root:
        if local(el.tag) == "parent":
            parent_version = child(el, "version")
    project_version = child(root, "version") or parent_version
    props["project.version"] = props["version"] = project_version

    def resolve(value: str) -> str:
        for _ in range(3):
            value = re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m.group(1), m.group(0)), value)
        return value

    out = []
    for el in root.iter():
        if local(el.tag) != "dependency":
            continue
        group, artifact = resolve(child(el, "groupId")), resolve(child(el, "artifactId"))
        version = resolve(child(el, "version"))
        if "${" in group + artifact + version or any(ch in version for ch in "[](),"):
            continue  # not a single known version (a property from elsewhere, or a range)
        dep = _ok(MAVEN, f"{group}:{artifact}", version)
        if dep:
            out.append(dep)
    return out


PARSERS: dict[str, Callable[[str], list[Dep]]] = {
    "pipfile.lock": parse_pipfile_lock,
    "poetry.lock": parse_poetry_lock,
    "cargo.lock": parse_cargo_lock,
    "package-lock.json": parse_package_lock,
    "go.sum": parse_go_sum,
    "pom.xml": parse_pom,
}


def parser_for(filename: str) -> Callable[[str], list[Dep]] | None:
    if _REQ_FILE.match(filename):
        return parse_requirements
    return PARSERS.get(filename.lower())


# ------------------------------------------------------------------ finding and reading the files


@dataclass
class ProjectScan:
    items: list[dict] = field(default_factory=list)  # {"ecosystem", "name", "version", "folder"}
    files: int = 0
    truncated: bool = False
    skipped: int = 0  # files that were too big or could not be read

    def to_dict(self) -> dict:
        return {"items": self.items, "files": self.files, "truncated": self.truncated, "skipped": self.skipped}


def _manifests(root: Path) -> Iterable[Path]:
    stack = [(root, 0)]
    while stack:
        folder, depth = stack.pop()
        try:
            entries = sorted(os.scandir(folder), key=lambda e: e.name)
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if depth < MAX_DEPTH and entry.name not in SKIP_DIRS:
                        stack.append((Path(entry.path), depth + 1))
                elif entry.is_file(follow_symlinks=False) and parser_for(entry.name):
                    yield Path(entry.path)
            except OSError:
                continue


def scan(paths: Iterable[str]) -> ProjectScan:
    result = ProjectScan()
    seen: set[tuple[str, str, str, str]] = set()
    for raw in list(paths)[:MAX_PATHS]:
        root = Path(raw)
        if not root.is_dir() or root.is_symlink():
            continue
        for manifest in _manifests(root):
            if result.files >= MAX_FILES:
                result.truncated = True
                return result
            parse = parser_for(manifest.name)
            try:
                if manifest.stat().st_size > MAX_FILE_BYTES:
                    result.skipped += 1
                    continue
                deps = parse(manifest.read_text(encoding="utf-8", errors="replace"))  # type: ignore[misc]
            except (OSError, ValueError, ET.ParseError, tomllib.TOMLDecodeError, RecursionError):
                result.skipped += 1
                continue
            result.files += 1
            folder = str(manifest.parent)[:300]
            for eco, name, version in deps:
                key = (eco, name, version, folder)
                if key in seen:
                    continue
                if len(result.items) >= MAX_ITEMS:
                    result.truncated = True
                    return result
                seen.add(key)
                result.items.append({"ecosystem": eco, "name": name, "version": version, "folder": folder})
    return result


# ------------------------------------------------------------------ the owner's choice of folders


def is_privileged() -> bool:
    if hasattr(os, "geteuid"):
        return os.geteuid() == 0
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        return False


def check_path(raw: str) -> Path:
    """The folder as it will be stored, or a ValueError saying why it cannot be used."""
    p = Path(raw).expanduser()
    if not p.is_absolute():
        raise ValueError(f"{raw!r} is not a full path. Give the whole folder path, for example /srv/app.")
    if not p.is_dir():
        raise ValueError(f"{raw!r} is not a folder on this machine.")
    p = p.resolve()
    if p == Path(p.anchor):
        raise ValueError("Choose the project's own folder, not a whole drive or '/'.")
    return p
