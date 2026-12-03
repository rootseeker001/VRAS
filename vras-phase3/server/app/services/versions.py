"""Software version handling for CVE matching.

Two jobs:
  1. upstream_version(): turn a distro version ("1:1.1.1w-0+deb11u1") into the
     upstream version NVD talks about ("1.1.1w").
  2. compare_versions(): order two versions, including OpenSSL-style letters
     ("1.1.1k" < "1.1.1w") and pre-releases ("2.0.0-rc1" < "2.0.0").

Known limit: a general-purpose comparator can't be perfect for every project's
numbering scheme. It handles the common cases; the tests list what is covered.
"""

import re
from functools import lru_cache

_TOKEN = re.compile(r"\d+|[a-z]+")

# Words that mean "before the release". (Single letters like the "a" in
# OpenSSL's 1.0.2a are NOT here: for OpenSSL they mean "after".)
_PRERELEASE = {"alpha", "beta", "rc", "pre", "preview", "dev", "snapshot", "milestone", "cr"}


def upstream_version(version: str, install_source: str) -> str:
    """Strip packaging noise (epoch, distro revision, +dfsg...) from a version."""
    v = version.strip()
    if install_source == "dpkg":
        v = re.sub(r"^\d+:", "", v)  # epoch: 1:1.1.1w -> 1.1.1w
        if "-" in v:
            v = v.rsplit("-", 1)[0]  # Debian revision after the last hyphen
        v = re.sub(r"[.+~-](?:dfsg|ds|repack|orig)\w*$", "", v)  # 1.2.11.dfsg -> 1.2.11
        v = re.split(r"[+~]", v, maxsplit=1)[0]  # 1.2.3+really1.2.4 -> 1.2.3
    elif install_source == "rpm":
        v = re.sub(r"^\d+:", "", v)
        if "-" in v:
            v = v.split("-", 1)[0]  # agent sends VERSION-RELEASE
    elif install_source in ("pip", "npm"):
        v = v.split("+", 1)[0]  # local version label: 2.1.0+cpu -> 2.1.0
    elif install_source == "manual":
        # e.g. kernel release "5.15.0-91-generic" -> "5.15.0"; "1.1.1k" stays as is
        m = re.match(r"\d+(?:\.\d+)*[a-z]?", v.lower())
        if m:
            v = m.group(0)
    return v.lstrip("vV")


@lru_cache(maxsize=65536)
def _tokens(version: str) -> tuple:
    return tuple(int(t) if t.isdigit() else t for t in _TOKEN.findall(version.lower()))


def _cmp_token(x, y) -> int:
    xi, yi = isinstance(x, int), isinstance(y, int)
    if xi and yi:
        return (x > y) - (x < y)
    if xi:  # number vs word: the number side is the later release
        return 1
    if yi:
        return -1
    xp, yp = x in _PRERELEASE, y in _PRERELEASE
    if xp != yp:
        return -1 if xp else 1
    return (x > y) - (x < y)


def compare_versions(a: str, b: str) -> int:
    """Return -1, 0 or 1 like a classic comparator."""
    ta, tb = _tokens(a), _tokens(b)
    for x, y in zip(ta, tb, strict=False):
        c = _cmp_token(x, y)
        if c:
            return c
    if len(ta) == len(tb):
        return 0
    longer_is_a = len(ta) > len(tb)
    rest = (ta if longer_is_a else tb)[min(len(ta), len(tb)) :]
    first = rest[0]
    if isinstance(first, str) and first in _PRERELEASE:
        longer_wins = -1  # 2.0.0-rc1 is before 2.0.0
    elif all(isinstance(t, int) and t == 0 for t in rest):
        return 0  # 1.0 == 1.0.0
    else:
        longer_wins = 1  # 1.1.1k is after 1.1.1; 2.0.1 is after 2.0
    return longer_wins if longer_is_a else -longer_wins


def version_in_range(
    version: str,
    start_including: str | None = None,
    start_excluding: str | None = None,
    end_including: str | None = None,
    end_excluding: str | None = None,
) -> bool:
    if start_including and compare_versions(version, start_including) < 0:
        return False
    if start_excluding and compare_versions(version, start_excluding) <= 0:
        return False
    if end_including and compare_versions(version, end_including) > 0:
        return False
    if end_excluding and compare_versions(version, end_excluding) >= 0:
        return False
    return True
