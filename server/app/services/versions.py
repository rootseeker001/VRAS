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


# ---------------------------------------------------------------- Debian / Ubuntu versions
#
# Distro security trackers state fixes as full package versions
# ("1:8.1.2-2+deb13u1"), so comparing them needs dpkg's real ordering rules
# (epoch, '~' sorts before everything, letters before symbols), not the
# generic comparator above.


def _dpkg_order(c: str) -> int:
    if c == "":
        return 0
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _dpkg_cmp_part(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        # Non-digit run: compare character by character with dpkg's order
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _dpkg_order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            bc = _dpkg_order(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if ac != bc:
                return -1 if ac < bc else 1
            i += 1
            j += 1
        # Digit run: compare numerically (ignoring leading zeros)
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        first_diff = 0
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first_diff:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return -1 if first_diff < 0 else 1
    return 0


def _dpkg_split(version: str) -> tuple[int, str, str]:
    v = version.strip()
    epoch = 0
    if ":" in v:
        head, rest = v.split(":", 1)
        if head.isdigit():
            epoch, v = int(head), rest
    if "-" in v:
        upstream, revision = v.rsplit("-", 1)
    else:
        upstream, revision = v, ""
    return epoch, upstream, revision


def dpkg_compare(a: str, b: str) -> int:
    """Compare two Debian/Ubuntu package versions like `dpkg --compare-versions`. -1, 0 or 1."""
    ea, ua, ra = _dpkg_split(a)
    eb, ub, rb = _dpkg_split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _dpkg_cmp_part(ua, ub) or _dpkg_cmp_part(ra, rb)
