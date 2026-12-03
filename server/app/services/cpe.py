"""Parsing CPE 2.3 names, e.g. cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*"""

import re
from dataclasses import dataclass

_SPLIT = re.compile(r"(?<!\\):")  # split on ':' that is not escaped with a backslash
_UNESCAPE = re.compile(r"\\(.)")


@dataclass(frozen=True)
class Cpe:
    part: str  # a = application, o = operating system, h = hardware
    vendor: str
    product: str
    version: str  # "*" = any/see ranges, "-" = not applicable
    update: str


def _clean(field: str) -> str:
    return _UNESCAPE.sub(r"\1", field)


def parse_cpe23(uri: str) -> Cpe | None:
    """Return the parts we need, or None if this is not a CPE 2.3 string."""
    if not uri.startswith("cpe:2.3:"):
        return None
    parts = _SPLIT.split(uri)
    if len(parts) < 6 or parts[2] not in ("a", "o", "h"):
        return None
    return Cpe(
        part=parts[2],
        vendor=_clean(parts[3]).lower(),
        product=_clean(parts[4]).lower(),
        version=_clean(parts[5]),
        update=_clean(parts[6]) if len(parts) > 6 else "*",
    )
