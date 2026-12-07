import pytest

from app.services.cpe import parse_cpe23
from app.services.versions import compare_versions, dpkg_compare, upstream_version, version_in_range


@pytest.mark.parametrize(
    ("raw", "source", "expected"),
    [
        ("1:1.1.1w-0+deb11u1", "dpkg", "1.1.1w"),
        ("3.0.13-0ubuntu3.4", "dpkg", "3.0.13"),
        ("2.4.52-1ubuntu4.6", "dpkg", "2.4.52"),
        ("1.2.11.dfsg-2ubuntu9.2", "dpkg", "1.2.11"),
        ("2.14.1", "dpkg", "2.14.1"),
        ("1.1.1k-12.el8", "rpm", "1.1.1k"),
        ("1:2.0.5-3.fc38", "rpm", "2.0.5"),
        ("2.1.0+cpu", "pip", "2.1.0"),
        ("v1.2.3", "npm", "1.2.3"),
        ("5.15.0-91-generic", "manual", "5.15.0"),
        ("1.1.1k", "manual", "1.1.1k"),
        ("10.0.19041.1", "registry", "10.0.19041.1"),
        ("3.2.1_1", "brew", "3.2.1"),
        ("1.1.1w", "brew", "1.1.1w"),
        ("126.0.6478.127", "app", "126.0.6478.127"),
    ],
)
def test_upstream_version(raw, source, expected):
    assert upstream_version(raw, source) == expected


@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [
        ("1.1.1k", "1.1.1w", -1),   # OpenSSL letters
        ("1.1.1", "1.1.1k", -1),    # letter release is after the bare version
        ("2.9", "2.10", -1),        # numeric, not alphabetical
        ("2.14.1", "2.15.0", -1),
        ("2.0.0-rc1", "2.0.0", -1), # pre-release is before the release
        ("2.0.0", "2.0.0-beta2", 1),
        ("1.0", "1.0.0", 0),
        ("3.0.13", "3.0.13", 0),
        ("2.0.1", "2.0", 1),
        ("1.0.2a", "1.0.2", 1),
        ("10.0.19041", "10.0.9", 1),
    ],
)  # fmt: skip
def test_compare_versions(a, b, expected):
    assert compare_versions(a, b) == expected
    assert compare_versions(b, a) == -expected


def test_range_boundaries():
    # affected: >= 2.0-beta9 and < 2.15.0   (the Log4Shell range, roughly)
    kw = {"start_including": "2.0", "end_excluding": "2.15.0"}
    assert version_in_range("2.14.1", **kw)
    assert version_in_range("2.0", **kw)
    assert not version_in_range("2.15.0", **kw)
    assert not version_in_range("1.2.17", **kw)


def test_range_excluding_start_and_including_end():
    kw = {"start_excluding": "1.0", "end_including": "1.5"}
    assert not version_in_range("1.0", **kw)
    assert version_in_range("1.5", **kw)
    assert not version_in_range("1.5.1", **kw)


def test_no_bounds_means_every_version():
    assert version_in_range("0.0.1")


def test_parse_cpe23_basic():
    c = parse_cpe23("cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*")
    assert (c.part, c.vendor, c.product, c.version) == ("a", "openssl", "openssl", "1.1.1k")


def test_parse_cpe23_handles_escapes_and_case():
    c = parse_cpe23(r"cpe:2.3:a:Notepad-Plus-Plus:notepad\+\+:*:*:*:*:*:*:*:*")
    assert c.product == "notepad++"
    assert c.vendor == "notepad-plus-plus"
    c2 = parse_cpe23(r"cpe:2.3:a:vendor:my\:product:1.0:*:*:*:*:*:*:*")
    assert c2.product == "my:product"


def test_parse_cpe23_rejects_junk():
    assert parse_cpe23("cpe:/a:openssl:openssl") is None  # old 2.2 format
    assert parse_cpe23("nonsense") is None
    assert parse_cpe23("cpe:2.3:x:a:b:c") is None


# ---------------------------------------------------------------- dpkg ordering


@pytest.mark.parametrize(
    "a,b,expected",
    [
        ("1.0", "1.0", 0),
        ("1.0-1", "1.0-2", -1),
        ("2.0", "10.0", -1),  # numeric, not alphabetical
        ("1:0.5", "2.0", 1),  # a higher epoch always wins
        ("0:1.0", "1.0", 0),  # missing epoch is 0
        ("1.0~rc1", "1.0", -1),  # tilde sorts before everything, even the end
        ("1.0-1~bpo12+1", "1.0-1", -1),
        ("7:8.1.2-2+b3", "7:8.1.2-2", 1),  # binNMU rebuild is newer
        ("1.2.3-1ubuntu1", "1.2.3-1", 1),
        ("1.0a", "1.0", 1),  # letters sort after the end
        ("1.0-0.2+deb12u1", "1.0-0.2", 1),
        ("7.81.0-1ubuntu1.18", "7.81.0-1ubuntu1.16", 1),
        ("7.81.0-1ubuntu1.16", "7.81.0-1ubuntu1.16", 0),
        ("3.0.2-0ubuntu1.9", "3.0.2-0ubuntu1.10", -1),  # 9 < 10 numerically
        ("1.0+dfsg-1", "1.0-1", 1),
        ("1.00", "1.0", 0),  # leading zeros are ignored
    ],
)
def test_dpkg_compare(a, b, expected):
    assert dpkg_compare(a, b) == expected
    assert dpkg_compare(b, a) == -expected
