"""Distro fix data: grouping sibling packages, recognising the OS, parsing the trackers."""

import json
import uuid
from pathlib import Path

import pytest

from app.services.distro import Distro, drop_fixed, is_fixed, parse_distro, parse_fixes
from app.services.feeds import debian_tracker, kev, ubuntu_osv
from app.services.matcher import PackageRef, group_by_source

FIXTURES = Path(__file__).parent / "fixtures"


def ref(name, version="1.0-1", source="dpkg", src=None):
    return PackageRef(uuid.uuid4(), name, version, source, None, src)


# ------------------------------------------------------------------ grouping


def test_sibling_libraries_collapse_to_one_representative():
    ffmpeg_libs = [ref(n, "7:8.1.2-2+b3", src="ffmpeg") for n in ("libavcodec62", "libavformat62", "libswscale9")]
    reps = group_by_source(ffmpeg_libs)
    assert len(reps) == 1


def test_binary_named_like_its_source_is_the_representative():
    pkgs = [ref("libssl3t64", "3.0.13-1", src="openssl"), ref("openssl", "3.0.13-1"), ref("libssl-dev", "3.0.13-1", src="openssl")]
    (rep,) = group_by_source(pkgs)
    assert rep.name == "openssl"


def test_two_upstream_versions_of_one_source_stay_separate():
    old = ref("libavcodec62", "7:8.1.2-2+b3", src="ffmpeg")
    new = ref("libavcodec63", "7:9.0.2-3", src="ffmpeg")
    assert len(group_by_source([old, new])) == 2


def test_binnmu_rebuilds_of_the_same_upstream_group_together():
    a = ref("libfoo1", "1.2.3-4", src="foo")
    b = ref("foo-tools", "1.2.3-4+b1", src="foo")
    assert len(group_by_source([a, b])) == 1


def test_non_distro_packages_are_never_grouped():
    pkgs = [ref("requests", "2.31.0", "pip"), ref("urllib3", "2.0.0", "pip"), ref("linux_kernel", "6.1.0", "manual")]
    assert len(group_by_source(pkgs)) == 3


# ------------------------------------------------------------------ OS recognition


@pytest.mark.parametrize(
    "pretty_name,expected",
    [
        ("Ubuntu 22.04.3 LTS", Distro("ubuntu", ("22.04",))),
        ("Ubuntu 24.04 LTS", Distro("ubuntu", ("24.04",))),
        ("Debian GNU/Linux 12 (bookworm)", Distro("debian", ("bookworm",))),
        ("Debian GNU/Linux 13 (trixie)", Distro("debian", ("trixie",))),
        ("Debian GNU/Linux 11", Distro("debian", ("bullseye",))),
        ("Debian GNU/Linux forky/sid", Distro("debian", ("forky",))),
        ("Raspbian GNU/Linux 12 (bookworm)", Distro("debian", ("bookworm",))),
        ("Kali GNU/Linux Rolling", Distro("debian", ("sid", "forky", "trixie"))),
        ("Fedora Linux 40", None),
        ("Windows Server 2019", None),
        ("", None),
        (None, None),
    ],
)
def test_parse_distro(pretty_name, expected):
    assert parse_distro(pretty_name) == expected


# ------------------------------------------------------------------ is the finding fixed?


def test_parse_fixes_ignores_garbage():
    assert parse_fixes("bookworm=1.2-3|trixie=0|oops|=x|y=") == {"bookworm": "1.2-3", "trixie": "0"}


def test_installed_at_or_above_the_fix_is_patched():
    fixes = "22.04=7.81.0-1ubuntu1.16"
    assert is_fixed("7.81.0-1ubuntu1.16", fixes, ("22.04",))
    assert is_fixed("7.81.0-1ubuntu1.18", fixes, ("22.04",))
    assert not is_fixed("7.81.0-1ubuntu1.15", fixes, ("22.04",))


def test_fixed_version_zero_means_never_affected():
    assert is_fixed("0.0.1-1", "bookworm=0", ("bookworm",))


def test_other_releases_and_missing_entries_do_not_count():
    assert not is_fixed("9.9-9", "24.04=1.0-1", ("22.04",))
    assert not is_fixed("9.9-9", "", ("22.04",))


def test_rolling_release_uses_the_first_release_that_has_data():
    fixes = "bookworm=1.0-1|trixie=2.0-1"
    assert not is_fixed("1.5-1", fixes, ("sid", "forky", "trixie"))  # trixie fix (2.0-1) not reached
    assert is_fixed("2.0-1", fixes, ("sid", "forky", "trixie"))
    assert is_fixed("3.0-1", "sid=3.0-1|trixie=2.0-1", ("sid", "forky", "trixie"))


def test_drop_fixed_only_touches_dpkg_packages():
    curl = ref("curl", "7.81.0-1ubuntu1.18")
    pipy = ref("requests", "2.0", "pip")
    matches = {curl.id: {"CVE-1", "CVE-2"}, pipy.id: {"CVE-1"}}
    fixes = {("curl", "CVE-1"): "22.04=7.81.0-1ubuntu1.16", ("requests", "CVE-1"): "22.04=1.0"}
    kept, removed = drop_fixed({curl.id: curl, pipy.id: pipy}, matches, fixes, Distro("ubuntu", ("22.04",)))
    assert removed == 1
    assert kept == {curl.id: {"CVE-2"}, pipy.id: {"CVE-1"}}


def test_drop_fixed_removes_a_package_whose_findings_are_all_fixed():
    curl = ref("curl", "7.81.0-1ubuntu1.18")
    kept, removed = drop_fixed({curl.id: curl}, {curl.id: {"CVE-1"}}, {("curl", "CVE-1"): "22.04=0"}, Distro("ubuntu", ("22.04",)))
    assert kept == {} and removed == 1


# ------------------------------------------------------------------ Debian tracker


def test_debian_tracker_keeps_only_resolved_cves_in_known_releases():
    data = {
        "libwebp": {
            "CVE-2023-4863": {
                "releases": {
                    "bookworm": {"status": "resolved", "fixed_version": "1.2.4-0.2+deb12u1", "urgency": "high"},
                    "trixie": {"status": "resolved", "fixed_version": "1.3.2-0.4"},
                    "sid": {"status": "resolved", "fixed_version": "1.3.2-0.4"},
                    "bullseye": {"status": "open", "urgency": "high"},
                    "buster": {"status": "resolved", "fixed_version": "1.0-1"},  # end of life: ignored
                }
            },
            "TEMP-0000000-ABCDEF": {"releases": {"sid": {"status": "resolved", "fixed_version": "1-1"}}},
        },
        "gauche": {"CVE-2005-4443": {"releases": {"bookworm": {"status": "resolved", "fixed_version": "0"}}}},
        "unfixed": {"CVE-2024-0001": {"releases": {"sid": {"status": "open"}, "trixie": {"status": "undetermined"}}}},
    }
    rows = {(r.source_package, r.cve_id): r.fixes for r in debian_tracker.parse_tracker(data)}
    assert rows == {
        ("libwebp", "CVE-2023-4863"): "bookworm=1.2.4-0.2+deb12u1|sid=1.3.2-0.4|trixie=1.3.2-0.4",
        ("gauche", "CVE-2005-4443"): "bookworm=0",
    }


# ------------------------------------------------------------------ Ubuntu OSV records (real record in fixtures)


def test_ubuntu_record_skips_pro_and_reads_each_release():
    doc = json.loads((FIXTURES / "ubuntu_osv/osv/cve/2024/UBUNTU-CVE-2024-2398.json").read_text())
    (row,) = ubuntu_osv.parse_record(doc)
    assert (row.distro, row.source_package, row.cve_id) == ("ubuntu", "curl", "CVE-2024-2398")
    fixes = parse_fixes(row.fixes)
    assert fixes["22.04"] == "7.81.0-1ubuntu1.16"
    assert set(fixes) == {"20.04", "22.04", "24.04"}  # the Ubuntu Pro (ESM) entries are ignored


def test_ubuntu_record_with_no_fix_or_a_complex_range_is_left_alone():
    def doc(events):
        return {"id": "UBUNTU-CVE-2025-1", "affected": [
            {"package": {"ecosystem": "Ubuntu:22.04:LTS", "name": "x"}, "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}  # fmt: skip

    assert ubuntu_osv.parse_record(doc([{"introduced": "0"}])) == []  # still vulnerable
    assert ubuntu_osv.parse_record(doc([{"introduced": "0"}, {"fixed": "1"}, {"introduced": "2"}, {"fixed": "3"}])) == []
    assert len(ubuntu_osv.parse_record(doc([{"introduced": "0"}, {"fixed": "1"}]))) == 1


def test_ubuntu_directory_reader_applies_the_year_filter_and_ignores_notices():
    rows = list(ubuntu_osv.iter_rows(FIXTURES / "ubuntu_osv", min_year=2023))
    assert [r.cve_id for r in rows] == ["CVE-2024-2398"]  # the 2021 record and the USN are skipped
    assert [r.cve_id for r in ubuntu_osv.iter_rows(FIXTURES / "ubuntu_osv", min_year=2021)] == ["CVE-2021-0001", "CVE-2024-2398"]


def test_ubuntu_directory_reader_explains_a_missing_checkout(tmp_path):
    with pytest.raises(FileNotFoundError, match="ubuntu-security-notices"):
        list(ubuntu_osv.iter_rows(tmp_path, 2023))


# ------------------------------------------------------------------ CISA KEV (real catalog entries in fixtures)


def test_kev_parser_reads_the_real_catalog_shape():
    entries = {e.cve_id: e for e in kev.parse_kev(json.loads((FIXTURES / "kev_sample.json").read_text()))}
    assert {"CVE-2021-44228", "CVE-2023-4966"} <= set(entries)
    assert len(entries) == 4


def test_kev_parser_ignores_malformed_entries():
    doc = {"vulnerabilities": [{"cveID": "not-a-cve"}, {"cveID": " cve-2024-1234 "}, {}, {"cveID": "CVE-2024-1234"}]}
    assert [e.cve_id for e in kev.parse_kev(doc)] == ["CVE-2024-1234"]
    assert kev.parse_kev({}) == []
