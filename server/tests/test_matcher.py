from collections import defaultdict
from uuid import uuid4

from app.services.matcher import (
    CpeRow,
    PackageRef,
    candidate_products,
    candidates_for,
    match_all,
    match_package,
)


def pkg(name, version, source="dpkg", vendor=None, source_package=None):
    return PackageRef(
        id=uuid4(),
        name=name,
        version=version,
        install_source=source,
        vendor=vendor,
        source_package=source_package,
    )


def row(cve, vendor, product, version="*", si=None, se=None, ei=None, ee=None):
    return CpeRow(cve, vendor, product, version, si, se, ei, ee)


def index(*rows):
    d = defaultdict(list)
    for r in rows:
        d[r.product].append(r)
    return d


def test_source_package_is_used_for_distro_binaries():
    p = pkg("libssl3t64", "3.0.13-0ubuntu3.4", source_package="openssl")
    cands = candidates_for(p)
    assert ("openssl", "openssl") in {(c.vendor, c.product) for c in cands}
    rows = index(row("CVE-X", "openssl", "openssl", ee="3.0.14"))
    assert match_package(p, rows) == {"CVE-X"}


def test_patched_upstream_version_is_not_flagged():
    p = pkg("openssl", "3.0.14-1")
    rows = index(row("CVE-X", "openssl", "openssl", ee="3.0.14"))
    assert match_package(p, rows) == set()


def test_exact_version_cpe_rows():
    p = pkg("log4j-core", "2.14.1", source="manual")
    rows = index(
        row("CVE-2021-44228", "apache", "log4j", version="2.14.1"),
        row("CVE-OTHER", "apache", "log4j", version="2.12.0"),
    )
    assert match_package(p, rows) == {"CVE-2021-44228"}


def test_range_with_both_bounds():
    rows = index(row("CVE-R", "apache", "log4j", si="2.0", ee="2.15.0"))
    assert match_package(pkg("log4j-core", "2.14.1", source="manual"), rows) == {"CVE-R"}
    assert match_package(pkg("log4j-core", "2.17.1", source="manual"), rows) == set()
    assert match_package(pkg("log4j-core", "1.2.17", source="manual"), rows) == set()


def test_not_applicable_rows_are_skipped():
    rows = index(row("CVE-NA", "openssl", "openssl", version="-"))
    assert match_package(pkg("openssl", "1.1.1k"), rows) == set()


def test_strict_alias_vendor_filters_other_vendors():
    # "apache2" maps to apache:http_server; a same-named product from another vendor must not match
    rows = index(
        row("CVE-GOOD", "apache", "http_server", ee="2.4.60"),
        row("CVE-BAD", "someone_else", "http_server", ee="2.4.60"),
    )
    assert match_package(pkg("apache2", "2.4.52-1ubuntu4.6"), rows) == {"CVE-GOOD"}


def test_generic_names_are_not_matched_without_a_vendor():
    p = pkg("server", "1.0")
    assert candidates_for(p) == []
    p2 = pkg("ab", "1.0")  # too short
    assert candidates_for(p2) == []


def test_version_suffix_and_prefix_variants():
    names = {c.product for c in candidates_for(pkg("python3-django", "3.2.12-2"))}
    assert "django" in names
    names = {c.product for c in candidates_for(pkg("postgresql-14", "14.9-0ubuntu0.22.04.1"))}
    assert "postgresql" in names
    names = {c.product for c in candidates_for(pkg("libfoo-dev", "1.0"))}
    assert "libfoo" in names


def test_windows_registry_names():
    firefox = pkg("Mozilla Firefox (x64 en-US)", "128.0", "registry", vendor="Mozilla")
    products = {c.product for c in candidates_for(firefox)}
    assert {"mozilla_firefox", "firefox"} <= products
    chrome = pkg("Google Chrome", "126.0.6478.127", "registry", vendor="Google LLC")
    assert "chrome" in {c.product for c in candidates_for(chrome)}
    zip7 = pkg("7-Zip 23.01 (x64)", "23.01", "registry", vendor="Igor Pavlov")
    assert "7-zip" in {c.product for c in candidates_for(zip7)}


def test_mac_apps_are_named_like_windows_programs_and_brew_like_packages():
    slack = pkg("Google Chrome", "126.0.6478.127", "app", vendor="Google")
    assert "chrome" in {c.product for c in candidates_for(slack)}
    openssl = pkg("openssl@3", "3.3.1", "brew")
    assert "openssl" in {c.product for c in candidates_for(openssl)}
    wget = pkg("wget", "1.24.5_1", "brew")
    assert "wget" in {c.product for c in candidates_for(wget)}


def test_kernel_and_windows_marker():
    kernel = pkg("linux_kernel", "5.15.0-91-generic", source="manual")
    rows = index(row("CVE-K", "linux", "linux_kernel", ee="5.15.100"))
    assert match_package(kernel, rows) == {"CVE-K"}
    assert candidates_for(pkg("microsoft-windows", "10.0.19045", "manual")) == []


def test_match_all_returns_only_packages_with_findings():
    a = pkg("openssl", "1.1.1k")
    b = pkg("bash", "5.1-6ubuntu1")
    rows = index(row("CVE-A", "openssl", "openssl", ee="1.1.1n"))
    result = match_all([a, b], rows)
    assert result == {a.id: {"CVE-A"}}


def test_candidate_products_collects_every_lookup_name():
    products = candidate_products(
        [pkg("libssl3t64", "3.0.13", source_package="openssl"), pkg("curl", "7.81.0")]
    )
    assert {"openssl", "curl", "libssl3t64"} <= products
