from agent.shared.models import Package, clean


def test_clean_drops_empty_and_invalid():
    pkgs = [
        Package("", "1.0", "dpkg"),
        Package("ok", "", "dpkg"),
        Package("ok", "1.0", "snap"),  # not an allowed install_source
        Package("  keep  ", " 2.0 ", "dpkg"),
    ]
    assert clean(pkgs) == [Package("keep", "2.0", "dpkg")]


def test_clean_dedupes_case_insensitively_on_name():
    pkgs = [Package("OpenSSL", "1.1.1k", "dpkg"), Package("openssl", "1.1.1k", "dpkg")]
    assert len(clean(pkgs)) == 1


def test_same_name_different_version_is_kept():
    pkgs = [Package("python3", "3.10.6", "dpkg"), Package("python3", "3.11.2", "dpkg")]
    assert len(clean(pkgs)) == 2


def test_to_dict_omits_missing_vendor():
    assert "vendor" not in Package("a", "1", "pip").to_dict()
    assert Package("a", "1", "rpm", "Red Hat").to_dict()["vendor"] == "Red Hat"


def test_source_package_is_sent_only_when_it_adds_information():
    assert Package("libssl3t64", "1", "dpkg", None, "openssl").to_dict()["source_package"] == "openssl"
    assert "source_package" not in Package("openssl", "1", "dpkg").to_dict()
    # clean() drops a redundant source_package (same as name, ignoring case) and blanks
    out = clean([
        Package("OpenSSL", "1", "dpkg", None, "openssl"),
        Package("libssl3t64", "1", "dpkg", None, "  openssl  "),
        Package("zlib1g", "1", "dpkg", None, "   "),
    ])
    assert [p.source_package for p in out] == [None, "openssl", None]


def test_long_fields_are_truncated():
    out = clean([Package("x" * 400, "1", "pip")])
    assert len(out[0].name) == 255
