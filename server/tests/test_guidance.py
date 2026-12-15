"""Guided remediation (Phase 2): the rules behind "what to do, what could break, how to check it"."""

from datetime import date

import pytest

from app.deps import API_KEY_ROUTES
from app.services import guidance
from app.services.actions import build_actions
from tests.helpers import add_member
from tests.test_groups import call, fleet
from tests.test_tickets import first_action, row


def guide_for(rows, **_):
    out = build_actions(rows)
    return guidance.build((out["actions"] or out["no_fix"])[0])


def one(name="widget", source="dpkg", installed="1.0", fixed="2.0", **kw):
    return guide_for([row(name=name, install_source=source, version=installed, fixed_version=fixed, **kw)])


@pytest.mark.parametrize(
    ("name", "key"),
    [
        ("linux", "kernel"), ("linux-image-5.15.0-91-generic", "kernel"), ("kernel-core", "kernel"),
        ("libc6", "libc"), ("glibc", "libc"), ("grub-pc", "bootloader"), ("systemd", "systemd"),
        ("openssh-server", "ssh"), ("openssl", "crypto"), ("libssl3", "crypto"), ("gnutls", "crypto"),
        ("nginx", "web"), ("apache2", "web"), ("postgresql-14", "database"), ("redis-server", "database"),
        ("docker-ce", "container"), ("openjdk-17-jre", "java"), ("Java 8 Update 301", "java"),
        ("Mozilla Firefox (x64 en-US)", "browser"), ("Google Chrome", "browser"), ("firefox", "browser"),
        ("python3.10", "runtime"), ("nodejs", "runtime"), ("postfix", "mail"), ("sudo", "sudo"),
        ("Microsoft Visual C++ 2015-2022 Redistributable (x64)", "redistributable"), ("TeamViewer", "remote"),
        ("networkmanager", "network"), ("ufw", "network"),
    ],
)  # fmt: skip
def test_known_kinds_of_package_are_recognised(name, key):
    family = guidance.family_for(name)
    assert family is not None and family.key == key, name


@pytest.mark.parametrize("name", ["knowledge-base", "javascript-common", "operator-tools", "widget", "curl", "tree", "7-Zip"])
def test_other_packages_are_not_forced_into_a_family(name):
    assert guidance.family_for(name) is None


def test_a_kernel_update_says_restart_and_keep_a_way_back():
    g = one("linux-image-5.15.0-91-generic")
    assert g.restart == "reboot" and g.family == "Operating system kernel" and g.risk in ("medium", "high")
    assert "Plan a machine restart" in g.headline
    assert any("uname -r" in v.text for v in g.verify) and any("fallback" in c for c in g.could_break)


def test_a_database_is_high_risk_and_tells_you_to_back_up_first():
    g = one("postgresql-14")
    assert g.risk == "high" and g.restart == "service"
    assert any("Back up" in b for b in g.before) and any("major version" in c for c in g.could_break)


def test_an_unknown_package_gets_a_careful_generic_answer():
    g = one("tree")
    assert g.family is None and g.risk == "low" and g.restart == "none"
    assert any("any update can change behaviour" in c for c in g.could_break)
    assert g.steps[1].command == "sudo apt-get update && sudo apt-get install --only-upgrade tree"


def test_a_library_is_recognised_by_its_name_on_linux_only():
    g = one("libfoo1")
    assert g.family == "Shared library" and g.restart == "service"
    assert one("libfoo1", source="pip").family is None  # a Python package called libfoo is not a system library


def test_cisa_listing_puts_the_deadline_and_urgency_first():
    g = one("tree", in_kev=True, kev_due=date(2026, 12, 25), ransomware=True)
    assert g.headline.startswith("Attackers are already using this flaw. CISA's date for fixing it is 2026-12-25. Do this first.")
    assert "ransomware" in g.headline


def test_several_machines_means_do_one_first():
    many = guide_for([row(f"web-{i:02d}", name="tree", install_source="dpkg") for i in range(6)])
    assert any("6 machines" in n and "Policies page" in n for n in many.notes)
    two = guide_for([row("a", name="tree", install_source="dpkg"), row("b", name="tree", install_source="dpkg")])
    assert any("2 machines" in n and "do one first" in n for n in two.notes)


def test_nothing_to_install_gives_mitigation_not_commands():
    g = guide_for([row(name="widget", fixed=None)])
    assert "no fix" in g.headline.lower() and g.restart == "none"
    assert all(s.command is None for s in g.steps + g.verify) and len(g.steps) >= 3
    assert any("remove it" in s.text for s in g.steps)


def test_python_and_node_packages_need_the_application_restarted_and_pinned():
    pip = one("requests", source="pip", installed="2.0.0", fixed="2.31.0", fix_source="upstream")
    assert pip.restart == "service" and any("requirements.txt" in n for n in pip.notes)
    assert pip.verify[0].command == "python3 -m pip show requests"
    assert 'python3 -m pip install "requests==2.0.0"' in pip.rollback[0]
    npm = one("lodash", source="npm", installed="4.0.0", fixed="4.17.21")
    assert any("package-lock.json" in n for n in npm.notes) and "npm ci" in npm.rollback[0]


def test_each_way_of_installing_has_its_own_check_and_way_back():
    deb = one("tree", source="dpkg", installed="1:2.0-1~ubuntu1")
    assert deb.verify[0].command == "dpkg-query -W tree" and "apt-get install tree=1:2.0-1~ubuntu1" in deb.rollback[0]
    rpm = one("tree", source="rpm")
    assert rpm.verify[0].command == "rpm -q tree" and "dnf downgrade tree" in rpm.rollback[0]
    win = one("Some App", source="registry")
    assert win.verify[0].command == 'winget list --name "Some App"'
    assert all("bring" in r or "Uninstall" in r or "vulnerability" in r for r in win.rollback)
    brew = one("jq", source="brew")
    assert brew.verify[0].command == "brew list --versions jq"
    assert all("Going back brings the vulnerability back" in g.rollback[-1] for g in (deb, rpm, win, brew))


def test_hostile_names_and_versions_never_reach_a_command():
    for source in ("dpkg", "rpm", "pip", "npm", "brew", "registry"):
        g = one("x; rm -rf /", source=source, installed="1.0; reboot")
        commands = [s.command for s in g.steps + g.verify if s.command]
        assert commands == [], (source, commands)
        text = " ".join(g.rollback + g.notes)
        assert "rm -rf" not in text and "reboot" not in text.replace("Restart the machine", "")
    g = one("tree", source="dpkg", installed="1.0 && reboot")  # a good name with a hostile installed version
    assert "reboot" not in " ".join(g.rollback) and "apt-get install tree=" not in " ".join(g.rollback)


def test_tickets_mention_the_restart_to_plan_for():
    from app.services import tickets

    out = build_actions([row(name="linux-image-5.15.0-91-generic", install_source="dpkg")])
    assert "**Plan for:** Restart the machine afterwards." in tickets.build(out["actions"][0], "Acme", None).body


# ------------------------------------------------------------------ the API


async def test_the_guide_endpoint_serves_everyone_and_matches_the_card(client, db):
    admin, *_ = await fleet(client, db)
    a = await first_action(client, admin)
    assert a["install_source"] == "dpkg" and a["os_type"] == "linux"
    viewer = await add_member(db, admin.org_id, "viewer")
    g = await call(client, viewer, "GET", f"/actions/{a['key']}/guide", 200)
    assert g["restart"] == "none" and g["risk"] == "low" and g["family"] is None
    assert g["steps"][1]["command"] == a["fix_command"]
    assert g["verify"][0]["command"] == "dpkg-query -W curl"
    assert any("Going back brings the vulnerability back" in r for r in g["rollback"])
    gone = await call(client, admin, "GET", "/actions/deadbeef0000/guide", 404)
    assert gone["code"] == "ACTION_NOT_FOUND"


def test_api_keys_stay_out_of_the_guide_route():
    assert not any("guide" in route for route in API_KEY_ROUTES)


def test_a_source_package_with_no_binary_of_its_own_checks_and_rolls_back_the_binary_that_was_updated():
    """Kali's `brotli` source builds `libbrotli1`: `dpkg-query -W brotli` finds nothing, and 1.2.0-4 is not the binary's version."""
    g = guide_for([row(name="libbrotli1", source_package="brotli", install_source="dpkg", version="1.2.0-4+b2",
                       source_version="1.2.0-4", fixed_version="1.2.0-4.1")])  # fmt: skip
    assert g.steps[1].command.endswith("--only-upgrade libbrotli1")
    assert g.verify[0].command == "dpkg-query -W libbrotli1"
    assert "apt list -a libbrotli1" in g.rollback[0] and "libbrotli1=<version" in g.rollback[0]


def test_windows_advice_says_what_to_do_when_winget_finds_several_matches():
    win = one("Microsoft Edge", source="registry", installed="159.0", fixed="160.0")
    assert any("--id <Id> --exact" in n for n in win.notes)


def test_a_windows_driver_gets_no_winget_command_and_driver_advice():
    g = one("Realtek High Definition Audio Driver", source="registry", installed="6.0.1.7989", fixed="6.0.9433.1")
    assert g.family == "Windows driver or firmware"
    assert all(s.command is None for s in g.steps) and any("Optional updates" in s.text for s in g.steps)
    assert not any("Update selected now" in s.text for s in g.steps)
    assert any("restore point" in b for b in g.before)
    assert guide_for([row(name="Realtek High Definition Audio Driver", install_source="registry", version="6.0.1", fixed_version="6.0.9")])  # builds


def test_linux_firmware_packages_are_ordinary_packages():
    g = one("firmware-linux-free", source="dpkg", installed="1.0", fixed="2.0")
    assert g.family != "Windows driver or firmware"
    assert g.steps[1].command == "sudo apt-get update && sudo apt-get install --only-upgrade firmware-linux-free"
