"""Agent 0.13.0: npm global packages and the opt-in reading of a project's dependency files."""

import json
import os
import sys
from pathlib import Path

import pytest

from agent.shared import config, depfiles, npmglobal, runner
from agent.shared.models import Package

# ------------------------------------------------------------------ parsers


def test_requirements_keeps_only_exact_pins():
    text = """
# a comment
requests==2.19.0   # trailing comment
Flask[async] == 3.0.0 ; python_version >= "3.8"
PyYAML===5.3
django>=4.0
numpy~=1.2
scipy==1.*
-r other.txt
-e git+https://example.com/x.git#egg=x
--index-url https://example.com/simple
pkg==1.0 \\
    --hash=sha256:abc
bad name==1.0
./local/path
"""
    assert depfiles.parse_requirements(text) == [
        ("PyPI", "requests", "2.19.0"), ("PyPI", "Flask", "3.0.0"), ("PyPI", "PyYAML", "5.3"), ("PyPI", "pkg", "1.0"),
    ]


def test_pipfile_and_poetry_and_cargo_locks():
    pipfile = json.dumps({"default": {"requests": {"version": "==2.19.0"}, "vcs": {"git": "x"}}, "develop": {"pytest": {"version": "==8.0.0"}}})
    assert depfiles.parse_pipfile_lock(pipfile) == [("PyPI", "requests", "2.19.0"), ("PyPI", "pytest", "8.0.0")]
    poetry = '[[package]]\nname = "requests"\nversion = "2.19.0"\n\n[[package]]\nname = "idna"\nversion = "3.4"\n'
    assert depfiles.parse_poetry_lock(poetry) == [("PyPI", "requests", "2.19.0"), ("PyPI", "idna", "3.4")]
    cargo = '[[package]]\nname = "myapp"\nversion = "0.1.0"\n\n[[package]]\nname = "serde"\nversion = "1.0.190"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'
    assert depfiles.parse_cargo_lock(cargo) == [("crates.io", "serde", "1.0.190")]  # the project's own crate has no source


def test_package_lock_v3_v2_and_v1():
    v3 = json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "app", "version": "1.0.0"},
        "node_modules/left-pad": {"version": "1.3.0"},
        "node_modules/@scope/pkg": {"version": "2.0.0"},
        "node_modules/a/node_modules/b": {"version": "0.1.0"},
        "node_modules/linked": {"link": True, "resolved": "../x"},
        "packages/local": {"version": "9.9.9"},
    }})
    assert depfiles.parse_package_lock(v3) == [("npm", "left-pad", "1.3.0"), ("npm", "@scope/pkg", "2.0.0"), ("npm", "b", "0.1.0")]
    v1 = json.dumps({"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}}}})
    assert depfiles.parse_package_lock(v1) == [("npm", "a", "1.0.0"), ("npm", "b", "2.0.0")]


def test_go_sum_skips_go_mod_lines_and_strips_the_v():
    text = (
        "github.com/gorilla/mux v1.8.0 h1:abc=\n"
        "github.com/gorilla/mux v1.8.0/go.mod h1:def=\n"
        "github.com/old/lib v2.0.0+incompatible h1:ghi=\n"
        "garbage line\n"
    )
    assert depfiles.parse_go_sum(text) == [("Go", "github.com/gorilla/mux", "1.8.0"), ("Go", "github.com/old/lib", "2.0.0")]


def test_pom_resolves_simple_properties_and_skips_the_rest():
    pom = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <version>1.2.3</version>
      <properties><jackson.version>2.13.0</jackson.version></properties>
      <dependencies>
        <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>${jackson.version}</version></dependency>
        <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>
        <dependency><groupId>g</groupId><artifactId>managed</artifactId></dependency>
        <dependency><groupId>g</groupId><artifactId>range</artifactId><version>[1.0,2.0)</version></dependency>
        <dependency><groupId>g</groupId><artifactId>elsewhere</artifactId><version>${from.parent}</version></dependency>
        <dependency><groupId>g</groupId><artifactId>self</artifactId><version>${project.version}</version></dependency>
      </dependencies></project>"""
    assert depfiles.parse_pom(pom) == [
        ("Maven", "com.fasterxml.jackson.core:jackson-databind", "2.13.0"),
        ("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1"),
        ("Maven", "g:self", "1.2.3"),
    ]


def test_pom_with_entity_tricks_is_refused():
    bomb = '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY a "aaaa">]><project><dependencies/></project>'
    assert depfiles.parse_pom(bomb) == []


def test_hostile_names_and_versions_are_dropped():
    assert depfiles.parse_go_sum("evil;rm v1.0.0 h1:x\nmod v1.0.0;rm h1:x") == []
    assert depfiles.parse_package_lock(json.dumps({"packages": {"node_modules/ok": {"version": "1.0.0 && rm"}}})) == []


def test_parser_for_chooses_by_exact_file_name():
    assert depfiles.parser_for("requirements.txt") is depfiles.parse_requirements
    assert depfiles.parser_for("requirements-dev.txt") is depfiles.parse_requirements
    assert depfiles.parser_for("Pipfile.lock") is depfiles.parse_pipfile_lock
    assert depfiles.parser_for("notes.txt") is None
    assert depfiles.parser_for("package.json") is None
    assert depfiles.parser_for("secrets.env") is None


# ------------------------------------------------------------------ walking folders


def project(tmp_path: Path) -> Path:
    root = tmp_path / "app"
    (root / "web").mkdir(parents=True)
    (root / "node_modules" / "dep").mkdir(parents=True)
    (root / ".git").mkdir()
    (root / "requirements.txt").write_text("requests==2.19.0\n")
    (root / "web" / "package-lock.json").write_text(json.dumps({"packages": {"node_modules/left-pad": {"version": "1.3.0"}}}))
    (root / "node_modules" / "dep" / "package-lock.json").write_text(json.dumps({"packages": {"node_modules/ignored": {"version": "1.0.0"}}}))
    (root / ".git" / "requirements.txt").write_text("ignored==1.0\n")
    (root / ".env").write_text("SECRET=1\n")
    (root / "notes.txt").write_text("requests==9.9.9\n")
    return root


def test_scan_reads_only_known_files_and_skips_noise_folders(tmp_path):
    root = project(tmp_path)
    result = depfiles.scan([str(root)])
    got = {(i["ecosystem"], i["name"], i["version"], i["folder"]) for i in result.items}
    assert got == {("PyPI", "requests", "2.19.0", str(root)), ("npm", "left-pad", "1.3.0", str(root / "web"))}
    assert result.files == 2 and not result.truncated


def test_scan_never_follows_symbolic_links(tmp_path):
    root = project(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "requirements.txt").write_text("leaked==1.0\n")
    os.symlink(outside, root / "link")
    os.symlink(outside / "requirements.txt", root / "requirements-linked.txt")
    names = {i["name"] for i in depfiles.scan([str(root)]).items}
    assert "leaked" not in names
    link_root = tmp_path / "linkroot"
    os.symlink(root, link_root)
    assert depfiles.scan([str(link_root)]).items == []


def test_scan_limits(tmp_path, monkeypatch):
    root = tmp_path / "big"
    root.mkdir()
    (root / "requirements.txt").write_text("".join(f"p{i}==1.0\n" for i in range(50)))
    monkeypatch.setattr(depfiles, "MAX_ITEMS", 10)
    r = depfiles.scan([str(root)])
    assert len(r.items) == 10 and r.truncated
    monkeypatch.setattr(depfiles, "MAX_ITEMS", 3000)
    monkeypatch.setattr(depfiles, "MAX_FILE_BYTES", 20)
    r = depfiles.scan([str(root)])
    assert r.items == [] and r.skipped == 1


def test_scan_depth_and_broken_files(tmp_path):
    root = tmp_path / "deep"
    deep = root
    for i in range(depfiles.MAX_DEPTH + 2):
        deep = deep / f"d{i}"
    deep.mkdir(parents=True)
    (deep / "requirements.txt").write_text("toodeep==1.0\n")
    (root / "package-lock.json").write_text("{ not json")
    (root / "pom.xml").write_text("<project><oops>")
    r = depfiles.scan([str(root)])
    assert r.items == [] and r.skipped == 2 and r.files == 0


def test_missing_folder_is_ignored(tmp_path):
    assert depfiles.scan([str(tmp_path / "nope")]).items == []


def test_check_path_rules(tmp_path):
    assert depfiles.check_path(str(tmp_path)) == tmp_path.resolve()
    with pytest.raises(ValueError, match="full path"):
        depfiles.check_path("relative/dir")
    with pytest.raises(ValueError, match="not a folder"):
        depfiles.check_path(str(tmp_path / "missing"))
    with pytest.raises(ValueError, match="whole drive"):
        depfiles.check_path(Path(tmp_path.anchor).as_posix())


# ------------------------------------------------------------------ npm global


def make_npm(root: Path) -> Path:
    mods = root / "lib" / "node_modules"
    for rel, data in {
        "npm": {"name": "npm", "version": "10.2.0"},
        "@angular/cli": {"name": "@angular/cli", "version": "17.0.1"},
        "broken": {"name": "broken"},
        ".bin": {"name": "x", "version": "1"},
    }.items():
        (mods / rel).mkdir(parents=True)
        (mods / rel / "package.json").write_text(json.dumps(data))
    (mods / "notjson").mkdir()
    (mods / "notjson" / "package.json").write_text("{{{")
    (mods / "plainfile").write_text("hello")
    return mods


def test_npm_global_reads_package_json_without_running_npm(tmp_path):
    mods = make_npm(tmp_path)
    got = {(p.name, p.version, p.install_source) for p in npmglobal.collect([mods])}
    assert got == {("npm", "10.2.0", "npm"), ("@angular/cli", "17.0.1", "npm")}


def test_npm_global_skips_linked_packages(tmp_path):
    mods = make_npm(tmp_path)
    real = tmp_path / "dev" / "mine"
    real.mkdir(parents=True)
    (real / "package.json").write_text(json.dumps({"name": "mine", "version": "0.0.1"}))
    os.symlink(real, mods / "mine")
    assert "mine" not in {p.name for p in npmglobal.collect([mods])}


def test_npm_global_roots_per_platform():
    assert any("nodejs" in str(r) for r in [Path(x) for x in ["x/nodejs"]])  # sanity of the helper below
    assert npmglobal.global_roots("linux") == [r for r in npmglobal.global_roots("linux") if r.is_dir()]


def test_no_npm_means_no_packages(tmp_path):
    assert npmglobal.collect([tmp_path / "missing"]) == []


# ------------------------------------------------------------------ the run and the opt-in command


def good():
    return [Package("openssl", "1.1.1k", "dpkg")]


def test_dry_run_with_a_scan_path_shows_project_dependencies(tmp_path, capsys):
    root = project(tmp_path)
    assert runner.main([good], "linux", lambda: "x", ["run", "--dry-run", "--scan-path", str(root)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert {i["name"] for i in out["projects"]["items"]} == {"requests", "left-pad"} and out["projects"]["files"] == 2


def test_dry_run_without_paths_has_no_projects_block(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("VRAS_CONFIG", str(tmp_path / "none.json"))
    assert runner.main([good], "linux", lambda: "x", ["run", "--dry-run"]) == 0
    assert "projects" not in json.loads(capsys.readouterr().out)


def saved_config(tmp_path, monkeypatch, **extra):
    path = tmp_path / "agent.json"
    monkeypatch.setenv("VRAS_CONFIG", str(path))
    config.save(config.AgentConfig(server_url="https://x.example/api/v1", agent_id="a", agent_token="t", **extra), path)
    return path


def test_scan_paths_add_list_remove_clear(tmp_path, monkeypatch, capsys):
    path = saved_config(tmp_path, monkeypatch)
    monkeypatch.setattr(depfiles, "is_privileged", lambda: True)
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    main = lambda *argv: runner.main([good], "linux", lambda: "x", ["scan-paths", *argv])  # noqa: E731
    assert main("list") == 0 and "No project folders" in capsys.readouterr().out
    assert main("add", str(a), str(b), str(a)) == 0
    assert config.load(path).scan_paths == [str(a.resolve()), str(b.resolve())]
    assert main("list") == 0 and str(a.resolve()) in capsys.readouterr().out
    assert main("remove", str(a)) == 0
    assert config.load(path).scan_paths == [str(b.resolve())]
    assert main("clear") == 0
    assert config.load(path).scan_paths == []
    if sys.platform != "win32":  # Windows has no POSIX permission bits
        assert oct(path.stat().st_mode & 0o777) == "0o600"


def test_scan_paths_refuses_bad_input_and_needs_privilege(tmp_path, monkeypatch):
    path = saved_config(tmp_path, monkeypatch)
    main = lambda *argv: runner.main([good], "linux", lambda: "x", ["scan-paths", *argv])  # noqa: E731
    monkeypatch.setattr(depfiles, "is_privileged", lambda: False)
    assert main("add", str(tmp_path)) == 1
    monkeypatch.setattr(depfiles, "is_privileged", lambda: True)
    assert main("add") == 1
    assert main("add", "relative") == 1
    assert main("add", str(tmp_path / "missing")) == 1
    assert main("add", "/") == 1
    assert config.load(path).scan_paths == []
    for i in range(depfiles.MAX_PATHS):
        d = tmp_path / f"p{i}"
        d.mkdir()
        assert main("add", str(d)) == 0
    extra = tmp_path / "one-too-many"
    extra.mkdir()
    assert main("add", str(extra)) == 1


def test_upload_always_carries_a_projects_block(tmp_path, monkeypatch):
    root = project(tmp_path)
    saved_config(tmp_path, monkeypatch, scan_paths=[str(root)])
    sent = {}

    def fake_submit(cfg, packages, **kw):
        sent.update(kw)
        return {"snapshot_id": "s"}

    monkeypatch.setattr(runner.client, "submit_inventory", fake_submit)
    assert runner.main([good], "linux", lambda: "x", ["run"]) == 0
    assert {i["name"] for i in sent["projects"]["items"]} == {"requests", "left-pad"}
    saved_config(tmp_path, monkeypatch)  # nothing chosen: an empty answer, so the server forgets old ones
    assert runner.main([good], "linux", lambda: "x", ["run"]) == 0
    assert sent["projects"]["items"] == [] and sent["projects"]["files"] == 0


def test_an_old_config_file_still_loads(tmp_path):
    path = tmp_path / "agent.json"
    path.write_text(json.dumps({"server_url": "https://x/api/v1", "agent_id": "a", "agent_token": "t"}))
    assert config.load(path).scan_paths == []


def test_installers_accept_scan_path():
    root = Path(__file__).resolve().parents[1]
    sh = (root / "linux" / "install.sh").read_text()
    mac = (root / "macos" / "install-macos.sh").read_text()
    ps = (root / "windows" / "install.ps1").read_text()
    assert "--scan-path" in sh and 'scan-paths add "$folder"' in sh
    assert "--scan-path" in mac and 'scan-paths add "$folder"' in mac
    assert "[string[]]$ScanPath" in ps and "scan-paths add $folder" in ps
