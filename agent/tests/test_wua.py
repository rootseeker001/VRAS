"""Windows Update Agent reading: parsing the PowerShell JSON, rationing the check, and what is sent."""
import json
import time

from agent.shared import config, runner
from agent.shared.models import Package
from agent.shared.pending import PendingUpdate, UpdatesInfo
from agent.windows.collectors import updates as wu

SAMPLE = json.dumps(
    {
        "items": [
            {
                "id": "a1",
                "title": "2024-05 Cumulative Update for Windows 11 Version 23H2 for x64-based Systems (KB5037771)",
                "kb": ["5037771"],
                "severity": "Critical",
                "cves": ["CVE-2024-30051", "cve-2024-30040", "not-a-cve"],
                "categories": ["Security Updates", "Windows 11"],
                "reboot": True,
            },
            {
                "id": "a2",
                "title": "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602",
                "kb": ["2267602"],
                "severity": "",
                "cves": [],
                "categories": ["Definition Updates", "Microsoft Defender Antivirus"],
                "reboot": False,
            },
            {
                "id": "a3",
                "title": "Intel - Net - 22.0.0.1",
                "kb": [],
                "severity": "",
                "cves": [],
                "categories": ["Drivers"],
                "reboot": False,
            },
            {
                "id": "a4",
                "title": "Windows Malicious Software Removal Tool x64 - v5.125 (KB890830)",
                "kb": ["890830"],
                "severity": "",
                "cves": [],
                "categories": ["Update Rollups"],
                "reboot": False,
            },
            {
                "id": "a5",
                "title": "Feature update to Windows 11, version 24H2",
                "kb": [],
                "severity": None,
                "cves": [],
                "categories": ["Upgrades"],
                "reboot": True,
            },
        ]
    }
)


def test_parse_keeps_real_updates_and_skips_definitions_and_drivers():
    info = wu.parse_wua(SAMPLE)
    assert info.manager == "wua" and info.security_known is True
    names = {u.name for u in info.items}
    assert names == {"KB5037771", "KB890830", "Feature update to Windows 11, version 24H2"}


def test_security_flag_cves_and_severity():
    info = wu.parse_wua(SAMPLE)
    by = {u.name: u for u in info.items}
    cu = by["KB5037771"]
    assert cu.security and cu.severity == "Critical" and cu.reboot is True
    assert cu.cve_ids == ["CVE-2024-30040", "CVE-2024-30051"]  # normalised, sorted, junk dropped
    assert cu.title.endswith("(KB5037771)")
    assert not by["KB890830"].security and by["KB890830"].severity is None


def test_update_without_kb_uses_its_title_as_name():
    info = wu.parse_wua(SAMPLE)
    feat = next(u for u in info.items if u.name.startswith("Feature update"))
    assert feat.available_version == "update" and feat.reboot is True


def test_single_item_and_empty_answers():
    one = json.dumps({"items": {"title": "x (KB1234567)", "kb": "1234567", "severity": "Important", "cves": "CVE-2024-1111",
                                "categories": "Security Updates", "reboot": False}})
    info = wu.parse_wua(one)
    assert [u.name for u in info.items] == ["KB1234567"] and info.items[0].cve_ids == ["CVE-2024-1111"]
    # "checked, nothing pending" is an answer, not a failure
    empty = wu.parse_wua(json.dumps({"items": []}))
    assert empty is not None and empty.items == []
    assert wu.parse_wua(json.dumps({})).items == []


def test_garbage_means_unknown():
    for bad in (None, "", "   ", "Not JSON at all", "[1,2]", '"text"'):
        assert wu.parse_wua(bad) is None


def test_hostile_text_is_bounded():
    huge = json.dumps({"items": [{"title": "T" * 5000, "kb": ["12\n3"], "categories": [], "cves": ["CVE-2024-1"] * 100}]})
    info = wu.parse_wua(huge)
    u = info.items[0]
    assert len(u.title) == 300 and len(u.name) <= 200 and u.cve_ids == []


def test_to_dict_carries_windows_fields():
    d = PendingUpdate("KB1", "KB1", security=True, title="t", severity="Critical", cve_ids=["CVE-2024-1111"], reboot=False).to_dict()
    assert d["title"] == "t" and d["severity"] == "Critical" and d["cve_ids"] == ["CVE-2024-1111"] and d["reboot"] is False
    linux = PendingUpdate("vim", "2.0").to_dict()
    assert "title" not in linux and "cve_ids" not in linux and "reboot" not in linux


# ---------- rationing ----------

def test_collect_runs_the_search_then_waits_six_hours(tmp_path, monkeypatch):
    monkeypatch.setenv("VRAS_CONFIG", str(tmp_path / "agent.json"))
    calls = []

    def fake(args, timeout=120, **kw):
        calls.append(args[0])
        return SAMPLE

    monkeypatch.setattr(wu, "run_command", fake)
    assert wu.collect() is not None and calls == ["powershell.exe"]
    assert wu.collect() is None and len(calls) == 1  # asked recently: say nothing, the server keeps its answer
    assert wu.collect(force=True) is not None and len(calls) == 2  # a dry run always looks


def test_a_failed_search_is_retried_next_run(tmp_path, monkeypatch):
    monkeypatch.setenv("VRAS_CONFIG", str(tmp_path / "agent.json"))
    monkeypatch.setattr(wu, "run_command", lambda *a, **k: None)
    assert wu.collect() is None
    assert not (tmp_path / "last_update_check").exists()  # nothing recorded, so the next hourly run tries again
    monkeypatch.setattr(wu, "run_command", lambda *a, **k: SAMPLE)
    assert wu.collect() is not None


def test_due_again_after_six_hours_or_a_clock_set_back(tmp_path, monkeypatch):
    monkeypatch.setenv("VRAS_CONFIG", str(tmp_path / "agent.json"))
    now = time.time()
    wu._remember(now - wu.CHECK_EVERY_SECONDS - 5)
    assert wu._due(now)
    wu._remember(now + 3600)  # time-stamp in the future
    assert wu._due(now)
    wu._remember(now - 60)
    assert not wu._due(now)


def test_a_crash_is_contained(tmp_path, monkeypatch):
    monkeypatch.setenv("VRAS_CONFIG", str(tmp_path / "agent.json"))

    def boom(*a, **k):
        raise RuntimeError("com error")

    monkeypatch.setattr(wu, "run_command", boom)
    assert wu.collect() is None


def test_the_script_only_reads():
    s = wu._SCRIPT
    assert "CreateUpdateSearcher" in s and ".Search(" in s
    for forbidden in ("CreateUpdateDownloader", "CreateUpdateInstaller", "Download(", "Install(", "Hide", "Set-", "Remove-"):
        assert forbidden not in s


# ---------- runner ----------

def test_dry_run_forces_a_fresh_look_but_a_normal_run_does_not(monkeypatch, capsys):
    seen = []

    def collect(force=False):
        seen.append(force)
        return UpdatesInfo("wua", [PendingUpdate("KB1", "KB1", security=True)])

    pkgs = [Package("openssl", "3.0.2", "dpkg")]
    runner.main([lambda: pkgs], "windows", lambda: "Windows", argv=["run", "--dry-run"], updates=collect)
    assert seen == [True]
    assert json.loads(capsys.readouterr().out)["updates"]["manager"] == "wua"
    monkeypatch.setattr(config, "load", lambda: config.AgentConfig("https://x/api/v1", "a", "t"))
    monkeypatch.setattr(runner.client, "submit_inventory", lambda *a, **k: {"snapshot_id": "s"})
    runner.main([lambda: pkgs], "windows", lambda: "Windows", argv=["run"], updates=collect)
    assert seen == [True, False]


# ---- winget items alongside Windows Update (item 14) ----


def test_winget_upgrades_are_added_to_the_waiting_list(monkeypatch):
    from agent.shared.pending import PendingUpdate, UpdatesInfo
    from agent.windows import winget
    from agent.windows.collectors import updates

    monkeypatch.setattr(winget, "find_winget", lambda: "winget.exe")
    monkeypatch.setattr(winget, "list_upgrades", lambda exe: [winget.Row("Mozilla Firefox", "Mozilla.Firefox", "120.0", "121.0", "winget")])
    info = updates._with_winget(UpdatesInfo("wua", [PendingUpdate("KB5037771", "KB5037771", security=True)]))
    names = {i.name: i for i in info.items}
    assert set(names) == {"KB5037771", "Mozilla.Firefox"}
    ff = names["Mozilla.Firefox"]
    assert (ff.repo, ff.installed_version, ff.available_version, ff.security, ff.title) == ("winget", "120.0", "121.0", False, "Mozilla Firefox")


def test_winget_trouble_never_costs_the_windows_update_answer(monkeypatch):
    from agent.shared.pending import PendingUpdate, UpdatesInfo
    from agent.windows import winget
    from agent.windows.collectors import updates

    base = UpdatesInfo("wua", [PendingUpdate("KB1111", "KB1111")])
    monkeypatch.setattr(winget, "find_winget", lambda: None)
    assert updates._with_winget(base) is base
    monkeypatch.setattr(winget, "find_winget", lambda: "w")

    def boom(exe):
        raise RuntimeError("x")

    monkeypatch.setattr(winget, "list_upgrades", boom)
    assert updates._with_winget(base) is base


def test_the_windows_exe_entry_point_reports_updates_and_has_jobs():
    import agent.entry_windows as entry  # noqa: F401 - importing proves the names exist
    src = open(entry.__file__, encoding="utf-8").read()
    assert "updates=updates.collect" in src and "jobs=JOBS" in src
