"""The command line used by the scheduled sync."""

import pytest

from app import cli


def test_rescore_runs_against_the_database(database, capsys):
    assert cli.main(["rescore"]) == 0
    assert "rescored" in capsys.readouterr().out


def test_ubuntu_sync_needs_a_data_directory(monkeypatch, capsys):
    monkeypatch.delenv("UBUNTU_OSV_DIR", raising=False)
    assert cli.main(["sync", "ubuntu"]) == 2
    assert "UBUNTU_OSV_DIR" in capsys.readouterr().err


def test_unknown_commands_are_rejected():
    with pytest.raises(SystemExit):
        cli.main(["sync", "bogus"])
    with pytest.raises(SystemExit):
        cli.main([])


def test_rhel_sync_needs_a_data_directory(monkeypatch, capsys):
    monkeypatch.delenv("RHEL_OSV_DIR", raising=False)
    assert cli.main(["sync", "rhel"]) == 2
    assert "RHEL_OSV_DIR" in capsys.readouterr().err


def test_osv_sync_runs_against_the_database_and_reports_what_it_did(database, capsys, monkeypatch):
    from app.services import webhooks

    async def nothing_to_ask(*a, **k):  # no machines have Python packages, so OSV must not even be called
        raise AssertionError("OSV was called")

    monkeypatch.setattr(webhooks, "request_json", nothing_to_ask)
    assert cli.main(["osv-sync"]) == 0
    assert "osv: asked about 0 package version(s)" in capsys.readouterr().out
