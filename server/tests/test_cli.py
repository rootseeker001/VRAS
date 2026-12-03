"""The command line used by the scheduled sync."""

import pytest

from app import cli


def test_rescore_runs_against_the_database(database, capsys):
    assert cli.main(["rescore"]) == 0
    assert "rescored" in capsys.readouterr().out


def test_unknown_commands_are_rejected():
    with pytest.raises(SystemExit):
        cli.main(["sync", "bogus"])
    with pytest.raises(SystemExit):
        cli.main([])
