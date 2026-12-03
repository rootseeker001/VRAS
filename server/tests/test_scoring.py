import pytest

from app.config import Settings
from app.services.scoring import compute_score, meets_threshold, severity_for

S = Settings(_env_file=None)  # defaults: 7 / 200 / 10, cut-offs 80 / 60 / 30


def test_formula_matches_the_spec():
    # cvss 5.0 -> 35, epss 0.1 -> 20, exploit -> 10  => 65
    assert compute_score(5.0, 0.1, True, S) == 65.0


def test_score_is_capped_at_100():
    assert compute_score(10.0, 0.97567, True, S) == 100.0


def test_missing_cvss_or_epss_count_as_zero():
    assert compute_score(None, None, False, S) == 0.0
    assert compute_score(None, 0.05, False, S) == 10.0
    assert compute_score(9.0, None, False, S) == 63.0


def test_exploit_flag_adds_ten_points():
    assert compute_score(4.0, 0.0, True, S) - compute_score(4.0, 0.0, False, S) == 10.0


@pytest.mark.parametrize(
    ("score", "label"),
    [(0, "LOW"), (29.99, "LOW"), (30, "MEDIUM"), (59.9, "MEDIUM"),
     (60, "HIGH"), (79.9, "HIGH"), (80, "CRITICAL"), (100, "CRITICAL")],
)  # fmt: skip
def test_severity_cutoffs(score, label):
    assert severity_for(score, S) == label


def test_a_plain_cvss_9_8_is_high_and_becomes_critical_with_real_world_signals():
    base = compute_score(9.8, 0.001, False, S)  # 68.8
    assert severity_for(base, S) == "HIGH"
    boosted = compute_score(9.8, 0.05, True, S)  # 68.6 + 10 + 10
    assert severity_for(boosted, S) == "CRITICAL"


def test_weights_are_configurable():
    custom = Settings(_env_file=None, w_cvss=10, w_epss=0, w_exploit=0)
    assert compute_score(7.5, 0.99, True, custom) == 75.0


def test_alert_threshold_ordering():
    assert meets_threshold("CRITICAL", "HIGH")
    assert meets_threshold("HIGH", "HIGH")
    assert not meets_threshold("MEDIUM", "HIGH")
