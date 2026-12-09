import pytest

from seal_ot.scoring.scorer import Event, Observation, nis2_summary, report_error, score


def obs(**kw):
    base = dict(scenario="S1", config="hardened", seed=1, true_wh={"m": 100.0}, reported_wh={"m": 100.0},
                expected_readings=100, verifiable_readings=100, action_start_s=1000.0)
    base.update(kw)
    return Observation(**base)


def test_perfect_run_scores_100():
    r = score(obs(events=[Event(1003.0, "bad_signature")]))
    assert r["schema"] == "seal-ot.result/v1"
    assert r["score"] == 100.0
    assert r["metrics"]["detection"] == {"detected": True, "mechanism": "bad_signature"}
    assert r["nis2"] == ["h", "f"]


def test_undetected_tampering_scores_low():
    r = score(obs(config="baseline", reported_wh={"m": 90.0}, verifiable_readings=0))
    assert r["metrics"]["detection"]["detected"] is False
    assert r["normalised"] == {"detection": 0.0, "time_to_detect": 0.0, "evidence_complete": 0.0, "report_error": 0.0}
    assert r["score"] == 0.0


def test_events_before_the_action_do_not_count():
    r = score(obs(events=[Event(500.0, "seq_gap")]))
    assert r["metrics"]["detection"]["detected"] is False


def test_late_detection_scores_partially():
    r = score(obs(events=[Event(1000.0 + 5 + 595 / 2, "seq_gap")]))
    assert r["normalised"]["time_to_detect"] == pytest.approx(0.5)


def test_recovery_counts_duplicates_against_it():
    r = score(obs(scenario="S8", action_start_s=None, redelivery_expected=120, redelivered_unique=120, duplicates=6))
    assert r["metrics"]["recovery"] == pytest.approx(0.95)
    assert "detection" not in r["normalised"]


def test_report_error_is_relative_to_total_truth():
    assert report_error({"a": 100.0, "b": 300.0}, {"a": 90.0, "b": 310.0}) == pytest.approx(0.05)


def test_nis2_summary_averages_runs_per_point():
    results = [score(obs(events=[Event(1001.0, "x")])), score(obs(scenario="S2"))]
    s = nis2_summary(results)
    assert s["h"] == 100.0 and s["b"] == results[1]["score"]
    assert s["f"] == pytest.approx((100.0 + results[1]["score"]) / 2, abs=0.1)
