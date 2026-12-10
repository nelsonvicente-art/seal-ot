import json
import pathlib

from seal_ot.runner import load_scenario, run_scenario
from seal_ot.scoring.report_html import build
from seal_ot.truth.model import load_site

SITE = pathlib.Path(__file__).parent.parent / "site" / "site.yaml"


def test_report_page_carries_scores_scenarios_and_limits(tmp_path):
    site = load_site(SITE)
    for config in ("baseline", "hardened"):
        r = run_scenario(site, {**load_scenario("S1"), "polls": 20}, config, tmp_path / "work", speed=60)
        (tmp_path / f"S1-{config}.json").write_text(json.dumps(r))
    page = build(tmp_path)
    assert page.startswith("<!DOCTYPE html>") and "</html>" in page
    assert "S1" in page and "Value changed in transit" in page
    assert "signature no longer verified" in page  # hardened detection in plain words
    assert "(h)" in page and "(f)" in page  # NIS2 points of S1
    assert "not a compliance certificate" in page
    assert "<script" not in page  # self-contained, nothing executable


def test_text_from_results_is_escaped(tmp_path):
    fake = {"schema": "seal-ot.result/v1", "scenario": "S1", "config": "baseline", "seed": "<b>x</b>",
            "metrics": {"detection": {"detected": False, "mechanism": None}, "time_to_detect_s": None,
                        "evidence_complete": 0.0, "report_error": 0.1, "recovery": None, "loss_disclosed": None},
            "normalised": {}, "score": 0.0, "nis2": ["h"], "events": []}
    (tmp_path / "S1-baseline.json").write_text(json.dumps(fake))
    page = build(tmp_path)
    assert "<b>x</b>" not in page and "&lt;b&gt;x&lt;/b&gt;" in page


def test_custom_scenario_ids_are_found(tmp_path):
    from seal_ot.scoring.summary import summarise
    fake = {"schema": "seal-ot.result/v1", "scenario": "X1", "config": "hardened", "seed": 1,
            "metrics": {"detection": {"detected": True, "mechanism": "bad_signature"}, "time_to_detect_s": 1.0,
                        "evidence_complete": 1.0, "report_error": 0.0, "recovery": None, "loss_disclosed": None},
            "normalised": {}, "score": 90.0, "nis2": [], "events": []}
    (tmp_path / "X1-hardened.json").write_text(json.dumps(fake))
    assert "X1" in build(tmp_path)
    assert summarise(tmp_path)["runs"][0]["scenario"] == "X1"


def test_only_expected_events_count_as_detection():
    from seal_ot.scoring.scorer import Event, Observation, metrics
    obs = Observation(scenario="S2", config="hardened", seed=1, true_wh={"a": 1.0}, reported_wh={"a": 1.0},
                      expected_readings=10, verifiable_readings=10, action_start_s=0.0,
                      events=[Event(5.0, "energy_balance"), Event(9.0, "seq_gap")], expected=["seq_gap"])
    m = metrics(obs)
    assert m["detection"] == {"detected": True, "mechanism": "seq_gap"} and m["time_to_detect_s"] == 9.0
    assert m["unrelated_events"] == 1
    obs.events = [Event(5.0, "energy_balance")]
    assert metrics(obs)["detection"]["detected"] is False


def test_outcome_says_what_became_of_the_attack():
    from seal_ot.scoring.report_html import outcome
    def r(detected, mech=None, **extra):
        return {"metrics": {"detection": {"detected": detected, "mechanism": mech}, **extra}}
    assert "lost and declared" in outcome("S2", r(True, "seq_gap"))
    assert "under dispute" in outcome("S7", r(True, "energy_balance"))
    assert "not detected" in outcome("S1", r(False))
    assert outcome("S0", r(False)).startswith("no attack")


def test_four_parts_keep_detection_apart_from_residual_impact():
    from seal_ot.scoring.report_html import four_parts
    s2 = {"metrics": {"detection": {"detected": True, "mechanism": "seq_gap"}, "time_to_detect_s": 1.0,
                      "evidence_complete": 0.93, "report_error": 0.001, "peak_error": 0.077}}
    detection, containment, recovery, residual = four_parts("S2", s2, 0.004)
    assert detection.startswith("yes") and "cannot be undone" in containment
    assert recovery.startswith("not recovered") and "peak error 7.7% (control 0.4%)" in residual


def test_detection_must_name_the_attacked_device_and_fall_in_the_attack_period():
    from seal_ot.scoring.scorer import Event, Observation, metrics
    def obs(events, **kw):
        return Observation(scenario="S3", config="hardened", seed=1, true_wh={"a": 1.0}, reported_wh={"a": 1.0},
                           expected_readings=10, verifiable_readings=10, action_start_s=60.0, events=events,
                           expected=["seq_replayed"], target_devices={"meter-grid"}, action_end_s=240.0, **kw)
    assert metrics(obs([Event(70.0, "seq_replayed", device="pdu-b")]))["detection"]["detected"] is False
    assert metrics(obs([Event(900.0, "seq_replayed", device="meter-grid")]))["detection"]["detected"] is False
    m = metrics(obs([Event(65.0, "seq_replayed", device="pdu-b"), Event(70.0, "seq_replayed", device="meter-grid")]))
    assert m["detection"]["detected"] is True and m["time_to_detect_s"] == 10.0 and m["unrelated_events"] == 1


def test_scenario_targets_and_period():
    from seal_ot.runner import load_scenario
    from seal_ot.scoring.evaluate import action_end, target_devices
    site = load_site(SITE)
    assert target_devices(site, load_scenario("S7")) == {"inv-1"}
    assert target_devices(site, load_scenario("S3")) == {"meter-grid"}
    assert target_devices(site, load_scenario("S8")) is None and target_devices(site, load_scenario("S5")) is None
    assert action_end(load_scenario("S3"), 60.0) == 60.0 + 120 + 60 and action_end(load_scenario("S1"), 60.0) is None
