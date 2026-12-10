import pathlib

import pytest

from seal_ot.runner import load_scenario, run_scenario
from seal_ot.truth.model import load_site, power_w

SITE = pathlib.Path(__file__).parent.parent / "site" / "site.yaml"


@pytest.mark.parametrize("scenario,mechanism,network", [
    ("S1", "bad_signature", False), ("S3", "seq_replayed", False),
    ("S4", "unknown_key", True), ("S6", "report_bad_signature", True),
    ("S1", "bad_signature", True), ("S10", "bundle_bad_signature", False),
])
def test_hardened_detects_and_baseline_does_not(scenario, mechanism, network, tmp_path):
    site, sc = load_site(SITE), load_scenario(scenario)
    base = run_scenario(site, sc, "baseline", tmp_path, speed=30, network=network)
    hard = run_scenario(site, sc, "hardened", tmp_path, speed=30, network=network)
    assert base["truth"] and hard["truth"], "the scenario action must have run"
    assert base["metrics"]["detection"]["detected"] is False
    assert hard["metrics"]["detection"] == {"detected": True, "mechanism": mechanism}
    assert hard["metrics"]["report_error"] < 0.01
    assert hard["score"] > base["score"] + 50
    assert hard["schema"] == "seal-ot.result/v1" and hard["nis2"]


def test_s1_baseline_reports_less_energy_than_was_used(tmp_path):
    r = run_scenario(load_site(SITE), load_scenario("S1"), "baseline", tmp_path, speed=30)
    assert r["metrics"]["report_error"] > 0.03


def test_s2_hides_the_peak_and_only_the_hardened_report_says_so(tmp_path):
    site, sc = load_site(SITE), load_scenario("S2")
    base = run_scenario(site, sc, "baseline", tmp_path, speed=60, network=True)
    hard = run_scenario(site, sc, "hardened", tmp_path, speed=60, network=True)
    true_peak = max(power_w(site, "hall-a", t) for t in range(int(base["truth"][0]["ts_s"]), int(base["truth"][-1]["ts_s"])))
    assert base["peak_w"]["bmc-a"] <= 16000 < true_peak  # the peak is gone from the baseline report
    assert base["metrics"]["loss_disclosed"] == 0.0 and base["metrics"]["detection"]["detected"] is False
    assert hard["metrics"]["detection"] == {"detected": True, "mechanism": "seq_gap"}
    assert hard["metrics"]["loss_disclosed"] == 1.0  # every dropped reading is declared as missing
    assert hard["ingest"]["missing_readings"] == len(hard["truth"]) > 0
    assert hard["score"] > base["score"] + 50


@pytest.mark.parametrize("network", [False, True])
def test_s8_hardened_redelivers_everything_and_baseline_loses_it(network, tmp_path):
    site, sc = load_site(SITE), load_scenario("S8")
    base = run_scenario(site, sc, "baseline", tmp_path, speed=60, network=network)
    hard = run_scenario(site, sc, "hardened", tmp_path, speed=60, network=network)
    assert base["metrics"]["recovery"] == 0.0 and base["collector"]["lost"] > 0
    assert base["metrics"]["loss_disclosed"] == 0.0
    c = hard["collector"]
    assert c["queued"] > 0 and c["redelivered"] == c["queued"] and c["undelivered"] == 0
    assert hard["ingest"]["rejected"] == 0 and hard["ingest"]["missing_readings"] == 0
    assert hard["metrics"]["recovery"] == 1.0 and hard["metrics"]["evidence_complete"] == 1.0
    assert hard["nis2"] == ["c"]


def test_s0_control_run_has_no_events_and_matches_the_truth(tmp_path):
    from seal_ot.scoring.summary import summarise

    site, sc = load_site(SITE), load_scenario("S0")
    sc = {**sc, "polls": 30}
    for config in ("baseline", "hardened"):
        r = run_scenario(site, sc, config, tmp_path, speed=60, network=True)
        assert r["truth"] == [] and r["events"] == []
        assert r["metrics"]["report_error"] < 0.01
        assert r["nis2"] == []
        (tmp_path / f"S0-{config}.json").write_text(__import__("json").dumps(r))
    s = summarise(tmp_path)
    assert [(x["scenario"], x["config"]) for x in s["runs"]] == [("S0", "baseline"), ("S0", "hardened")]


def test_hardened_results_carry_a_bundle_that_verifies_with_its_own_keys(tmp_path):
    from seal_ot.evidence import verify

    site, sc = load_site(SITE), {**load_scenario("S0"), "polls": 10}
    run_scenario(site, sc, "hardened", tmp_path, speed=60)
    d = tmp_path / "S0-hardened"
    args = [str(d / "bundle.json"), "--key-file", str(d / "collector.key.pub"), "--key-file", str(d / "operator.key.pub")]
    assert verify.main(args) == 0
    bundle = __import__("json").loads((d / "bundle.json").read_text())
    bundle["records"][3]["power_w"] += 5
    (d / "tampered.json").write_text(__import__("json").dumps(bundle))
    assert verify.main([str(d / "tampered.json")] + args[1:]) == 1


@pytest.mark.parametrize("scenario", ["S7", "S9"])
def test_a_device_lying_at_the_source_is_caught_by_the_energy_balance(scenario, tmp_path):
    site, sc = load_site(SITE), load_scenario(scenario)
    base = run_scenario(site, sc, "baseline", tmp_path, speed=60, network=True)
    hard = run_scenario(site, sc, "hardened", tmp_path, speed=60, network=True)
    assert any(t["action"] == "device_scale" for t in hard["truth"])
    assert base["metrics"]["detection"]["detected"] is False
    assert hard["metrics"]["detection"] == {"detected": True, "mechanism": "energy_balance"}
    # The lie is signed at the source, so the report stays wrong even when it is detected.
    assert hard["metrics"]["report_error"] > 0.03
    assert hard["ingest"]["rejected"] == 0


def test_s5_clock_skew_is_caught_by_the_two_clocks_and_hurts_the_baseline_windows(tmp_path):
    site, sc = load_site(SITE), load_scenario("S5")
    base = run_scenario(site, sc, "baseline", tmp_path, speed=60, network=True)
    hard = run_scenario(site, sc, "hardened", tmp_path, speed=60, network=True)
    assert base["metrics"]["detection"]["detected"] is False and base["metrics"]["report_error"] > 0.2
    assert hard["metrics"]["detection"] == {"detected": True, "mechanism": "clock_skew"}
    assert hard["metrics"]["report_error"] < 0.01
