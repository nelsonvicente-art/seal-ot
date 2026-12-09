import pathlib

import pytest

from seal_ot.runner import load_scenario, run_scenario
from seal_ot.truth.model import load_site

SITE = pathlib.Path(__file__).parent.parent / "site" / "site.yaml"


@pytest.mark.parametrize("scenario,mechanism", [
    ("S1", "bad_signature"), ("S2", "seq_gap"), ("S3", "seq_replayed"),
    ("S4", "unknown_key"), ("S6", "report_bad_signature"),
])
def test_hardened_detects_and_baseline_does_not(scenario, mechanism, tmp_path):
    site, sc = load_site(SITE), load_scenario(scenario)
    base = run_scenario(site, sc, "baseline", tmp_path, speed=30)
    hard = run_scenario(site, sc, "hardened", tmp_path, speed=30)
    assert base["truth"] and hard["truth"], "the scenario action must have run"
    assert base["metrics"]["detection"]["detected"] is False
    assert hard["metrics"]["detection"] == {"detected": True, "mechanism": mechanism}
    assert hard["metrics"]["report_error"] < 0.01
    assert hard["score"] > base["score"] + 50
    assert hard["schema"] == "seal-ot.result/v1" and hard["nis2"]


def test_s1_baseline_reports_less_energy_than_was_used(tmp_path):
    r = run_scenario(load_site(SITE), load_scenario("S1"), "baseline", tmp_path, speed=30)
    assert r["metrics"]["report_error"] > 0.03


def test_s8_hardened_redelivers_everything_and_baseline_loses_it(tmp_path):
    site, sc = load_site(SITE), load_scenario("S8")
    base = run_scenario(site, sc, "baseline", tmp_path, speed=60)
    hard = run_scenario(site, sc, "hardened", tmp_path, speed=60)
    assert base["metrics"]["recovery"] == 0.0
    c = hard["collector"]
    assert c["queued"] > 0 and c["redelivered"] == c["queued"]
    assert c["gaps"] == 0 and c["rejected"] == 0 and c["undelivered"] == 0
    assert hard["metrics"]["recovery"] == 1.0 and hard["metrics"]["evidence_complete"] == 1.0
    assert hard["nis2"] == ["c"]
