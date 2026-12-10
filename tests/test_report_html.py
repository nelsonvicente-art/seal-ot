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
