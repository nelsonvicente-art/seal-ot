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
    # The fast power check fires first, within a few readings; the energy windows confirm and delimit it.
    assert hard["metrics"]["detection"] == {"detected": True, "mechanism": "power_balance"}
    # ~10 s on an idle machine. Under a loaded test run readings drift apart in time and the power check
    # waits for aligned ones, so only the property that matters is asserted: faster than a 5-minute window.
    assert hard["metrics"]["time_to_detect_s"] < 240
    assert {"power_balance", "energy_balance"} <= {e["kind"] for e in hard["events"]}
    # The lie is signed at the source, so the report stays wrong even when it is detected.
    assert hard["metrics"]["report_error"] > 0.03
    assert hard["ingest"]["rejected"] == 0
    # ...but the signed report declares the falsified period as disputed, keeping the figures as measured.
    assert hard["metrics"]["dispute_disclosed"] > 0.8 and base["metrics"]["dispute_disclosed"] == 0
    report = __import__("json").loads((tmp_path / f"{scenario}-hardened" / "report.signed.json").read_text())["report"]
    assert report["evidence_status"]["conclusion"] == "disputed"


def test_s11_two_colluding_devices_are_not_caught_and_the_result_says_so(tmp_path):
    """The honest limit: lies that keep grid = loads - solar pass every check in the range."""
    site = load_site(SITE)
    hard = run_scenario(site, load_scenario("S11"), "hardened", tmp_path, speed=60, network=True)
    m = hard["metrics"]
    assert m["detection"]["detected"] is False and m["report_error"] > 0.03
    assert m["dispute_disclosed"] == 0 and m["falsified_unmarked_s"] > 300
    assert hard["score"] < 50


def test_control_run_is_not_disputed_and_peaks_are_labelled(tmp_path):
    site = load_site(SITE)
    hard = run_scenario(site, {**load_scenario("S0"), "polls": 80}, "hardened", tmp_path, speed=60, network=True)
    report = __import__("json").loads((tmp_path / "S0-hardened" / "report.signed.json").read_text())["report"]
    assert report["evidence_status"]["disputed"] == [] and hard["metrics"]["detection"]["detected"] is False
    assert {d["peak_is"] for d in report["devices"]} == {"measured"}
    gapped = run_scenario(site, load_scenario("S2"), "hardened", tmp_path / "s2", speed=60)
    report = __import__("json").loads((tmp_path / "s2" / "S2-hardened" / "report.signed.json").read_text())["report"]
    assert {d["peak_is"] for d in report["devices"]} == {"lower_bound"}
    assert gapped["metrics"]["peak_error"] is not None


def test_s5_clock_skew_is_caught_by_the_two_clocks_and_hurts_the_baseline_windows(tmp_path):
    site, sc = load_site(SITE), load_scenario("S5")
    base = run_scenario(site, sc, "baseline", tmp_path, speed=60, network=True)
    hard = run_scenario(site, sc, "hardened", tmp_path, speed=60, network=True)
    assert base["metrics"]["detection"]["detected"] is False and base["metrics"]["report_error"] > 0.2
    assert hard["metrics"]["detection"] == {"detected": True, "mechanism": "clock_skew"}
    assert hard["metrics"]["report_error"] < 0.01
    assert hard["metrics"]["evidence_complete"] > 0.95  # re-dated by the monotonic clock, not thrown away


def test_a_resigned_bundle_with_the_attackers_own_keys_is_not_an_authorised_origin(tmp_path, capsys):
    """P0: whoever hands over the bundle can hand over keys too; only an independent trust list confirms identity."""
    import json

    from seal_ot.evidence import verify
    from seal_ot.evidence.gate import Gate
    from seal_ot.evidence.log import EvidenceLog
    from seal_ot.evidence.records import SignedReading
    from seal_ot.evidence.signer import Chain, Signer

    site, sc = load_site(SITE), {**load_scenario("S0"), "polls": 10}
    run_scenario(site, sc, "hardened", tmp_path, speed=60)
    d = tmp_path / "S0-hardened"
    real = {"collector": bytes.fromhex((d / "collector.key.pub").read_text()),
            "operator": bytes.fromhex((d / "operator.key.pub").read_text())}
    (tmp_path / "site-keys.json").write_text(json.dumps(verify.make_trust_list(real)))

    # The attacker lowers every reading by 20% and re-signs the whole history with fresh keys.
    fake_collector, fake_operator = Signer.generate(), Signer.generate()
    chain, log = Chain(fake_collector, "col-1"), EvidenceLog(str(tmp_path / "fake.db"))
    gate = Gate({fake_collector.key_id: fake_collector.public_bytes()})
    for raw in json.loads((d / "bundle.json").read_text())["records"]:
        r = SignedReading.from_dict(raw).reading
        rec = chain.append(r.device, r.ts_s, r.mono_s, r.power_w * 0.8, r.energy_in_wh * 0.8, r.energy_out_wh * 0.8)
        log.append(rec, gate.check(rec))
    (tmp_path / "fake.json").write_text(json.dumps(verify.export_bundle(log, fake_operator)))
    log.close()
    for name, signer in (("fc.pub", fake_collector), ("fo.pub", fake_operator)):
        (tmp_path / name).write_text(signer.public_bytes().hex())
    fake_args = [str(tmp_path / "fake.json"), "--key-file", str(tmp_path / "fc.pub"), "--key-file", str(tmp_path / "fo.pub")]

    assert verify.main(fake_args) == 0  # signatures are valid under the keys that came with it...
    assert "Identity NOT confirmed" in capsys.readouterr().out  # ...and that is all it says
    assert verify.main(fake_args + ["--trust-list", str(tmp_path / "site-keys.json")]) == 1
    assert "not in the trust list" in capsys.readouterr().out
    real_args = [str(d / "bundle.json"), "--key-file", str(d / "collector.key.pub"),
                 "--key-file", str(d / "operator.key.pub"), "--trust-list", str(tmp_path / "site-keys.json")]
    assert verify.main(real_args) == 0
    assert "Identity confirmed" in capsys.readouterr().out
