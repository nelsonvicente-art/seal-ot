"""Evaluate one finished run: publish the operator report, apply report-level scenario actions,
and score the run against the truth model.

The same function serves the in-process runner and the containers (CLI below),
so both paths produce identical result documents.
"""

from __future__ import annotations

import argparse
import json
import pathlib

from ..evidence.log import EvidenceLog
from ..evidence.signer import Signer
from ..evidence.verify import export_bundle
from ..keys import load_or_create
from ..reporting.report import build_report
from ..reporting.signed import sign_report, verify_report
from ..truth.model import Site, energy_wh, load_site
from ..wire.service import load_scenario_file
from .scorer import Event, Observation, score

INTERVAL_S = 5.0
REPORT_ACTIONS = {"edit_report"}


def true_and_reported(site: Site, report: dict) -> tuple[dict, dict]:
    by_id = {d.id: d for d in site.devices}
    true_wh, reported_wh = {}, {}
    for d in report["devices"]:
        dev = by_id[d["device"]]
        positive, _ = energy_wh(site, dev.asset, int(d["first_s"]), int(d["last_s"]))
        field = "energy_out_wh" if dev.type == "sunspec_inverter" else "energy_in_wh"
        true_wh[dev.id], reported_wh[dev.id] = positive, d[field]
    return true_wh, reported_wh


def edit_report(report: dict, action: dict) -> dict:
    """The published report with one device's energy changed, as an edit after publication would do."""
    edited = json.loads(json.dumps(report))
    for d in edited["devices"]:
        if d["device"] == action["device"]:
            d["energy_in_wh"] *= action.get("factor", 1.0)
            d["energy_out_wh"] *= action.get("factor", 1.0)
    return edited


def publish(db_path: str, evidence_path: str, operator: Signer, missing_readings: int) -> tuple[dict, dict, dict]:
    """Hardened publication: the signed report, the evidence bundle and the signed log head."""
    log = EvidenceLog(evidence_path)
    try:
        head = log.signed_head(operator)
        bundle = export_bundle(log, operator)
    finally:
        log.close()
    signed = sign_report(build_report(db_path, 300, missing_readings), head, operator)
    return signed, bundle, head


def evaluate(site: Site, scenario: dict, config: str, db_path: str, ingest_state: dict, wire_state: dict,
             collector_stats: dict, evidence_path: str | None = None, operator: Signer | None = None,
             out_dir: pathlib.Path | None = None, collector_public: bytes | None = None) -> dict:
    if config not in ("baseline", "hardened"):
        raise ValueError(f"unknown configuration {config!r}")
    hardened = config == "hardened"
    polls = scenario.get("polls", 40)
    continuity = scenario.get("measure") == "continuity"
    report_actions = [a for a in scenario.get("actions", []) if a["kind"] in REPORT_ACTIONS]
    truth = list(wire_state.get("truth", []))
    action_start = wire_state.get("first_action_s")
    events = [Event(e["ts_s"], e["kind"]) for e in ingest_state.get("events", [])]

    signed = head = None
    if hardened:
        signed, bundle, head = publish(db_path, evidence_path, operator, ingest_state.get("missing_readings", 0))
        report = signed["report"]
        if out_dir is not None:
            (out_dir / "report.signed.json").write_text(json.dumps(signed, indent=1))
            (out_dir / "bundle.json").write_text(json.dumps(bundle, indent=1))
            # The public keys travel with the bundle, so it can be checked with nothing else.
            (out_dir / "operator.key.pub").write_text(operator.public_bytes().hex())
            if collector_public is not None:
                (out_dir / "collector.key.pub").write_text(collector_public.hex())
    else:
        report = build_report(db_path, 300)
        if out_dir is not None:
            (out_dir / "report.json").write_text(json.dumps(report, indent=1))

    published = report
    if report_actions:
        published_at = max(d["last_s"] for d in report["devices"])
        action_start = published_at if action_start is None else action_start
        for a in report_actions:
            published = edit_report(published, a)
            truth.append({"ts_s": published_at, "action": a["kind"], "device": a["device"]})
        if signed is not None:
            problems = verify_report({**signed, "report": published}, {operator.key_id: operator.public_bytes()}, head)
            if problems:
                events.append(Event(published_at, "report_" + problems[0].split(": ")[-1].replace(" ", "_")))
                published = report  # the edited copy is refused; the signed original stands

    true_wh, reported_wh = true_and_reported(site, published)
    lost = wire_state.get("dropped", 0) + collector_stats.get("lost", 0) + collector_stats.get("undelivered", 0)
    obs = Observation(
        scenario=scenario["id"], config=config, seed=site.seed,
        true_wh=true_wh, reported_wh=reported_wh,
        expected_readings=polls * len(site.devices),
        verifiable_readings=ingest_state.get("accepted", 0) if hardened else 0,
        events=events, action_start_s=None if continuity else action_start, poll_interval_s=INTERVAL_S,
        lost_readings=lost, disclosed_missing=published.get("missing_readings", 0),
    )
    if continuity:
        if hardened:
            obs.redelivery_expected = collector_stats.get("queued", 0)
            obs.redelivered_unique = collector_stats.get("redelivered", 0)
        else:
            obs.redelivery_expected, obs.redelivered_unique = collector_stats.get("lost", 0), 0
    result = score(obs)
    result["truth"] = truth
    result["collector"] = collector_stats
    result["ingest"] = {k: v for k, v in ingest_state.items() if k != "events"}
    result["peak_w"] = {d["device"]: d["peak_w"] for d in published["devices"]}
    return result


def _read_json(path: pathlib.Path) -> dict:
    return json.loads(path.read_text()) if path.exists() else {}


def main(argv=None):
    ap = argparse.ArgumentParser(description="SEAL-OT: evaluate one finished containerised run")
    ap.add_argument("--site", default="site/site.yaml")
    ap.add_argument("--scenario", required=True)
    ap.add_argument("--config", choices=["baseline", "hardened"], required=True)
    ap.add_argument("--data", default="/data", help="directory the run wrote to")
    ap.add_argument("--out", default="/results", help="directory for the result document")
    args = ap.parse_args(argv)
    data, out = pathlib.Path(args.data), pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    scenario = load_scenario_file(args.scenario)
    run_dir = out / f"{scenario['id']}-{args.config}"
    run_dir.mkdir(exist_ok=True)
    operator = load_or_create(data / "operator.key") if args.config == "hardened" else None
    collector_pub_file = data / "collector.key.pub"
    collector_public = bytes.fromhex(collector_pub_file.read_text().strip()) if collector_pub_file.exists() else None
    result = evaluate(load_site(args.site), scenario, args.config, str(data / "readings.db"),
                      _read_json(data / "ingest-state.json"), _read_json(data / "wire-state.json"),
                      _read_json(data / "collector-stats.json"), str(data / "evidence.db"), operator, run_dir,
                      collector_public)
    (out / f"{scenario['id']}-{args.config}.json").write_text(json.dumps(result, indent=1))
    det = result["metrics"]["detection"]
    print(f"{result['scenario']} {args.config:9s} score {result['score']:5.1f}  detected={det['detected']}"
          f" ({det['mechanism']})  report_error={result['metrics']['report_error']:.3f}", flush=True)


if __name__ == "__main__":
    main()
