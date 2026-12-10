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
from ..evidence.records import key_id_of
from ..evidence.verify import export_bundle, verify_bundle
from ..keys import load_or_create
from ..reporting.report import build_report
from ..reporting.signed import sign_report, verify_report
from ..truth.model import Site, energy_wh, load_site, power_w
from ..source_tamper import merged_state
from ..wire.service import load_scenario_file
from .scorer import Event, Observation, score

INTERVAL_S = 5.0
REPORT_ACTIONS = {"edit_report"}
BUNDLE_ACTIONS = {"edit_bundle"}


def merge_states(wire_state: dict, source_state: dict | None) -> dict:
    """The wire's state with device-level (source) actions added to its truth log."""
    merged = dict(wire_state)
    extra = (source_state or {}).get("truth", [])
    merged["truth"] = list(wire_state.get("truth", [])) + list(extra)
    starts = [s for s in (wire_state.get("first_action_s"), (source_state or {}).get("first_action_s")) if s is not None]
    merged["first_action_s"] = min(starts) if starts else None
    return merged


def true_and_reported(site: Site, report: dict) -> tuple[dict, dict]:
    by_id = {d.id: d for d in site.devices}
    true_wh, reported_wh = {}, {}
    for d in report["devices"]:
        dev = by_id[d["device"]]
        positive, _ = energy_wh(site, dev.asset, int(d["first_s"]), int(d["last_s"]))
        field = "energy_out_wh" if dev.type == "sunspec_inverter" else "energy_in_wh"
        true_wh[dev.id], reported_wh[dev.id] = positive, d[field]
    return true_wh, reported_wh


DETECTION_GRACE_S = 60.0  # an event this long after a time-limited action ended is not about it


def _union(spans: list[tuple[float, float]]) -> list[tuple[float, float]]:
    out: list[tuple[float, float]] = []
    for a, b in spans:
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        elif b > a:
            out.append((a, b))
    return out


def target_devices(site: Site, scenario: dict) -> set[str] | None:
    """Device ids the scenario acts on; None when it acts on all of them (outage, collector clock)."""
    by_asset = {d.asset: d.id for d in site.devices}
    out: set[str] = set()
    for a in scenario.get("actions", []):
        if a.get("device") == "*" or a["kind"] == "clock_skew":
            return None
        if "device" in a:
            out.add(a["device"])
        elif "asset" in a and a["asset"] in by_asset:
            out.add(by_asset[a["asset"]])
    return out or None


def action_end(scenario: dict, action_start: float | None) -> float | None:
    """Last site second at which an event can still be about the attack; None if an action never ends."""
    if action_start is None:
        return None
    ends = [a.get("for_s") for a in scenario.get("actions", [])]
    if not ends or any(e is None for e in ends):
        return None
    return action_start + max(ends) + DETECTION_GRACE_S


def provenance() -> dict:
    """What produced this result: package version, source commit and the exact scoring rules."""
    import hashlib
    import importlib.metadata
    import os
    import subprocess

    try:
        version = importlib.metadata.version("seal-ot")
    except importlib.metadata.PackageNotFoundError:
        version = None
    commit = os.environ.get("SEAL_OT_COMMIT")
    if not commit:
        try:
            commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True,
                                    timeout=5, cwd=pathlib.Path(__file__).parent).stdout.strip() or None
        except (OSError, subprocess.SubprocessError):
            commit = None
    rules = hashlib.sha256()
    for name in ("scoring.yaml", "nis2_mapping.yaml"):
        rules.update((pathlib.Path(__file__).parent / name).read_bytes())
    return {"seal_ot": version, "commit": commit, "scoring_sha256": rules.hexdigest()[:16]}


def peak_error(site: Site, report: dict) -> float | None:
    """Largest relative error of the reported peak power of a load, against the true per-second peak.

    Informational, not scored: readings every few seconds miss part of any
    peak, so it is never exactly 0 even without an attack (compare with S0).
    """
    by_id = {d.id: d for d in site.devices}
    errors = []
    for d in report["devices"]:
        dev = by_id[d["device"]]
        if site.assets[dev.asset].kind != "load":
            continue
        true_peak = max(power_w(site, dev.asset, s) for s in range(int(d["first_s"]), int(d["last_s"]) + 1))
        if true_peak > 0:
            errors.append(abs(d["peak_w"] - true_peak) / true_peak)
    return max(errors) if errors else None


def true_and_reported_by_window(site: Site, report: dict) -> tuple[dict, dict]:
    """Per tariff window: what the report says against what really happened between its two readings.

    Moving consumption between windows leaves the total unchanged, so a tariff
    scenario is scored window by window.
    """
    by_id = {d.id: d for d in site.devices}
    true_wh, reported_wh = {}, {}
    for d in report["devices"]:
        dev = by_id[d["device"]]
        field = "energy_out_wh" if dev.type == "sunspec_inverter" else "energy_in_wh"
        for w in d["windows"]:
            if w["to_s"] <= w["from_s"]:
                continue
            positive, _ = energy_wh(site, dev.asset, int(w["from_s"]), int(w["to_s"]))
            key = f"{dev.id}@{w['start_s']:.0f}"
            true_wh[key], reported_wh[key] = positive, w[field]
    return true_wh, reported_wh


def edit_report(report: dict, action: dict) -> dict:
    """The published report with one device's energy changed, as an edit after publication would do."""
    edited = json.loads(json.dumps(report))
    for d in edited["devices"]:
        if d["device"] == action["device"]:
            d["energy_in_wh"] *= action.get("factor", 1.0)
            d["energy_out_wh"] *= action.get("factor", 1.0)
    return edited


def edit_bundle(bundle: dict, action: dict) -> dict:
    """The evidence bundle handed to an auditor, with the last record of one device altered."""
    edited = json.loads(json.dumps(bundle))
    for record in reversed(edited["records"]):
        if record["device"] == action["device"]:
            record["energy_in_wh"] *= action.get("factor", 1.0)
            record["energy_out_wh"] *= action.get("factor", 1.0)
            break
    return edited


def publish(db_path: str, evidence_path: str, operator: Signer, missing_readings: int,
            cross_check: dict | None = None) -> tuple[dict, dict, dict]:
    """Hardened publication: the signed report, the evidence bundle and the signed log head."""
    log = EvidenceLog(evidence_path)
    try:
        head = log.signed_head(operator)
        bundle = export_bundle(log, operator)
    finally:
        log.close()
    signed = sign_report(build_report(db_path, 300, missing_readings, cross_check), head, operator)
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
    truth = list(wire_state.get("truth", [])) + list(collector_stats.get("truth", []))
    starts = [s for s in [wire_state.get("first_action_s")] + [t["ts_s"] for t in collector_stats.get("truth", [])]
              if s is not None]
    action_start = min(starts) if starts else None
    events = [Event(e["ts_s"], e["kind"], device=e.get("device")) for e in ingest_state.get("events", [])]

    bundle_actions = [a for a in scenario.get("actions", []) if a["kind"] in BUNDLE_ACTIONS]
    signed = head = bundle = None
    if hardened:
        signed, bundle, head = publish(db_path, evidence_path, operator, ingest_state.get("missing_readings", 0),
                                       ingest_state.get("cross_check"))
        report = signed["report"]
        if out_dir is not None:
            (out_dir / "report.signed.json").write_text(json.dumps(signed, indent=1))
            (out_dir / "bundle.json").write_text(json.dumps(bundle, indent=1))
            # The public keys travel with the bundle, so it can be checked with nothing else.
            (out_dir / "operator.key.pub").write_text(operator.public_bytes().hex())
            if collector_public is not None:
                (out_dir / "collector.key.pub").write_text(collector_public.hex())
                # The site's trust list goes to a separate folder: in the range it stands for the
                # independent channel through which an auditor learns which keys are authorised.
                from ..evidence.verify import make_trust_list
                trust_dir = out_dir.parent / "site-keys"
                trust_dir.mkdir(exist_ok=True)
                (trust_dir / f"{scenario['id']}.json").write_text(json.dumps(
                    make_trust_list({"collector": collector_public, "operator": operator.public_bytes()}), indent=1))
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

    if bundle_actions:
        handed_at = max(d["last_s"] for d in report["devices"])
        action_start = handed_at if action_start is None else action_start
        for a in bundle_actions:
            truth.append({"ts_s": handed_at, "action": a["kind"], "device": a["device"]})
            if bundle is None:
                # Baseline: the auditor gets an unsigned export and computes from the altered numbers.
                published = edit_report(published, a)
                continue
            keys = {operator.key_id: operator.public_bytes()}
            if collector_public is not None:
                keys[key_id_of(collector_public)] = collector_public
            problems = verify_bundle(edit_bundle(bundle, a), keys, allow_gaps=True)
            if problems:
                reason = problems[0].split(": ")[-1].replace(" ", "_")
                events.append(Event(handed_at, "bundle_" + reason))
            else:
                published = edit_report(published, a)

    if scenario.get("measure") == "tariff":
        true_wh, reported_wh = true_and_reported_by_window(site, published)
    else:
        true_wh, reported_wh = true_and_reported(site, published)
    # Source-level lies: how much of the falsified period the published report declares as disputed,
    # and how much honest time it disputes by mistake (both published, so neither error hides).
    source_starts = [t["ts_s"] for t in truth if t.get("action") == "device_scale"]
    affected_s = disputed_s = 0.0
    spans = _union(sorted((d["from_s"], d["to_s"])
                          for d in published.get("evidence_status", {}).get("disputed", [])))
    total_disputed_s = sum(b - a for a, b in spans)
    if source_starts and published["devices"]:
        a0, a1 = min(source_starts), max(d["last_s"] for d in published["devices"])
        affected_s = max(0.0, a1 - a0)
        disputed_s = sum(max(0.0, min(b, a1) - max(a, a0)) for a, b in spans)
    honest_disputed_s = total_disputed_s - disputed_s  # disputed time outside any falsified period
    lost = wire_state.get("dropped", 0) + collector_stats.get("lost", 0) + collector_stats.get("undelivered", 0)
    obs = Observation(
        scenario=scenario["id"], config=config, seed=site.seed,
        true_wh=true_wh, reported_wh=reported_wh,
        expected_readings=polls * len(site.devices),
        verifiable_readings=ingest_state.get("accepted", 0) if hardened else 0,
        events=events, action_start_s=None if continuity else action_start, poll_interval_s=INTERVAL_S,
        lost_readings=lost, disclosed_missing=published.get("missing_readings", 0),
        affected_s=affected_s, disputed_s=disputed_s, expected=scenario.get("expect"),
        target_devices=target_devices(site, scenario), action_end_s=action_end(scenario, action_start),
    )
    if continuity:
        if hardened:
            obs.redelivery_expected = collector_stats.get("queued", 0)
            obs.redelivered_unique = collector_stats.get("redelivered", 0)
        else:
            obs.redelivery_expected, obs.redelivered_unique = collector_stats.get("lost", 0), 0
    result = score(obs)
    result["metrics"]["peak_error"] = peak_error(site, published)  # informational, not in the score
    result["provenance"] = provenance()
    if "evidence_status" in published:  # informational: errors of the dispute marking, in seconds
        result["metrics"]["falsified_unmarked_s"] = round(max(0.0, affected_s - disputed_s), 1) if affected_s else None
        result["metrics"]["honest_disputed_s"] = round(honest_disputed_s, 1)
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
                      _read_json(data / "ingest-state.json"),
                      merge_states(_read_json(data / "wire-state.json"), merged_state(data)),
                      _read_json(data / "collector-stats.json"), str(data / "evidence.db"), operator, run_dir,
                      collector_public)
    (out / f"{scenario['id']}-{args.config}.json").write_text(json.dumps(result, indent=1))
    det = result["metrics"]["detection"]
    print(f"{result['scenario']} {args.config:9s} score {result['score']:5.1f}  detected={det['detected']}"
          f" ({det['mechanism']})  report_error={result['metrics']['report_error']:.3f}", flush=True)


if __name__ == "__main__":
    main()
