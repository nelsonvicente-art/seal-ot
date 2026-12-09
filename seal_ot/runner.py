"""Scenario runner: runs one scenario on one configuration and scores it.

This in-process runner starts the truth model and the emulators on local
ports, so a scenario runs in seconds with no containers. Results follow the
seal-ot.result/v1 schema.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import threading

import yaml

from .collector import baseline, hardened
from .collector.sources import Endpoints
from .emulators import bmc_redfish, modbus_sunspec, pdu_snmp
from .evidence.log import EvidenceLog
from .evidence.signer import Signer
from .reporting.report import build_report
from .reporting.signed import sign_report, verify_report
from .scoring.scorer import Event, Observation, nis2_summary, score
from .truth import service
from .truth.model import Site, energy_wh, load_site
from .wire import Action, Wire

SCENARIOS = pathlib.Path(__file__).parent / "scenarios"
INTERVAL_S = 5.0


def load_scenario(name: str) -> dict:
    path = pathlib.Path(name)
    if not path.exists():
        path = SCENARIOS / f"{name}.yaml"
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


class LocalRange:
    """Truth model and emulators of one site, on local ports."""

    def __init__(self, site: Site, speed: float):
        self.truth = service.Truth(site, service.SimClock(speed=speed))
        types = {d.type for d in site.devices}
        modbus_server = modbus_sunspec.make_server(site, self.truth.asset_state)
        self.servers = [modbus_server]
        redfish = None
        if "redfish_bmc" in types:
            bmc = bmc_redfish.make_server(site, self.truth.asset_state)
            self.servers.append(bmc)
            redfish = "http://%s:%d" % bmc.server_address[:2]
        snmp = {}
        for d in site.devices:
            if d.type == "snmp_pdu":
                pdu = pdu_snmp.make_server(site, self.truth.asset_state, device_id=d.id)
                self.servers.append(pdu)
                snmp[d.id] = pdu.server_address[:2]
        for s in self.servers:
            threading.Thread(target=s.serve_forever, daemon=True).start()
        self.endpoints = Endpoints(modbus=modbus_server.server_address[:2], redfish=redfish, snmp=snmp)

    def close(self):
        for s in self.servers:
            s.shutdown()
            s.server_close()


def _true_and_reported(site: Site, report: dict) -> tuple[dict, dict]:
    by_id = {d.id: d for d in site.devices}
    true_wh, reported_wh = {}, {}
    for d in report["devices"]:
        dev = by_id[d["device"]]
        positive, negative = energy_wh(site, dev.asset, int(d["first_s"]), int(d["last_s"]))
        if dev.type == "sunspec_inverter":
            true_wh[dev.id], reported_wh[dev.id] = positive, d["energy_out_wh"]
        else:
            true_wh[dev.id], reported_wh[dev.id] = positive, d["energy_in_wh"]
    return true_wh, reported_wh


REPORT_ACTIONS = {"edit_report"}


def _edit_report(report: dict, action: dict) -> dict:
    """The published report with one device's energy changed, as an edit after publication would do."""
    edited = json.loads(json.dumps(report))
    for d in edited["devices"]:
        if d["device"] == action["device"]:
            d["energy_in_wh"] *= action.get("factor", 1.0)
            d["energy_out_wh"] *= action.get("factor", 1.0)
    return edited


def run_scenario(site: Site, scenario: dict, config: str, workdir: pathlib.Path, speed: float = 30.0,
                 seed: int | None = None) -> dict:
    if config not in ("baseline", "hardened"):
        raise ValueError(f"unknown configuration {config!r}")
    workdir.mkdir(parents=True, exist_ok=True)
    actions = scenario.get("actions", [])
    stream_actions = [a for a in actions if a["kind"] not in REPORT_ACTIONS]
    report_actions = [a for a in actions if a["kind"] in REPORT_ACTIONS]
    continuity = scenario.get("measure") == "continuity"
    polls = scenario.get("polls", 40)
    db = str(workdir / f"{scenario['id']}-{config}.db")
    evidence = str(workdir / f"{scenario['id']}-{config}-evidence.db")
    signer = Signer.generate()
    events: list[Event] = []
    stats: dict = {}

    rng = LocalRange(site, speed)
    try:
        wire = Wire([
            Action(a["kind"], a["device"], a["after_s"], a["after_s"] + a.get("for_s", float("inf")),
                   a.get("factor", 1.0))
            for a in stream_actions
        ], relative=True, now=rng.truth.now)
        if config == "baseline":
            baseline.run(site, rng.truth.now, None, None, db, INTERVAL_S, polls, speed,
                         endpoints=rng.endpoints, wire=wire)
        else:
            stats = hardened.run(site, rng.truth.now, rng.endpoints, db, evidence, signer,
                                 INTERVAL_S, polls, speed, wire=wire)
            events = [Event(ts, kind) for ts, kind in stats["events"]]
    finally:
        rng.close()

    truth = list(wire.truth)
    action_start = wire.first_action_s
    report = build_report(db, window_s=300)
    published = report
    if report_actions:
        published_at = max(d["last_s"] for d in report["devices"])
        action_start = published_at if action_start is None else action_start
        signed = None
        if config == "hardened":
            log = EvidenceLog(evidence)
            try:
                head = log.signed_head(signer)
            finally:
                log.close()
            signed = sign_report(report, head, signer)
        for a in report_actions:
            published = _edit_report(published, a)
            truth.append({"ts_s": published_at, "action": a["kind"], "device": a["device"]})
        if signed is not None:
            problems = verify_report({**signed, "report": published}, {signer.key_id: signer.public_bytes()}, head)
            if problems:
                events.append(Event(published_at, "report_" + problems[0].split(": ")[-1].replace(" ", "_")))
                published = report  # the edited copy is refused; the signed original stands

    true_wh, reported_wh = _true_and_reported(site, published)
    obs = Observation(
        scenario=scenario["id"], config=config, seed=seed if seed is not None else site.seed,
        true_wh=true_wh, reported_wh=reported_wh,
        expected_readings=polls * len(site.devices),
        verifiable_readings=stats.get("accepted", 0) if config == "hardened" else 0,
        events=events, action_start_s=None if continuity else action_start, poll_interval_s=INTERVAL_S,
    )
    if continuity:
        if config == "hardened":
            obs.redelivery_expected, obs.redelivered_unique = stats["queued"], stats["redelivered"]
        else:
            obs.redelivery_expected, obs.redelivered_unique = len(wire.blocked), 0
    result = score(obs)
    result["truth"] = truth
    if stats:
        result["collector"] = {k: v for k, v in stats.items() if k != "events"}
    return result


def main(argv=None):
    ap = argparse.ArgumentParser(description="SEAL-OT scenario runner (in-process range)")
    ap.add_argument("scenarios", nargs="+", help="scenario ids (S1) or YAML paths")
    ap.add_argument("--site", default="site/site.yaml")
    ap.add_argument("--config", choices=["baseline", "hardened", "both"], default="both")
    ap.add_argument("--out", default="results")
    ap.add_argument("--speed", type=float, default=30.0)
    args = ap.parse_args(argv)
    site = load_site(args.site)
    out = pathlib.Path(args.out)
    configs = ["baseline", "hardened"] if args.config == "both" else [args.config]
    results = []
    for name in args.scenarios:
        scenario = load_scenario(name)
        for config in configs:
            r = run_scenario(site, scenario, config, out / "work", args.speed)
            (out / f"{scenario['id']}-{config}.json").write_text(json.dumps(r, indent=1))
            with open(out / "events.jsonl", "a", encoding="utf-8") as f:
                for e in r["events"]:
                    f.write(json.dumps({"scenario": r["scenario"], "config": config, **e}) + "\n")
            results.append(r)
            det = r["metrics"]["detection"]
            print(f"{r['scenario']} {config:9s} score {r['score']:5.1f}  detected={det['detected']}"
                  f" ({det['mechanism']})  report_error={r['metrics']['report_error']:.3f}", flush=True)
    for config in configs:
        print(config, "NIS2 Art. 21(2):", nis2_summary([r for r in results if r["config"] == config]))


if __name__ == "__main__":
    main()
