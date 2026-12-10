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
from .emulators import bmc_redfish, modbus_sunspec, pdu_snmp, shelly_plug
from .evidence.signer import Signer
from .httpjson import serve_in_background
from .ingest import BaselineIngest, HardenedIngest
from .ingest import service as ingest_service
from .scoring.evaluate import INTERVAL_S, evaluate, merge_states
from .scoring.scorer import nis2_summary
from .transport import HttpTransport, LocalTransport
from .truth import service
from .truth.model import Site, load_site
from .balance import EnergyBalance, Roles
from .clock_tamper import SkewedClock
from .source_tamper import SourceTamper
from .wire import Wire
from .wire import service as wire_service

SCENARIOS = pathlib.Path(__file__).parent / "scenarios"


def load_scenario(name: str) -> dict:
    path = pathlib.Path(name)
    if not path.exists():
        path = SCENARIOS / f"{name}.yaml"
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


class LocalRange:
    """Truth model and emulators of one site, on local ports."""

    def __init__(self, site: Site, speed: float, scenario: dict | None = None):
        self.truth = service.Truth(site, service.SimClock(speed=speed))
        # Device-level scenario actions sit between the truth model and the emulators.
        self.source = SourceTamper.from_scenario(self.truth.asset_state, scenario)
        types = {d.type for d in site.devices}
        modbus_server = modbus_sunspec.make_server(site, self.source)
        self.servers = [modbus_server]
        redfish = None
        if "redfish_bmc" in types:
            bmc = bmc_redfish.make_server(site, self.source)
            self.servers.append(bmc)
            redfish = "http://%s:%d" % bmc.server_address[:2]
        snmp = {}
        for d in site.devices:
            if d.type == "snmp_pdu":
                pdu = pdu_snmp.make_server(site, self.source, device_id=d.id)
                self.servers.append(pdu)
                snmp[d.id] = pdu.server_address[:2]
        plugs = {}
        for d in site.devices:
            if d.type == "shelly_plug":
                plug = shelly_plug.make_server(site, self.source, device_id=d.id)
                self.servers.append(plug)
                plugs[d.id] = "http://%s:%d" % plug.server_address[:2]
        for s in self.servers:
            threading.Thread(target=s.serve_forever, daemon=True).start()
        self.endpoints = Endpoints(modbus=modbus_server.server_address[:2], redfish=redfish, snmp=snmp, shelly=plugs)

    def close(self):
        for s in self.servers:
            s.shutdown()
            s.server_close()


def run_scenario(site: Site, scenario: dict, config: str, workdir: pathlib.Path, speed: float = 30.0,
                 network: bool = False) -> dict:
    """Run one scenario on one configuration and score it.

    With network=True, ingest and the wire run as HTTP services on local ports
    and the collector talks to them over HTTP, exactly as in the containers.
    """
    if config not in ("baseline", "hardened"):
        raise ValueError(f"unknown configuration {config!r}")
    run_dir = workdir / f"{scenario['id']}-{config}"
    run_dir.mkdir(parents=True, exist_ok=True)
    db, evidence = str(run_dir / "readings.db"), str(run_dir / "evidence.db")
    collector_key, operator = Signer.generate(), Signer.generate()
    polls = scenario.get("polls", 40)

    rng = LocalRange(site, speed, scenario)
    servers = []
    try:
        if config == "hardened":
            roles = Roles.from_site(site)
            ingest = HardenedIngest(db, evidence, {collector_key.key_id: collector_key.public_bytes()}, rng.truth.now,
                                    balance=EnergyBalance(roles) if roles else None)
        else:
            ingest = BaselineIngest(db)
        wire = Wire.from_scenario(scenario, rng.truth.now)
        wall = SkewedClock.from_scenario(rng.truth.now, scenario)
        wall = wall if wall.active else None
        if network:
            servers.append(ingest_service.make_server(ingest))
            ingest_url = serve_in_background(servers[-1])
            servers.append(wire_service.make_server(wire, ingest_url))
            transport = HttpTransport(serve_in_background(servers[-1]))
        else:
            transport = LocalTransport(ingest, wire)
        try:
            if config == "hardened":
                stats = hardened.run(site, rng.truth.now, rng.endpoints, transport, collector_key,
                                     INTERVAL_S, polls, speed, wall=wall)
            else:
                stats = baseline.run(site, rng.truth.now, rng.endpoints, transport, INTERVAL_S, polls, speed, wall=wall)
        finally:
            for srv in servers:
                srv.shutdown()
                srv.server_close()
            ingest_state = ingest.state()
            ingest.close()
    finally:
        rng.close()
    return evaluate(site, scenario, config, db, ingest_state, merge_states(wire.state(), rng.source.state()), stats,
                    evidence if config == "hardened" else None, operator if config == "hardened" else None, run_dir,
                    collector_key.public_bytes())


def main(argv=None):
    ap = argparse.ArgumentParser(description="SEAL-OT scenario runner (in-process range)")
    ap.add_argument("scenarios", nargs="+", help="scenario ids (S1) or YAML paths")
    ap.add_argument("--site", default="site/site.yaml")
    ap.add_argument("--config", choices=["baseline", "hardened", "both"], default="both")
    ap.add_argument("--out", default="results")
    ap.add_argument("--speed", type=float, default=30.0)
    ap.add_argument("--network", action="store_true", help="run ingest and the wire as HTTP services")
    args = ap.parse_args(argv)
    site = load_site(args.site)
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    configs = ["baseline", "hardened"] if args.config == "both" else [args.config]
    results = []
    for name in args.scenarios:
        scenario = load_scenario(name)
        for config in configs:
            r = run_scenario(site, scenario, config, out / "work", args.speed, args.network)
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
