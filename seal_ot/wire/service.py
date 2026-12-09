"""The wire as a network service between the collector and ingest.

It receives POST /v1/readings from the collector, applies the scenario's
actions and forwards what is left to ingest. During an outage it answers 503,
as an unreachable network would look to the collector. GET /v1/state gives
what the scenario did (the truth log) for the scorer.
"""

from __future__ import annotations

import argparse
import json
import pathlib

import yaml

from ..httpjson import HttpStatusError, json_server, post_json
from ..transport import decode_items
from ..truth.service import TruthClient
from . import Unreachable, Wire, to_json


def make_server(wire: Wire, upstream: str, state_path: str | None = None, host: str = "127.0.0.1", port: int = 0):
    upstream_url = upstream.rstrip("/") + "/v1/readings"

    def save():
        if state_path:
            pathlib.Path(state_path).write_text(json.dumps(wire.state()))

    def readings(body: dict):
        try:
            items = decode_items(body)
        except ValueError as e:
            return 400, {"error": str(e)}
        out = []
        try:
            for item in items:
                out.extend(wire(item))
        except Unreachable:
            save()
            return 503, {"error": "network cut (scenario outage)"}
        save()
        if not out:
            return 200, {"results": []}
        try:
            return 200, post_json(upstream_url, {"items": [to_json(i) for i in out]})
        except HttpStatusError as e:
            return e.status, {"error": str(e)}
        except OSError as e:
            return 502, {"error": f"ingest unreachable: {e}"}

    return json_server(
        get={"/v1/state": lambda: (200, wire.state()), "/health": lambda: (200, {"ok": True})},
        post={"/v1/readings": readings},
        host=host, port=port,
    )


def load_scenario_file(name: str, scenarios_dir: pathlib.Path | None = None) -> dict:
    path = pathlib.Path(name)
    if not path.exists():
        path = (scenarios_dir or pathlib.Path(__file__).parent.parent / "scenarios") / f"{name}.yaml"
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def main(argv=None):
    ap = argparse.ArgumentParser(description="SEAL-OT wire service")
    ap.add_argument("--scenario", help="scenario id (S1) or YAML path; none passes everything through")
    ap.add_argument("--upstream", required=True, help="ingest base URL")
    ap.add_argument("--truth", required=True, help="truth service URL (site clock)")
    ap.add_argument("--state", help="write the wire state (truth log) here after every request")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8800)
    args = ap.parse_args(argv)
    clock = TruthClient(args.truth).now
    wire = Wire.from_scenario(load_scenario_file(args.scenario), clock) if args.scenario else Wire(now=clock)
    server = make_server(wire, args.upstream, args.state, args.host, args.port)
    print(f"wire listening on {args.host}:{args.port} scenario={args.scenario or 'none'}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
