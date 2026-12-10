"""Ingest as a network service: POST /v1/readings, GET /v1/state, GET /health."""

from __future__ import annotations

import argparse
import pathlib

from ..evidence.records import key_id_of
from ..httpjson import json_server
from ..transport import decode_items, is_signed
from ..truth.service import TruthClient
from . import BaselineIngest, HardenedIngest


def make_server(ingest, host: str = "127.0.0.1", port: int = 0):
    def readings(body: dict):
        try:
            items = decode_items(body)
        except ValueError as e:
            return 400, {"error": str(e)}
        signed = ingest.mode == "hardened"
        if any(is_signed(i) != signed for i in items):
            return 400, {"error": f"{ingest.mode} ingest got the other kind of reading"}
        results = []
        for item in items:
            outcome = ingest.receive(item)
            results.append(outcome if isinstance(outcome, str) else outcome.reason)
        return 200, {"results": results}

    return json_server(
        get={"/v1/state": lambda: (200, ingest.state()), "/health": lambda: (200, {"ok": True})},
        post={"/v1/readings": readings},
        host=host, port=port,
    )


def read_public_keys(paths: list[str]) -> dict[str, bytes]:
    keys = {}
    for path in paths:
        public = bytes.fromhex(pathlib.Path(path).read_text().strip())
        keys[key_id_of(public)] = public
    return keys


def main(argv=None):
    ap = argparse.ArgumentParser(description="SEAL-OT ingest service")
    ap.add_argument("--mode", choices=["baseline", "hardened"], required=True)
    ap.add_argument("--db", required=True)
    ap.add_argument("--evidence", help="evidence log (hardened)")
    ap.add_argument("--trusted-key-file", action="append", default=[], help="authorised collector public key (hardened)")
    ap.add_argument("--state", help="write the ingest state document here after every reading")
    ap.add_argument("--truth", help="truth service URL, for event timestamps on the site clock")
    ap.add_argument("--site", help="site file; enables the energy balance cross-check (hardened)")
    ap.add_argument("--syslog", help="host:port of a syslog receiver (RFC 5424 over UDP) for events, e.g. an XDR")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8700)
    args = ap.parse_args(argv)
    if args.mode == "hardened":
        if not args.evidence or not args.trusted_key_file:
            ap.error("hardened ingest needs --evidence and at least one --trusted-key-file")
        now = TruthClient(args.truth).now if args.truth else None
        balance = None
        if args.site:
            from ..balance import EnergyBalance, Roles
            from ..truth.model import load_site
            roles = Roles.from_site(load_site(args.site))
            balance = EnergyBalance(roles) if roles else None
        sink = None
        if args.syslog:
            from ..syslog_out import SyslogSender
            sink = SyslogSender.parse(args.syslog)
        ingest = HardenedIngest(args.db, args.evidence, read_public_keys(args.trusted_key_file), now, args.state,
                                balance, sink)
    else:
        ingest = BaselineIngest(args.db, args.state)
    server = make_server(ingest, args.host, args.port)
    print(f"ingest ({args.mode}) listening on {args.host}:{args.port}", flush=True)
    try:
        server.serve_forever()
    finally:
        ingest.close()


if __name__ == "__main__":
    main()
