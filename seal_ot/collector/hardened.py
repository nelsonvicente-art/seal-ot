"""Hardened collector: every reading is signed and chained, and only what the gate accepts is reported."""

from __future__ import annotations

import argparse
import json
import pathlib
import sqlite3
from collections import deque
from typing import Callable

from ..evidence.gate import Gate
from ..evidence.log import EvidenceLog
from ..evidence.signer import Chain, Signer
from ..evidence.verify import export_bundle
from ..reporting.report import build_report
from ..reporting.signed import sign_report
from ..truth.model import Site, load_site
from ..truth.service import TruthClient
from .baseline import SCHEMA, add_endpoint_args, insert_reading, poll
from .sources import DeviceReader, Endpoints
from ..wire import Unreachable


def run(site: Site, now: Callable[[], float], endpoints: Endpoints, db_path: str, evidence_path: str,
        signer: Signer, interval_s: float, count: int | None = None, speed: float = 1.0,
        collector_id: str = "collector-1", connect_retries: int = 0, wire=None) -> dict:
    """Poll the site through the evidence chain. Returns counts of accepted and rejected readings."""
    reader = DeviceReader(site, endpoints, connect_retries=connect_retries)
    chain = Chain(signer, collector_id)
    gate = Gate({signer.key_id: signer.public_bytes()})
    log = EvidenceLog(evidence_path)
    last = log.last_accepted(collector_id)
    chain.resume_after(last)
    if last is not None:
        gate.remember(last)
    db = sqlite3.connect(db_path)
    db.execute(SCHEMA)
    stats = {"accepted": 0, "rejected": 0, "queued": 0, "redelivered": 0}
    events: list[tuple[float, str]] = []
    outbox: deque = deque()  # signed records not yet delivered, oldest first
    delayed: set[int] = set()  # seqs that waited in the outbox at least once

    def deliver(record, redelivery: bool) -> None:
        verdict = gate.check(record)
        log.append(record, verdict)
        r = record.reading
        if verdict.reason != "ok":
            events.append((now(), verdict.reason))
        if not verdict.accepted:
            stats["rejected"] += 1
            return
        insert_reading(db, r.device, r.ts_s, r.power_w, r.energy_in_wh, r.energy_out_wh)
        db.commit()
        stats["accepted"] += 1
        if redelivery and r.collector_id == collector_id:
            stats["redelivered"] += 1

    def flush() -> None:
        """Deliver the outbox in order; on a cut, keep everything from the first undelivered record."""
        while outbox:
            head = outbox[0]
            try:
                items = wire(head) if wire else [head]
            except Unreachable:
                for queued in outbox:
                    if queued.reading.seq not in delayed:
                        delayed.add(queued.reading.seq)
                        stats["queued"] += 1
                return
            outbox.popleft()
            for record in items:
                deliver(record, redelivery=head.reading.seq in delayed)

    def store(device, ts, power, e_in, e_out):
        outbox.append(chain.append(device, ts, now(), power, e_in, e_out))
        flush()

    try:
        poll(reader, now, store, interval_s, count, speed)
        flush()
    finally:
        reader.close()
        db.close()
        log.close()
    stats["gaps"] = len(gate.gaps)
    stats["undelivered"] = len(outbox)
    if wire is not None:
        stats["events"] = events
    return stats


def load_or_create_key(path: str) -> Signer:
    """Collector signing key kept in a file next to the data; created on first use."""
    p = pathlib.Path(path)
    if p.exists():
        return Signer.from_private_bytes(bytes.fromhex(p.read_text().strip()))
    signer = Signer.generate()
    p.write_text(signer.private_bytes().hex())
    pathlib.Path(str(p) + ".pub").write_text(signer.public_bytes().hex())
    return signer


def main(argv=None):
    ap = argparse.ArgumentParser(description="SEAL-OT hardened collector")
    ap.add_argument("--site", required=True)
    ap.add_argument("--truth", required=True, help="base URL of the truth service (site clock)")
    add_endpoint_args(ap)
    ap.add_argument("--db", required=True)
    ap.add_argument("--evidence", required=True, help="SQLite file of the evidence log")
    ap.add_argument("--key", required=True, help="file holding the collector's private key (hex)")
    ap.add_argument("--bundle", help="write the exported evidence bundle here at the end")
    ap.add_argument("--report", help="write the signed energy report here at the end")
    ap.add_argument("--window", type=float, default=300.0, help="report window in site seconds")
    ap.add_argument("--interval", type=float, default=5.0)
    ap.add_argument("--count", type=int)
    ap.add_argument("--speed", type=float, default=1.0)
    args = ap.parse_args(argv)
    signer = load_or_create_key(args.key)
    stats = run(load_site(args.site), TruthClient(args.truth).now,
                Endpoints.parse(args.modbus, args.redfish, args.snmp), args.db, args.evidence, signer,
                args.interval, args.count, args.speed, connect_retries=30)
    log = EvidenceLog(args.evidence)
    try:
        if args.bundle:
            pathlib.Path(args.bundle).write_text(json.dumps(export_bundle(log, signer), indent=1))
        if args.report:
            signed = sign_report(build_report(args.db, args.window), log.signed_head(signer), signer)
            pathlib.Path(args.report).write_text(json.dumps(signed, indent=1))
    finally:
        log.close()
    print(json.dumps(stats), flush=True)


if __name__ == "__main__":
    main()
