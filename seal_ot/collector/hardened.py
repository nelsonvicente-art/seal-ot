"""Hardened collector: every reading is numbered, chained and signed before it leaves.

Readings go through a local outbox: if the next hop cannot be reached, they
stay queued, in order, and are sent again when the link is back, with no loss
and no duplicate. The chain position is kept in a small state file, so a
restarted collector continues where it stopped.
"""

from __future__ import annotations

import argparse
import json
import pathlib
from collections import deque
from typing import Callable

from ..evidence.records import ZERO_HASH
from ..evidence.signer import Chain, Signer
from ..keys import load_or_create
from ..transport import HttpTransport
from ..truth.model import Site, load_site
from ..truth.service import TruthClient
from ..wire import Unreachable
from .baseline import add_common_args, endpoints_from_args, poll, polls_from_args, wall_from_args, write_stats
from .sources import DeviceReader, Endpoints


def _load_position(path: str | None) -> tuple[int, str]:
    if path and pathlib.Path(path).exists():
        data = json.loads(pathlib.Path(path).read_text())
        return data["next_seq"], data["prev_hash"]
    return 0, ZERO_HASH


def run(site: Site, now: Callable[[], float], endpoints: Endpoints, transport, signer: Signer,
        interval_s: float, count: int | None = None, speed: float = 1.0, collector_id: str = "collector-1",
        connect_retries: int = 0, position_path: str | None = None,
        wall: Callable[[], float] | None = None) -> dict:
    """Poll the site, sign every reading and deliver it in order. Returns delivery counts."""
    reader = DeviceReader(site, endpoints, connect_retries=connect_retries)
    chain = Chain(signer, collector_id)
    chain.seq, chain.prev_hash = _load_position(position_path)
    stats = {"read": 0, "delivered": 0, "queued": 0, "redelivered": 0}
    outbox: deque = deque()  # signed records not yet delivered, oldest first
    delayed: set[int] = set()  # seqs that waited in the outbox at least once

    def flush() -> None:
        """Deliver the outbox in order; on a cut, keep everything from the first undelivered record."""
        while outbox:
            head = outbox[0]
            try:
                transport.send(head)
            except Unreachable:
                for queued in outbox:
                    if queued.reading.seq not in delayed:
                        delayed.add(queued.reading.seq)
                        stats["queued"] += 1
                return
            outbox.popleft()
            stats["delivered"] += 1
            if head.reading.seq in delayed:
                stats["redelivered"] += 1

    def store(device, ts, power, e_in, e_out):
        stats["read"] += 1
        outbox.append(chain.append(device, ts, now(), power, e_in, e_out))
        if position_path:
            pathlib.Path(position_path).write_text(json.dumps({"next_seq": chain.seq, "prev_hash": chain.prev_hash}))
        flush()

    try:
        poll(reader, now, store, interval_s, count, speed, wall)
        flush()
    finally:
        reader.close()
    stats["undelivered"] = len(outbox)
    if getattr(wall, "truth", None):
        stats["truth"] = wall.truth
    return stats


def main(argv=None):
    ap = argparse.ArgumentParser(description="SEAL-OT hardened collector")
    add_common_args(ap)
    ap.add_argument("--key", required=True, help="file holding the collector's private key (hex)")
    ap.add_argument("--position", help="file keeping the chain position across restarts")
    ap.add_argument("--collector-id", default="collector-1")
    args = ap.parse_args(argv)
    now = TruthClient(args.truth).now
    stats = run(load_site(args.site), now, endpoints_from_args(args), HttpTransport(args.send_to),
                load_or_create(args.key), args.interval, polls_from_args(args), args.speed,
                args.collector_id, connect_retries=30, position_path=args.position,
                wall=wall_from_args(args, now))
    write_stats(args.stats, stats)


if __name__ == "__main__":
    main()
